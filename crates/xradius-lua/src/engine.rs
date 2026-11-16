//! Per-worker Lua VMs and the stage pipeline.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value as LuaValue, VmState};
use serde::Deserialize;
use xradius_core::{Config, LocalBoxFuture, Outcome, Policy, PolicyFactory, Request};
use xradius_proto::Code;

use crate::request::{ReqState, Shared, wrap};
use crate::stdlib;
use crate::util::Phase;

/// The `preset` value that selects a Lua policy.
pub const PRESET: &str = "lua";

/// Budget for steps run through `req:defer`, after the reply was sent.
const DEFER_BUDGET: Duration = Duration::from_secs(10);
/// Finished coroutines kept per VM for reuse.
const THREAD_POOL: usize = 256;
/// Instructions between deadline checks.
const HOOK_EVERY: u32 = 1000;
/// A step running this long yields so other requests on the worker get a turn.
const SLICE: Duration = Duration::from_millis(10);
/// Pause after each slice of a long-running step.
const SLICE_PAUSE: Duration = Duration::from_millis(1);
/// How long a step may run where it cannot yield before it gets an error.
const NON_YIELDING_LIMIT: Duration = Duration::from_millis(50);
/// Past the deadline a step that cannot yield (inside a C call) gets an error instead.
const KILL_GRACE: Duration = Duration::from_millis(100);
/// The Lua deadline ends before the server's, so `on_fail` can still produce a reply.
const DEADLINE_MARGIN: Duration = Duration::from_millis(100);

/// `[lua]` in the configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuaSettings {
    /// Directories searched by `require` and for policy scripts.
    #[serde(default = "default_path")]
    pub path: Vec<PathBuf>,
    #[serde(default = "default_memory")]
    pub memory_limit_mb: usize,
    /// Read-only settings exposed to Lua as `config`.
    #[serde(default)]
    pub config: toml::Table,
    /// Where persistent caches are stored; defaults to `server.state_dir`.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
}

fn default_path() -> Vec<PathBuf> {
    vec!["/etc/xradius/lua".into(), "/usr/share/xradius/lua".into()]
}
fn default_memory() -> usize {
    256
}

/// `[policy.<name>]` with `preset = "lua"`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyConfig {
    #[allow(dead_code)]
    preset: String,
    script: PathBuf,
}

#[derive(Debug)]
enum Source {
    Script(PathBuf),
    /// A shipped (or path-provided) `presets.*` module: a function of the policy's
    /// TOML table returning a policy, optionally adjusted by an `extend` script.
    Preset {
        module: String,
        config: toml::Table,
        extend: Option<PathBuf>,
    },
}

#[derive(Debug)]
struct FactoryInner {
    eap: Option<crate::eap::EapHandle>,
    pg: crate::pg::PgConfigs,
    settings: LuaSettings,
    policies: Vec<(String, Source)>,
    deadline: Duration,
}

/// Creates one Lua VM per worker holding every `preset = "lua"` policy.
#[derive(Debug, Clone)]
pub struct LuaPolicyFactory {
    inner: Arc<FactoryInner>,
}

impl LuaPolicyFactory {
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let mut settings: LuaSettings = cfg
            .lua
            .clone()
            .try_into()
            .map_err(|e| format!("[lua]: {e}"))?;
        for p in &mut settings.path {
            if p.is_relative() {
                *p = cfg.base_dir.join(&*p);
            }
        }
        settings.config = stdlib::resolve_files(&settings.config, &cfg.base_dir)
            .map_err(|e| format!("[lua.config]: {e}"))?;
        settings.state_dir = Some(match settings.state_dir.take() {
            Some(d) if d.is_relative() => cfg.base_dir.join(d),
            Some(d) => d,
            None => cfg.server.state_dir.clone(),
        });
        let mut pg = std::collections::BTreeMap::new();
        for (name, table) in &cfg.pg {
            let t = stdlib::resolve_files(table, &cfg.base_dir)
                .map_err(|e| format!("[pg.{name}]: {e}"))?;
            let s: crate::pg::PgSettings = t.try_into().map_err(|e| format!("[pg.{name}]: {e}"))?;
            pg.insert(name.clone(), s);
        }
        let eap = if cfg.eap.is_empty() {
            None
        } else {
            let s: crate::eap::EapSettings = cfg
                .eap
                .clone()
                .try_into()
                .map_err(|e| format!("[eap]: {e}"))?;
            Some(s.build(&cfg.base_dir)?)
        };
        let mut dirs = settings.path.clone();
        dirs.push(cfg.base_dir.clone());
        let mut policies = Vec::new();
        for (name, table) in &cfg.policies {
            let Some(preset) = table.get("preset").and_then(|v| v.as_str()) else {
                continue;
            };
            if preset == PRESET {
                let pc: PolicyConfig = table
                    .clone()
                    .try_into()
                    .map_err(|e| format!("policy {name}: {e}"))?;
                let file = stdlib::find_script(&dirs, &pc.script).ok_or_else(|| {
                    format!(
                        "policy {name}: script {} not found in lua.path or next to the configuration",
                        pc.script.display()
                    )
                })?;
                policies.push((name.clone(), Source::Script(file)));
            } else if let Some(module) = stdlib::preset_module(&settings.path, preset) {
                let mut config = stdlib::resolve_files(table, &cfg.base_dir)
                    .map_err(|e| format!("policy {name}: {e}"))?;
                config.remove("preset");
                let extend = match config.remove("extend") {
                    Some(toml::Value::String(s)) => Some(
                        stdlib::find_script(&dirs, std::path::Path::new(&s))
                            .ok_or_else(|| format!("policy {name}: extend script {s} not found"))?,
                    ),
                    Some(_) => return Err(format!("policy {name}: extend must be a path")),
                    None => None,
                };
                policies.push((
                    name.clone(),
                    Source::Preset {
                        module,
                        config,
                        extend,
                    },
                ));
            }
        }
        Ok(Self {
            inner: Arc::new(FactoryInner {
                eap,
                pg: crate::pg::PgConfigs(Arc::new(pg)),
                settings,
                policies,
                deadline: Duration::from_millis(cfg.server.deadline_ms),
            }),
        })
    }

    pub(crate) fn settings(&self) -> &LuaSettings {
        &self.inner.settings
    }

    pub(crate) fn pg_configs(&self) -> crate::pg::PgConfigs {
        self.inner.pg.clone()
    }

    pub fn policy_names(&self) -> Vec<String> {
        self.inner.policies.iter().map(|(n, _)| n.clone()).collect()
    }
}

impl PolicyFactory for LuaPolicyFactory {
    fn create(&self, worker: usize) -> Result<Box<dyn Policy>, String> {
        let vm = Rc::new(Vm::new(&self.inner, worker).map_err(|e| e.to_string())?);
        // EAP phase 2 runs inner identities through a policy of this VM.
        let runner: crate::eap::InnerRunner =
            Rc::downgrade(&vm) as std::rc::Weak<dyn crate::eap::InnerRun>;
        vm.lua.set_app_data(runner);
        Ok(Box::new(LuaPolicy { vm }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnFail {
    Drop,
    Reject,
}

struct PolicyDef {
    name: String,
    preprocess: Vec<Function>,
    authorize: Vec<Function>,
    authenticate: Option<Table>,
    post_auth: Vec<Function>,
    reject: Vec<Function>,
    notfound: Vec<Function>,
    accounting: Vec<Function>,
    finally: Vec<Function>,
    shutdown: Option<Function>,
    on_fail: OnFail,
    deadline: Duration,
}

/// Deadline state of the step running on this VM. A worker runs one coroutine at a
/// time, so one global hook (installed once, no per-step allocation) reads it.
#[derive(Debug, Clone, Copy)]
struct StepClock {
    deadline: Instant,
    last_yield: Instant,
    yielded: bool,
}

struct Vm {
    lua: Lua,
    /// Metatable of every `req` table (lazy fields and methods).
    req_mt: Table,
    clock: Rc<Cell<Option<StepClock>>>,
    pool: RefCell<Vec<mlua::Thread>>,
    policies: HashMap<String, Rc<PolicyDef>>,
    builtin_auth: Table,
    /// Identity of `radius.auth.accept`, which is short-circuited.
    accept_ptr: *const std::ffi::c_void,
}

impl Drop for Vm {
    fn drop(&mut self) {
        for p in self.policies.values() {
            if let Some(f) = &p.shutdown
                && let Err(e) = f.call::<()>(())
            {
                tracing::warn!(target: "xradius::lua", policy = %p.name, error = %e, "shutdown failed");
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rcode {
    Ok,
    Updated,
    Noop,
    Notfound,
    Reject,
    Fail,
    Handled,
}

impl Rcode {
    fn parse(v: &LuaValue) -> Option<Self> {
        Some(match v {
            LuaValue::Nil => Self::Noop,
            LuaValue::String(s) => match &*s.to_str().ok()? {
                "ok" => Self::Ok,
                "updated" => Self::Updated,
                "noop" => Self::Noop,
                "notfound" => Self::Notfound,
                "reject" => Self::Reject,
                "fail" => Self::Fail,
                "handled" => Self::Handled,
                _ => return None,
            },
            _ => return None,
        })
    }

    fn rank(self) -> u8 {
        match self {
            Self::Updated => 4,
            Self::Ok => 3,
            Self::Notfound => 2,
            _ => 1,
        }
    }

    fn stops(self) -> bool {
        matches!(self, Self::Reject | Self::Fail | Self::Handled)
    }
}

fn load_file(lua: &Lua, file: &std::path::Path) -> mlua::Result<LuaValue> {
    let src = std::fs::read(file)
        .map_err(|e| mlua::Error::runtime(format!("cannot read {}: {e}", file.display())))?;
    lua.load(src)
        .set_name(format!("@{}", file.display()))
        .call(())
}

fn load_policy(
    lua: &Lua,
    require: &Function,
    name: &str,
    source: &Source,
) -> mlua::Result<LuaValue> {
    match source {
        Source::Script(file) => load_file(lua, file),
        Source::Preset {
            module,
            config,
            extend,
        } => {
            let build: Function = require.call(module.as_str())?;
            let cfg = stdlib::toml_to_lua(lua, &toml::Value::Table(config.clone()))?;
            let policy: LuaValue = build.call((cfg.clone(), name))?;
            match extend {
                Some(file) => {
                    let ext: Function = match load_file(lua, file)? {
                        LuaValue::Function(f) => f,
                        _ => {
                            return Err(mlua::Error::runtime(format!(
                                "{} must return function(policy, config)",
                                file.display()
                            )));
                        }
                    };
                    let changed: LuaValue = ext.call((policy.clone(), cfg))?;
                    Ok(if changed.is_nil() { policy } else { changed })
                }
                None => Ok(policy),
            }
        }
    }
}

fn functions(t: &Table, key: &str) -> mlua::Result<Vec<Function>> {
    match t.get::<Option<Table>>(key)? {
        Some(list) => list.sequence_values::<Function>().collect(),
        None => Ok(Vec::new()),
    }
}

impl Vm {
    fn new(inner: &FactoryInner, worker: usize) -> mlua::Result<Self> {
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8 | StdLib::COROUTINE,
            LuaOptions::new(),
        )?;
        lua.set_memory_limit(inner.settings.memory_limit_mb.saturating_mul(1024 * 1024))?;
        // Requests create a few short-lived tables each; the generational collector
        // handles that pattern with far less work than the incremental one.
        lua.gc_set_mode(mlua::state::GcMode::Generational(
            mlua::state::GcGenParams::default(),
        ));
        lua.set_app_data(Phase::Loading);
        lua.set_app_data(crate::cache::StateDir(inner.settings.state_dir.clone()));
        lua.set_app_data(inner.pg.clone());
        if let Some(e) = &inner.eap {
            lua.set_app_data(e.clone());
        }
        lua.set_app_data(crate::pg::ValidateSql(worker == 0));
        stdlib::install(&lua, &inner.settings.path, &inner.settings.config)?;
        let clock: Rc<Cell<Option<StepClock>>> = Rc::new(Cell::new(None));
        let hook_clock = clock.clone();
        lua.set_global_hook(
            HookTriggers::new().every_nth_instruction(HOOK_EVERY),
            move |_, _| {
                // Outside a step (loading, init) there is no deadline.
                let Some(mut c) = hook_clock.get() else {
                    return Ok(VmState::Continue);
                };
                let now = Instant::now();
                if now >= c.deadline + KILL_GRACE {
                    return Err(mlua::Error::runtime("deadline exceeded"));
                }
                // Still flagged: the last yield was skipped because Lua runs inside a C
                // call (e.g. a table.sort comparator) and this step is blocking the worker.
                if c.yielded && now.duration_since(c.last_yield) >= NON_YIELDING_LIMIT {
                    return Err(mlua::Error::runtime(
                        "step ran too long inside a non-yieldable call (C function or metamethod)",
                    ));
                }
                // A hook yield cannot be caught by pcall; the step's timeout ends it.
                if !c.yielded && (now >= c.deadline || now.duration_since(c.last_yield) >= SLICE) {
                    c.last_yield = now;
                    c.yielded = true;
                    hook_clock.set(Some(c));
                    return Ok(VmState::Yield);
                }
                Ok(VmState::Continue)
            },
        )?;

        let require: Function = lua.globals().get("require")?;
        let radius: Table = require.call("radius")?;
        let make_policy: Function = radius.get("policy")?;
        let builtin_auth: Table = radius.get("auth")?;

        let lua_deadline = inner
            .deadline
            .saturating_sub(DEADLINE_MARGIN)
            .max(Duration::from_millis(50));
        let mut policies = HashMap::new();
        for (name, source) in &inner.policies {
            let returned = load_policy(&lua, &require, name, source)
                .map_err(|e| mlua::Error::runtime(format!("policy {name}: {e}")))?;
            let t: Table = make_policy
                .call(returned)
                .map_err(|e| mlua::Error::runtime(format!("policy {name}: {e}")))?;
            let on_fail = match t.get::<Option<String>>("on_fail")?.as_deref() {
                Some("reject") => OnFail::Reject,
                _ => OnFail::Drop,
            };
            let deadline = match t.get::<Option<u64>>("deadline_ms")? {
                Some(ms) => Duration::from_millis(ms).min(lua_deadline),
                None => lua_deadline,
            };
            if let Some(init) = t.get::<Option<Function>>("init")? {
                let ctx = lua.create_table()?;
                ctx.raw_set("worker", worker)?;
                ctx.raw_set("policy", name.as_str())?;
                init.call::<()>(ctx)
                    .map_err(|e| mlua::Error::runtime(format!("policy {name}: init: {e}")))?;
            }
            policies.insert(
                name.clone(),
                Rc::new(PolicyDef {
                    name: name.clone(),
                    preprocess: functions(&t, "preprocess")?,
                    authorize: functions(&t, "authorize")?,
                    authenticate: t.get("authenticate")?,
                    post_auth: functions(&t, "post_auth")?,
                    reject: functions(&t, "reject")?,
                    notfound: functions(&t, "notfound")?,
                    accounting: functions(&t, "accounting")?,
                    finally: functions(&t, "finally")?,
                    shutdown: t.get("shutdown")?,
                    on_fail,
                    deadline,
                }),
            );
        }

        // State leaks through accidental globals; after loading, new globals are errors.
        lua.load(
            r#"setmetatable(_G, { __newindex = function(_, k)
                error("assignment to undeclared global '" .. tostring(k) .. "' (use local)", 2)
            end })"#,
        )
        .set_name("=freeze")
        .exec()?;
        lua.set_app_data(Phase::Serving);

        let accept_ptr = builtin_auth.get::<Function>("accept")?.to_pointer();
        let req_mt = crate::request::req_metatable(&lua)?;
        Ok(Self {
            req_mt,
            lua,
            clock,
            pool: RefCell::new(Vec::new()),
            policies,
            builtin_auth,
            accept_ptr,
        })
    }

    async fn run(self: Rc<Self>, req: Request) -> Outcome {
        let Some(p) = self.policies.get(&*req.policy).cloned() else {
            return Outcome::Drop(format!("no Lua policy {}", req.policy));
        };
        let code = req.code;
        let deadline = req.received + p.deadline;
        let st: Shared = Rc::new(RefCell::new(ReqState {
            req,
            reply: Vec::new(),
            deadline,
            defers: Vec::new(),
            reject_keep: Vec::new(),
        }));
        let (ud, control) = match wrap(&self.lua, st.clone(), &self.req_mt) {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(target: "xradius::lua", policy = %p.name, error = %e, "cannot build request object");
                return Outcome::Drop("internal error".into());
            }
        };
        let run = Run {
            vm: &self,
            p: &p,
            st: &st,
            ud: &ud,
            control: &control,
            deadline,
        };
        let outcome = match code {
            Code::ACCESS_REQUEST => run.access().await,
            Code::ACCOUNTING_REQUEST => run.accounting().await,
            other => Outcome::Drop(format!("{other} is not handled by Lua policies")),
        };
        run.stage("finally", &p.finally).await;

        let defers = std::mem::take(&mut st.borrow_mut().defers);
        if !defers.is_empty() {
            let vm = self.clone();
            tokio::task::spawn_local(async move {
                let deadline = Instant::now() + DEFER_BUDGET;
                for f in defers {
                    let rc = vm.step(&p.name, "defer", &f, &ud, deadline).await;
                    if rc == Rcode::Fail {
                        tracing::warn!(target: "xradius::lua", policy = %p.name, "deferred step failed");
                    }
                }
            });
        }
        outcome
    }

    /// Runs one step as its own coroutine under the deadline.
    async fn step(
        &self,
        policy: &str,
        stage: &str,
        f: &Function,
        ud: &Table,
        deadline: Instant,
    ) -> Rcode {
        let result = async {
            let pooled = self.pool.borrow_mut().pop();
            let thread = match pooled {
                Some(t) if t.reset(f.clone()).is_ok() => t,
                _ => self.lua.create_thread(f.clone())?,
            };
            let clock = Cell::new(StepClock {
                deadline,
                last_yield: Instant::now(),
                yielded: false,
            });
            let mut fut = std::pin::pin!(thread.clone().into_async::<LuaValue>(ud.clone())?);
            // Set after a time-slice yield; see below.
            let after_slice = Cell::new(false);
            let run = async {
                loop {
                    let polled = std::future::poll_fn(|cx| {
                        // The global hook reads this step's clock while Lua runs.
                        // Save the clock of an enclosing step (EAP runs inner policies
                        // from inside a step) and restore it afterwards.
                        let outer = self.clock.replace(Some(clock.get()));
                        let r = fut.as_mut().poll(cx);
                        if let Some(c) = self.clock.replace(outer) {
                            clock.set(c);
                        }
                        match r {
                            Poll::Ready(v) => Poll::Ready(Some(v)),
                            Poll::Pending if clock.get().yielded => {
                                let mut c = clock.get();
                                c.yielded = false;
                                clock.set(c);
                                after_slice.set(true);
                                Poll::Ready(None)
                            }
                            Poll::Pending => {
                                // A slice yield can land in mlua's async wrapper between
                                // polling a Rust future and yielding "pending". If that
                                // future completed during the pause, its wake-up is gone
                                // and the resumed wrapper would wait forever (until the
                                // deadline). One extra wake makes it poll the future again.
                                if after_slice.replace(false) {
                                    cx.waker().wake_by_ref();
                                }
                                Poll::Pending
                            }
                        }
                    })
                    .await;
                    match polled {
                        Some(v) => return v,
                        // After a time-slice yield, leave the run queue briefly: a task that
                        // re-wakes at once keeps the LocalSet from picking up new requests.
                        None => tokio::time::sleep(SLICE_PAUSE).await,
                    }
                }
            };
            let r = match tokio::time::timeout_at(deadline.into(), run).await {
                Ok(r) => r,
                Err(_) => Err(mlua::Error::runtime("deadline exceeded")),
            };
            // Only cleanly finished coroutines are reused; resetting one that died in an
            // error (or was cut off) would hand that error to the next step.
            if r.is_ok() && thread.is_finished() {
                let mut pool = self.pool.borrow_mut();
                if pool.len() < THREAD_POOL {
                    pool.push(thread);
                }
            }
            r
        }
        .await;
        match result {
            Ok(v) => Rcode::parse(&v).unwrap_or_else(|| {
                tracing::error!(target: "xradius::lua", policy, stage, value = ?v, "step returned an invalid return code");
                Rcode::Fail
            }),
            Err(e) => {
                tracing::error!(target: "xradius::lua", policy, stage, error = %e, "step failed");
                Rcode::Fail
            }
        }
    }
}

struct Run<'a> {
    vm: &'a Vm,
    p: &'a PolicyDef,
    st: &'a Shared,
    ud: &'a Table,
    control: &'a Table,
    deadline: Instant,
}

impl Run<'_> {
    async fn stage(&self, name: &str, steps: &[Function]) -> Rcode {
        let mut result = Rcode::Noop;
        for f in steps {
            let rc = self
                .vm
                .step(&self.p.name, name, f, self.ud, self.deadline)
                .await;
            if rc.stops() {
                return rc;
            }
            if rc.rank() > result.rank() {
                result = rc;
            }
        }
        result
    }

    fn reply(&self) -> Vec<xradius_proto::Avp> {
        self.st.borrow().reply.clone()
    }

    /// Outcome for a stage result that ends processing, if it does.
    async fn terminal(&self, rc: Rcode) -> Option<Outcome> {
        match rc {
            Rcode::Reject => Some(self.reject().await),
            Rcode::Fail => Some(self.fail().await),
            Rcode::Handled => Some(self.handled()),
            _ => None,
        }
    }

    async fn access(&self) -> Outcome {
        let rc = self.stage("preprocess", &self.p.preprocess).await;
        if let Some(o) = self.terminal(rc).await {
            return o;
        }
        let rc = self.stage("authorize", &self.p.authorize).await;
        if rc == Rcode::Notfound {
            // Side effects only (e.g. report to a portal); they must not delay the reject.
            self.st
                .borrow_mut()
                .defers
                .extend(self.p.notfound.iter().cloned());
            return self.reject().await;
        }
        if let Some(o) = self.terminal(rc).await {
            return o;
        }
        match self.authenticate().await {
            Rcode::Ok | Rcode::Updated => {}
            rc @ (Rcode::Fail | Rcode::Handled) => {
                return self
                    .terminal(rc)
                    .await
                    .unwrap_or_else(|| Outcome::Drop(String::new()));
            }
            _ => return self.reject().await,
        }
        let rc = self.stage("post_auth", &self.p.post_auth).await;
        if let Some(o) = self.terminal(rc).await {
            return o;
        }
        Outcome::Accept(self.reply())
    }

    async fn authenticate(&self) -> Rcode {
        let auth_type = match self.control.get::<Option<String>>("auth_type") {
            Ok(Some(t)) => t,
            Ok(None) => match self.inferred_auth_type() {
                Some(t) => t.to_string(),
                None => {
                    tracing::debug!(target: "xradius::lua", policy = %self.p.name, "no control.auth_type; rejecting");
                    return Rcode::Reject;
                }
            },
            Err(e) => {
                tracing::error!(target: "xradius::lua", policy = %self.p.name, error = %e, "control.auth_type must be a string");
                return Rcode::Fail;
            }
        };
        let custom = self
            .p
            .authenticate
            .as_ref()
            .and_then(|t| t.get::<Option<Function>>(auth_type.as_str()).ok().flatten());
        let f = match custom {
            Some(f) => f,
            None => match self
                .vm
                .builtin_auth
                .get::<Option<Function>>(auth_type.as_str())
            {
                Ok(Some(f)) => f,
                _ => {
                    tracing::error!(target: "xradius::lua", policy = %self.p.name, auth_type, "no authenticator for this auth_type");
                    return Rcode::Fail;
                }
            },
        };
        // The built-in `accept` always says ok; no coroutine needed.
        if f.to_pointer() == self.vm.accept_ptr {
            return Rcode::Ok;
        }
        self.vm
            .step(&self.p.name, "authenticate", &f, self.ud, self.deadline)
            .await
    }

    /// PAP or CHAP when a cleartext password is known and the request carries one.
    fn inferred_auth_type(&self) -> Option<&'static str> {
        let s = self.st.borrow();
        if s.req.get("EAP-Message").is_some() {
            return Some("eap");
        }
        let known = |k: &str| self.control.get::<LuaValue>(k).is_ok_and(|v| !v.is_nil());
        if s.req.get("MS-CHAP2-Response").is_some()
            && (known("cleartext_password") || known("nt_hash"))
        {
            return Some("mschap");
        }
        if !known("cleartext_password") {
            return None;
        }
        if s.req.get("User-Password").is_some() {
            Some("pap")
        } else if s.req.get("CHAP-Password").is_some() {
            Some("chap")
        } else {
            None
        }
    }

    async fn reject(&self) -> Outcome {
        // Attributes prepared for an accept (VLAN, ...) never go out in a reject.
        {
            let mut s = self.st.borrow_mut();
            s.reply.clear();
            let keep = std::mem::take(&mut s.reject_keep);
            s.reply.extend(keep);
        }
        if self.stage("reject", &self.p.reject).await == Rcode::Handled {
            return self.handled();
        }
        Outcome::Reject(self.reply())
    }

    async fn fail(&self) -> Outcome {
        match self.p.on_fail {
            OnFail::Drop => Outcome::Drop("policy failed".into()),
            OnFail::Reject => self.reject().await,
        }
    }

    /// A step built the reply itself; `control.response` says which packet to send.
    fn handled(&self) -> Outcome {
        let response = self
            .control
            .get::<Option<String>>("response")
            .ok()
            .flatten();
        if response.as_deref() == Some("challenge") {
            self.save_state();
        }
        match response.as_deref() {
            Some("accept") => Outcome::Accept(self.reply()),
            Some("reject") => Outcome::Reject(self.reply()),
            Some("challenge") => Outcome::Challenge(self.reply()),
            Some("drop") => Outcome::Drop("dropped by policy".into()),
            other => {
                tracing::error!(target: "xradius::lua", policy = %self.p.name, response = ?other, "step returned handled without a valid control.response");
                Outcome::Drop("handled without response".into())
            }
        }
    }

    /// Keeps a non-empty `req.state` for the next round and adds its State, unless the
    /// step already set one (EAP does).
    fn save_state(&self) {
        use mlua::LuaSerdeExt;
        let Ok(LuaValue::Table(t)) = self.ud.raw_get::<LuaValue>("state") else {
            return;
        };
        if t.pairs::<LuaValue, LuaValue>().next().is_none() {
            return;
        }
        let mut s = self.st.borrow_mut();
        let Some(id) = s.req.dict.attr("State").map(|d| d.id) else {
            return;
        };
        if s.reply.iter().any(|a| a.id == id) {
            return;
        }
        match self
            .vm
            .lua
            .from_value::<serde_json::Value>(LuaValue::Table(t))
        {
            Ok(v) => {
                let key = crate::request::save_challenge_state(v);
                s.reply.push(xradius_proto::Avp::new(
                    id,
                    xradius_proto::Value::Bytes(key.to_vec()),
                ));
            }
            Err(e) => {
                tracing::error!(target: "xradius::lua", policy = %self.p.name, error = %e, "req.state cannot be kept (JSON-like values only)");
            }
        }
    }

    async fn accounting(&self) -> Outcome {
        let rc = self.stage("preprocess", &self.p.preprocess).await;
        if matches!(rc, Rcode::Reject | Rcode::Fail) {
            return Outcome::Drop("accounting preprocess failed".into());
        }
        // Without a response the NAS retries, so failures to store are never acknowledged.
        match self.stage("accounting", &self.p.accounting).await {
            Rcode::Reject | Rcode::Fail => Outcome::Drop("accounting failed".into()),
            _ => Outcome::AccountingResponse(self.reply()),
        }
    }
}

struct LuaPolicy {
    vm: Rc<Vm>,
}

impl crate::eap::InnerRun for Vm {
    fn run_inner(self: Rc<Self>, req: Request) -> LocalBoxFuture<'static, Outcome> {
        Box::pin(self.run(req))
    }
}

impl Policy for LuaPolicy {
    fn handle<'a>(&'a self, req: &'a Request) -> LocalBoxFuture<'a, Outcome> {
        Box::pin(self.vm.clone().run(req.clone()))
    }
}
