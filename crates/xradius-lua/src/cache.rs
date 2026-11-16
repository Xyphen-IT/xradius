//! `cache.new { ... }`: caches shared by all workers (by name) that survive reloads.
//!
//! ```lua
//! local macs = cache.new { name = "netbox_mac", ttl = 300, negative_ttl = 60, stale_ttl = 86400 }
//! local value, status, err = macs:fetch(mac, function(key) return lookup(key) end)
//! -- status: "hit" | "miss" | "negative" | "stale" | "error"
//! ```
//!
//! The loader runs in the calling request's coroutine (so its deadline applies). Other
//! requests for the same key, on any worker, wait for that one load. A loader result
//! of `nil` is cached negatively; `nil, err` serves a stale value when one is young
//! enough. Values must be JSON-like (strings, numbers, booleans, tables).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use mlua::{AnyUserData, Lua, LuaSerdeExt, Table, UserData, UserDataMethods, Value as LuaValue};
use serde_json::Value as Json;
use tokio::sync::watch;

use crate::util::ensure_loading;

const CACHE_LUA: &str = r#"
local Cache = {}
Cache.__index = Cache

function Cache:fetch(key, loader)
  local status, value, err = self._h:begin(key)
  if status ~= "lead" then return value, status, err end
  local ok, v, lerr = pcall(loader, key)
  if not ok then lerr = v; v = nil end
  if ok and (v ~= nil or lerr == nil) then
    self._h:finish(key, v)
    if v == nil then return nil, "negative" end
    return v, "miss"
  end
  local stale = self._h:fail(key, tostring(lerr))
  if stale ~= nil then return stale, "stale", lerr end
  return nil, "error", lerr
end

function Cache:get(key) return self._h:get(key) end
function Cache:set(key, value) self._h:finish(key, value) end
function Cache:delete(key) self._h:delete(key) end

return function(h) return setmetatable({ _h = h }, Cache) end
"#;

#[derive(Debug, Clone, PartialEq)]
struct Options {
    persist: bool,
    max_entries: u64,
    ttl: Duration,
    negative_ttl: Duration,
    stale_ttl: Duration,
    load_timeout: Duration,
}

#[derive(Debug)]
struct Entry {
    /// `None`: negative entry (the loader found nothing).
    value: Option<Json>,
    fresh_until: Instant,
    stale_until: Instant,
    /// Unix time when loaded, for persistence.
    wall: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `[lua] state_dir`, handed to the VM as app data.
#[derive(Debug, Clone)]
pub(crate) struct StateDir(pub Option<std::path::PathBuf>);

#[derive(Debug, Clone)]
enum Landed {
    Value(Option<Json>),
    Error(String),
}

#[derive(Debug)]
struct Flight {
    tx: watch::Sender<Option<Landed>>,
    /// A leader that died (request deadline) is replaced after this.
    expires: Instant,
}

#[derive(Debug)]
struct Shared {
    opts: Options,
    store: moka::sync::Cache<String, Arc<Entry>>,
    flights: Mutex<HashMap<String, Flight>>,
    file: Option<std::path::PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    v: u32,
    entries: Vec<SnapEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SnapEntry {
    k: String,
    v: Json,
    t: u64,
}

/// Writes every persistent cache to disk. Called periodically and at shutdown.
pub fn flush_caches() {
    let caches: Vec<Arc<Shared>> = lock(registry()).values().cloned().collect();
    for c in caches {
        c.snapshot();
    }
}

/// Drops `key` from every cache (or only from caches whose name starts with
/// `prefix`), so the next lookup goes to the source. Returns how many entries went.
pub fn invalidate(key: &str, prefix: Option<&str>) -> usize {
    let caches: Vec<(String, Arc<Shared>)> = lock(registry())
        .iter()
        .map(|(n, c)| (n.clone(), c.clone()))
        .collect();
    let mut n = 0;
    for (name, c) in caches {
        if prefix.is_some_and(|p| !name.starts_with(p)) {
            continue;
        }
        if c.store.contains_key(key) {
            c.store.invalidate(key);
            n += 1;
        }
    }
    n
}

fn start_flusher() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("xradius-cache-flush".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                    flush_caches();
                }
            });
    });
}

fn registry() -> &'static Mutex<HashMap<String, Arc<Shared>>> {
    static CACHES: OnceLock<Mutex<HashMap<String, Arc<Shared>>>> = OnceLock::new();
    CACHES.get_or_init(Default::default)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    fn new(opts: Options, file: Option<std::path::PathBuf>) -> Self {
        let keep = opts.ttl.max(opts.negative_ttl).max(opts.stale_ttl);
        let s = Self {
            store: moka::sync::Cache::builder()
                .max_capacity(opts.max_entries)
                .time_to_live(keep.max(Duration::from_secs(1)))
                .build(),
            opts,
            flights: Mutex::new(HashMap::new()),
            file,
        };
        s.restore();
        s
    }

    fn fresh(&self, e: &Entry, now: Instant) -> bool {
        now < e.fresh_until
    }

    fn stale(&self, key: &str, now: Instant) -> Option<Json> {
        let e = self.store.get(key)?;
        let v = e.value.clone()?;
        (now < e.stale_until).then_some(v)
    }

    fn insert(&self, key: &str, value: Option<Json>) {
        let now = Instant::now();
        let ttl = if value.is_some() {
            self.opts.ttl
        } else {
            self.opts.negative_ttl
        };
        self.store.insert(
            key.to_string(),
            Arc::new(Entry {
                value,
                fresh_until: now + ttl,
                stale_until: now + self.opts.stale_ttl.max(ttl),
                wall: unix_now(),
            }),
        );
    }

    /// Loads a snapshot; every entry comes back as stale (usable only when the
    /// loader fails), so a restart during an outage keeps last-known-good answers.
    fn restore(&self) {
        let Some(file) = &self.file else { return };
        let Ok(text) = std::fs::read(file) else {
            return;
        };
        let Ok(snap) = serde_json::from_slice::<Snapshot>(&text) else {
            tracing::warn!(file = %file.display(), "ignoring unreadable cache snapshot");
            return;
        };
        let (now, wall) = (Instant::now(), unix_now());
        let mut n = 0;
        for e in snap.entries {
            let age = Duration::from_secs(wall.saturating_sub(e.t));
            let Some(left) = self.opts.stale_ttl.checked_sub(age) else {
                continue;
            };
            self.store.insert(
                e.k,
                Arc::new(Entry {
                    value: Some(e.v),
                    fresh_until: now,
                    stale_until: now + left,
                    wall: e.t,
                }),
            );
            n += 1;
        }
        tracing::info!(file = %file.display(), entries = n, "restored cache snapshot as stale");
    }

    fn snapshot(&self) {
        let Some(file) = &self.file else { return };
        let now = Instant::now();
        let entries: Vec<SnapEntry> = self
            .store
            .iter()
            .filter_map(|(k, e)| {
                let v = e.value.clone()?;
                (now < e.stale_until).then(|| SnapEntry {
                    k: (*k).clone(),
                    v,
                    t: e.wall,
                })
            })
            .collect();
        let tmp = file.with_extension("json.tmp");
        let result = serde_json::to_vec(&Snapshot { v: 1, entries })
            .map_err(std::io::Error::other)
            .and_then(|bytes| std::fs::write(&tmp, bytes))
            .and_then(|()| std::fs::rename(&tmp, file));
        if let Err(e) = result {
            tracing::warn!(file = %file.display(), error = %e, "cannot write cache snapshot");
        }
    }

    fn land(&self, key: &str, landed: Landed) {
        if let Landed::Value(v) = &landed {
            self.insert(key, v.clone());
        }
        if let Some(f) = lock(&self.flights).remove(key) {
            let _ = f.tx.send(Some(landed));
        }
    }
}

enum Begin {
    Hit(Option<Json>),
    Lead,
    Wait(watch::Receiver<Option<Landed>>, Instant),
}

struct Handle(Arc<Shared>);

impl Handle {
    fn begin_once(&self, key: &str) -> Begin {
        let now = Instant::now();
        if let Some(e) = self.0.store.get(key)
            && self.0.fresh(&e, now)
        {
            return Begin::Hit(e.value.clone());
        }
        let mut flights = lock(&self.0.flights);
        match flights.get(key) {
            Some(f) if f.expires > now => Begin::Wait(f.tx.subscribe(), f.expires),
            _ => {
                let (tx, _) = watch::channel(None);
                flights.insert(
                    key.to_string(),
                    Flight {
                        tx,
                        expires: now + self.0.opts.load_timeout,
                    },
                );
                Begin::Lead
            }
        }
    }
}

fn to_lua(lua: &Lua, v: &Option<Json>) -> mlua::Result<LuaValue> {
    match v {
        Some(j) => lua.to_value(j),
        None => Ok(LuaValue::Nil),
    }
}

impl UserData for Handle {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_async_method("begin", |lua, this, key: String| async move {
            let shared = this.0.clone();
            loop {
                match this.begin_once(&key) {
                    Begin::Hit(v) => {
                        let status = if v.is_some() { "hit" } else { "negative" };
                        return Ok((status.to_string(), to_lua(&lua, &v)?, LuaValue::Nil));
                    }
                    Begin::Lead => return Ok(("lead".into(), LuaValue::Nil, LuaValue::Nil)),
                    Begin::Wait(mut rx, expires) => {
                        let landed =
                            tokio::time::timeout_at(expires.into(), rx.wait_for(Option::is_some))
                                .await;
                        match landed.ok().and_then(|r| r.ok().and_then(|g| g.clone())) {
                            Some(Landed::Value(v)) => {
                                let status = if v.is_some() { "hit" } else { "negative" };
                                return Ok((status.into(), to_lua(&lua, &v)?, LuaValue::Nil));
                            }
                            Some(Landed::Error(e)) => {
                                return Ok(match shared.stale(&key, Instant::now()) {
                                    Some(s) => (
                                        "stale".into(),
                                        lua.to_value(&s)?,
                                        LuaValue::String(lua.create_string(&e)?),
                                    ),
                                    None => (
                                        "error".into(),
                                        LuaValue::Nil,
                                        LuaValue::String(lua.create_string(&e)?),
                                    ),
                                });
                            }
                            // Leader gone (sender dropped or load timed out): try again.
                            None => continue,
                        }
                    }
                }
            }
        });
        m.add_method("finish", |lua, this, (key, value): (String, LuaValue)| {
            let v = if value.is_nil() {
                None
            } else {
                Some(lua.from_value::<Json>(value)?)
            };
            this.0.land(&key, Landed::Value(v));
            Ok(())
        });
        m.add_method("fail", |lua, this, (key, err): (String, String)| {
            this.0.land(&key, Landed::Error(err));
            match this.0.stale(&key, Instant::now()) {
                Some(v) => lua.to_value(&v),
                None => Ok(LuaValue::Nil),
            }
        });
        m.add_method("get", |lua, this, key: String| {
            match this.0.store.get(&key) {
                Some(e) if this.0.fresh(&e, Instant::now()) => to_lua(lua, &e.value),
                _ => Ok(LuaValue::Nil),
            }
        });
        m.add_method("delete", |_, this, key: String| {
            this.0.store.invalidate(&key);
            Ok(())
        });
    }
}

fn secs(t: &Table, key: &str, default: f64) -> mlua::Result<Duration> {
    let v = t.get::<Option<f64>>(key)?.unwrap_or(default);
    Duration::try_from_secs_f64(v)
        .map_err(|_| mlua::Error::runtime(format!("cache.new: bad {key}")))
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let wrap: mlua::Function = lua.load(CACHE_LUA).set_name("=cache").call(())?;
    let t = lua.create_table()?;
    t.raw_set(
        "new",
        lua.create_function(move |lua, opts: Table| {
            ensure_loading(lua, "caches")?;
            for pair in opts.pairs::<String, LuaValue>() {
                let (k, _) = pair?;
                if !matches!(
                    k.as_str(),
                    "name"
                        | "max_entries"
                        | "ttl"
                        | "negative_ttl"
                        | "stale_ttl"
                        | "load_timeout"
                        | "persist"
                ) {
                    return Err(mlua::Error::runtime(format!("cache.new: unknown option {k}")));
                }
            }
            let name: String = opts
                .get::<Option<String>>("name")?
                .ok_or_else(|| mlua::Error::runtime("cache.new: name is required"))?;
            let o = Options {
                persist: opts.get::<Option<bool>>("persist")?.unwrap_or(false),
                max_entries: opts.get::<Option<u64>>("max_entries")?.unwrap_or(10_000),
                ttl: secs(&opts, "ttl", 300.0)?,
                negative_ttl: secs(&opts, "negative_ttl", 60.0)?,
                stale_ttl: secs(&opts, "stale_ttl", 0.0)?,
                load_timeout: secs(&opts, "load_timeout", 5.0)?,
            };
            let shared = {
                let mut reg = lock(registry());
                match reg.get(&name) {
                    Some(s) if s.opts == o => s.clone(),
                    existing => {
                        if existing.is_some() {
                            tracing::info!(target: "xradius::lua", cache = %name, "cache options changed; starting empty");
                        }
                        let file = if o.persist {
                            if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
                                return Err(mlua::Error::runtime("cache.new: a persistent cache name may only contain letters, digits, - and _"));
                            }
                            let dir = lua
                                .app_data_ref::<StateDir>()
                                .and_then(|d| d.0.clone())
                                .ok_or_else(|| mlua::Error::runtime("cache.new: persist needs lua.state_dir"))?;
                            start_flusher();
                            Some(dir.join(format!("cache-{name}.json")))
                        } else {
                            None
                        };
                        let s = Arc::new(Shared::new(o, file));
                        reg.insert(name, s.clone());
                        s
                    }
                }
            };
            let h: AnyUserData = lua.create_userdata(Handle(shared))?;
            wrap.call::<Table>(h)
        })?,
    )?;
    lua.globals().raw_set("cache", t)?;
    Ok(())
}
