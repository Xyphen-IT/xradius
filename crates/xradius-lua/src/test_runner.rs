//! `xradiusd test`: runs `*_test.lua` files against the configured policies, without
//! a network.
//!
//! ```lua
//! test("known MAC gets VLAN 120", function()
//!   local r = request("mab", { ["User-Name"] = "aabbccddeeff" }, { client = { nas_type = "fs" } })
//!   assert(r.code == "Access-Accept", r.code)
//!   assert(r.reply["Tunnel-Private-Group-Id"] == "120")
//! end)
//! ```

use std::cell::RefCell;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mlua::{Function, Lua, LuaOptions, StdLib, Table, Value as LuaValue};
use xradius_core::config::MaPolicy;
use xradius_core::{Client, Outcome, Policy, Request};
use xradius_proto::{Avp, Code, Dictionary, SharedSecret};

use crate::request::{from_lua, lookup, split_tag, to_lua};
use crate::{LuaPolicyFactory, stdlib};

const TEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Result of one `test(name, fn)`.
#[derive(Debug, Clone)]
pub struct TestResult {
    pub name: String,
    /// `None` when the test passed.
    pub error: Option<String>,
}

impl LuaPolicyFactory {
    /// `*_test.lua` files in the search path.
    pub fn test_files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for dir in &self.settings().path {
            collect_tests(dir, &mut out);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Runs one test file. `policy` serves the `request()` calls; it must have been
    /// created on this thread, inside a `LocalSet`.
    pub async fn run_test_file(
        &self,
        policy: Rc<dyn Policy>,
        dict: Arc<Dictionary>,
        file: &Path,
    ) -> Result<Vec<TestResult>, String> {
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8 | StdLib::COROUTINE,
            LuaOptions::new(),
        )
        .map_err(|e| e.to_string())?;
        let tests = Rc::new(RefCell::new(Vec::<(String, Function)>::new()));
        self.prepare(&lua, policy, dict, tests.clone())
            .map_err(|e| e.to_string())?;
        let src = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        lua.load(src)
            .set_name(format!("@{}", file.display()))
            .exec()
            .map_err(|e| e.to_string())?;

        let mut results = Vec::new();
        let tests = std::mem::take(&mut *tests.borrow_mut());
        for (name, f) in tests {
            let run = async {
                let thread = lua.create_thread(f)?;
                thread.into_async::<()>(())?.await
            };
            let error = match tokio::time::timeout(TEST_TIMEOUT, run).await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(_) => Some(format!("timed out after {TEST_TIMEOUT:?}")),
            };
            results.push(TestResult { name, error });
        }
        Ok(results)
    }

    fn prepare(
        &self,
        lua: &Lua,
        policy: Rc<dyn Policy>,
        dict: Arc<Dictionary>,
        tests: Rc<RefCell<Vec<(String, Function)>>>,
    ) -> mlua::Result<()> {
        let s = self.settings();
        lua.set_app_data(self.pg_configs());
        stdlib::install(lua, &s.path, &s.config)?;
        let g = lua.globals();
        g.raw_set(
            "test",
            lua.create_function(move |_, (name, f): (String, Function)| {
                tests.borrow_mut().push((name, f));
                Ok(())
            })?,
        )?;
        g.raw_set(
            "request",
            lua.create_async_function(
                move |lua, (name, attrs, opts): (String, Table, Option<Table>)| {
                    let policy = policy.clone();
                    let dict = dict.clone();
                    async move {
                        let req = build_request(&dict, &name, &attrs, opts.as_ref())?;
                        let outcome = policy.handle(&req).await;
                        outcome_table(&lua, &dict, outcome)
                    }
                },
            )?,
        )?;
        Ok(())
    }
}

fn collect_tests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_tests(&p, out);
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("_test.lua"))
        {
            out.push(p);
        }
    }
}

fn build_request(
    dict: &Arc<Dictionary>,
    policy: &str,
    attrs: &Table,
    opts: Option<&Table>,
) -> mlua::Result<Request> {
    let mut attributes = Vec::new();
    for pair in attrs.pairs::<String, LuaValue>() {
        let (key, value) = pair?;
        let (name, tag) = split_tag(&key)?;
        let def = lookup(dict, name)?;
        let values = match value {
            LuaValue::Table(t) => t
                .sequence_values::<LuaValue>()
                .collect::<mlua::Result<_>>()?,
            v => vec![v],
        };
        for v in values {
            let v = from_lua(dict, def, v)?;
            attributes.push(match tag {
                Some(t) => Avp::tagged(def.id, t, v),
                None => Avp::new(def.id, v),
            });
        }
    }

    let opt = |k: &str| -> mlua::Result<LuaValue> { opts.map_or(Ok(LuaValue::Nil), |o| o.get(k)) };
    let code = match opt("type")? {
        LuaValue::String(s) => match &*s.to_str()? {
            "Access-Request" => Code::ACCESS_REQUEST,
            "Accounting-Request" => Code::ACCOUNTING_REQUEST,
            other => return Err(mlua::Error::runtime(format!("unsupported type {other}"))),
        },
        _ if lookup(dict, "Acct-Status-Type")
            .is_ok_and(|d| attributes.iter().any(|a| a.id == d.id)) =>
        {
            Code::ACCOUNTING_REQUEST
        }
        _ => Code::ACCESS_REQUEST,
    };
    let src: SocketAddr = match opt("src")? {
        LuaValue::String(s) => s
            .to_str()?
            .parse()
            .map_err(|e| mlua::Error::runtime(format!("src: {e}")))?,
        _ => SocketAddr::from(([192, 0, 2, 1], 50000)),
    };

    let mut client = Client::new(
        "test",
        SharedSecret::new(*b"test-secret"),
        MaPolicy::Optional,
    );
    if let LuaValue::Table(c) = opt("client")? {
        if let Some(n) = c.get::<Option<String>>("name")? {
            client.name = n;
        }
        client.nas_type = c.get("nas_type")?;
        if let Some(tags) = c.get::<Option<Vec<String>>>("tags")? {
            client.tags = tags;
        }
    }
    Ok(Request {
        code,
        identifier: 0,
        authenticator: [0; 16],
        src,
        listener: Arc::from("test"),
        policy: Arc::from(policy),
        client: Arc::new(client),
        dict: dict.clone(),
        attributes,
        received: Instant::now(),
    })
}

fn outcome_table(lua: &Lua, dict: &Dictionary, outcome: Outcome) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    let (code, avps) = match outcome {
        Outcome::Accept(a) => ("Access-Accept", a),
        Outcome::Reject(a) => ("Access-Reject", a),
        Outcome::Challenge(a) => ("Access-Challenge", a),
        Outcome::AccountingResponse(a) => ("Accounting-Response", a),
        Outcome::Drop(reason) => {
            t.raw_set("reason", reason)?;
            ("drop", Vec::new())
        }
    };
    t.raw_set("code", code)?;
    // reply[name] is the first value; reply_all lists every attribute with its tag.
    let reply = lua.create_table()?;
    let all = lua.create_table()?;
    for a in &avps {
        let name = dict.attr_by_id(a.id).map_or_else(
            || format!("{}.{}", a.id.vendor, a.id.code),
            |d| d.name.clone(),
        );
        let value = to_lua(lua, dict, a)?;
        if reply.raw_get::<LuaValue>(name.as_str())?.is_nil() {
            reply.raw_set(name.as_str(), value.clone())?;
        }
        let item = lua.create_table()?;
        item.raw_set("name", name)?;
        item.raw_set("value", value)?;
        item.raw_set("tag", a.tag)?;
        all.raw_push(item)?;
    }
    t.raw_set("reply", reply)?;
    t.raw_set("reply_all", all)?;
    Ok(t)
}
