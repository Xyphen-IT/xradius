//! IO runtime, load-phase checks, and the small modules `json`, `crypto` and `ip`.

use std::future::Future;
use std::net::IpAddr;
use std::sync::OnceLock;

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::IpNet;
use mlua::{Lua, LuaSerdeExt, Table, Value as LuaValue};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Runtime for outbound I/O (HTTP), shared by all workers. Worker runtimes are
/// single-threaded and per worker; connection pools must outlive and span them.
fn io_runtime() -> mlua::Result<&'static tokio::runtime::Runtime> {
    static IO: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    IO.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("xradius-lua-io")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| mlua::Error::runtime(format!("cannot start IO runtime: {e}")))
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `f` on the IO runtime. Dropping the returned future (request deadline)
/// cancels the work.
pub(crate) async fn spawn_io<F, T>(f: F) -> mlua::Result<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut task = AbortOnDrop(io_runtime()?.spawn(f));
    (&mut task.0)
        .await
        .map_err(|e| mlua::Error::runtime(format!("IO task failed: {e}")))
}

/// Starts `f` on the IO runtime without waiting for it.
pub(crate) fn spawn_detached<F>(f: F) -> mlua::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    io_runtime()?.spawn(f);
    Ok(())
}

/// Whether the VM is still loading scripts. Clients, caches and metrics may only be
/// created then, so a request never pays for (or leaks) them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Loading,
    Serving,
}

pub(crate) fn ensure_loading(lua: &Lua, what: &str) -> mlua::Result<()> {
    match lua.app_data_ref::<Phase>().map(|p| *p) {
        Some(Phase::Serving) => Err(mlua::Error::runtime(format!(
            "{what} can only be created while the policy loads (top level or init), not per request"
        ))),
        _ => Ok(()),
    }
}

/// `{ kind = ..., message = ... }`, the error value of stdlib calls.
pub(crate) fn error_table(
    lua: &Lua,
    kind: &str,
    message: impl Into<String>,
) -> mlua::Result<LuaValue> {
    let t = lua.create_table()?;
    t.raw_set("kind", kind)?;
    t.raw_set("message", message.into())?;
    let mt = lua.create_table()?;
    mt.raw_set(
        "__tostring",
        lua.create_function(|_, t: Table| {
            Ok(format!(
                "{}: {}",
                t.raw_get::<String>("kind")?,
                t.raw_get::<String>("message")?
            ))
        })?,
    )?;
    t.set_metatable(Some(mt))?;
    Ok(LuaValue::Table(t))
}

pub(crate) fn json_decode(lua: &Lua, text: &[u8]) -> mlua::Result<LuaValue> {
    let v: serde_json::Value = serde_json::from_slice(text)
        .map_err(|e| mlua::Error::runtime(format!("invalid JSON: {e}")))?;
    lua.to_value(&v)
}

pub(crate) fn json_encode(lua: &Lua, v: LuaValue) -> mlua::Result<String> {
    let v: serde_json::Value = lua.from_value(v)?;
    serde_json::to_string(&v).map_err(|e| mlua::Error::runtime(e.to_string()))
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let g = lua.globals();

    let json = lua.create_table()?;
    json.raw_set(
        "encode",
        lua.create_function(|lua, v: LuaValue| json_encode(lua, v))?,
    )?;
    json.raw_set(
        "decode",
        lua.create_function(|lua, s: mlua::LuaString| json_decode(lua, &s.as_bytes()))?,
    )?;
    json.raw_set("null", lua.null())?;
    g.raw_set("json", json)?;

    let crypto = lua.create_table()?;
    crypto.raw_set(
        "sha256",
        lua.create_function(|lua, (s, raw): (mlua::LuaString, Option<bool>)| {
            digest_out(lua, &Sha256::digest(&*s.as_bytes()), raw)
        })?,
    )?;
    crypto.raw_set(
        "md5",
        lua.create_function(|lua, (s, raw): (mlua::LuaString, Option<bool>)| {
            digest_out(lua, &xradius_proto::crypto::md5(&[&s.as_bytes()]), raw)
        })?,
    )?;
    crypto.raw_set(
        "hmac_sha256",
        lua.create_function(
            |lua, (key, msg, raw): (mlua::LuaString, mlua::LuaString, Option<bool>)| {
                let mut m = Hmac::<Sha256>::new_from_slice(&key.as_bytes())
                    .map_err(|e| mlua::Error::runtime(e.to_string()))?;
                m.update(&msg.as_bytes());
                digest_out(lua, &m.finalize().into_bytes(), raw)
            },
        )?,
    )?;
    crypto.raw_set(
        "random",
        lua.create_function(|lua, n: usize| {
            if n > 4096 {
                return Err(mlua::Error::runtime("crypto.random: at most 4096 bytes"));
            }
            let bytes: Vec<u8> = (0..n).map(|_| rand::random::<u8>()).collect();
            lua.create_string(bytes)
        })?,
    )?;
    crypto.raw_set(
        "constant_time_eq",
        lua.create_function(|_, (a, b): (mlua::LuaString, mlua::LuaString)| {
            Ok(bool::from(a.as_bytes().ct_eq(&b.as_bytes())))
        })?,
    )?;
    crypto.raw_set(
        "hex",
        lua.create_function(|_, s: mlua::LuaString| Ok(hex(&s.as_bytes())))?,
    )?;
    crypto.raw_set(
        "unhex",
        lua.create_function(|lua, s: String| {
            let bytes = (0..s.len())
                .step_by(2)
                .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                .collect::<Option<Vec<u8>>>();
            match bytes {
                Some(b) if s.len().is_multiple_of(2) => Ok(LuaValue::String(lua.create_string(b)?)),
                _ => Ok(LuaValue::Nil),
            }
        })?,
    )?;
    crypto.raw_set(
        "base64",
        lua.create_function(|_, s: mlua::LuaString| {
            Ok(base64::engine::general_purpose::STANDARD.encode(&*s.as_bytes()))
        })?,
    )?;
    crypto.raw_set(
        "unbase64",
        lua.create_function(|lua, s: String| {
            match base64::engine::general_purpose::STANDARD.decode(s.trim()) {
                Ok(b) => Ok(LuaValue::String(lua.create_string(b)?)),
                Err(_) => Ok(LuaValue::Nil),
            }
        })?,
    )?;
    g.raw_set("crypto", crypto)?;

    let ip = lua.create_table()?;
    ip.raw_set(
        "parse",
        lua.create_function(|_, s: String| {
            Ok(s.trim().parse::<IpAddr>().ok().map(|a| a.to_string()))
        })?,
    )?;
    ip.raw_set(
        "in_cidr",
        lua.create_function(|_, (addr, nets): (String, LuaValue)| {
            let Ok(addr) = addr.trim().parse::<IpAddr>() else {
                return Ok(false);
            };
            let list: Vec<String> = match nets {
                LuaValue::Table(t) => t.sequence_values::<String>().collect::<mlua::Result<_>>()?,
                LuaValue::String(s) => vec![s.to_str()?.to_string()],
                _ => {
                    return Err(mlua::Error::runtime(
                        "ip.in_cidr: expected a CIDR or a list",
                    ));
                }
            };
            for n in list {
                let net: IpNet = n
                    .parse()
                    .map_err(|_| mlua::Error::runtime(format!("ip.in_cidr: bad CIDR {n:?}")))?;
                if net.contains(&addr) {
                    return Ok(true);
                }
            }
            Ok(false)
        })?,
    )?;
    g.raw_set("ip", ip)?;
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest_out(lua: &Lua, d: &[u8], raw: Option<bool>) -> mlua::Result<LuaValue> {
    Ok(LuaValue::String(if raw.unwrap_or(false) {
        lua.create_string(d)?
    } else {
        lua.create_string(hex(d))?
    }))
}
