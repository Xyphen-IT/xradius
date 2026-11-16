//! `proxy.send(pool, req [, opts])`: forwards the request to a `[proxy.pool.<name>]`
//! and takes over the upstream's answer.
//!
//! ```lua
//! local rc, err = proxy.send("eduroam", req, { user_name = stripped })
//! if rc then return "handled" end      -- control.response is set
//! proxy.send("archive", req, { detach = true })   -- accounting copy, not awaited
//! ```
//!
//! Returns `"accept"`, `"reject"`, `"challenge"` or `"accounting"`; the upstream's
//! attributes are added to `req.reply` and `req.control.response` is set (Access-*).

use mlua::{Lua, Table, Value as LuaValue};
use xradius_proto::{Avp, Code, Value};

use crate::request::state;
use crate::util::{error_table, spawn_detached, spawn_io};

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    t.raw_set(
        "send",
        lua.create_async_function(
            |lua, (name, req, opts): (String, Table, Option<Table>)| async move {
                let Some(pool) = xradius_core::proxy::pool(&name) else {
                    return Ok((LuaValue::Nil, error_table(&lua, "proxy", format!("no pool {name}"))?));
                };
                let user_name: Option<mlua::LuaString> = match &opts {
                    Some(o) => o.raw_get("user_name")?,
                    None => None,
                };
                let detach = match &opts {
                    Some(o) => o.raw_get::<Option<bool>>("detach")?.unwrap_or(false),
                    None => false,
                };
                let st = state(&req)?;
                let (dict, code, avps) = {
                    let s = st.borrow();
                    let mut avps = s.req.attributes.clone();
                    if let (Some(u), Some(d)) = (user_name, s.req.dict.attr("User-Name")) {
                        let at = avps.iter().position(|a| a.id == d.id).unwrap_or(0);
                        avps.retain(|a| a.id != d.id);
                        avps.insert(at.min(avps.len()), Avp::new(d.id, Value::Bytes(u.as_bytes().to_vec())));
                    }
                    (s.req.dict.clone(), s.req.code, avps)
                };
                if !matches!(code, Code::ACCESS_REQUEST | Code::ACCOUNTING_REQUEST) {
                    return Err(mlua::Error::runtime("proxy.send: only Access- and Accounting-Requests"));
                }
                if detach {
                    spawn_detached(async move {
                        if let Err(e) = pool.send(dict, code, avps).await {
                            tracing::warn!(target: "xradius::lua", error = %e, "detached proxy request failed");
                        }
                    })?;
                    return Ok((LuaValue::Boolean(true), LuaValue::Nil));
                }
                let answer = match spawn_io(async move { pool.send(dict, code, avps).await }).await? {
                    Ok(a) => a,
                    Err(e) => return Ok((LuaValue::Nil, error_table(&lua, "proxy", e)?)),
                };
                let rc = match answer.code {
                    Code::ACCESS_ACCEPT => "accept",
                    Code::ACCESS_REJECT => "reject",
                    Code::ACCESS_CHALLENGE => "challenge",
                    Code::ACCOUNTING_RESPONSE => "accounting",
                    c => {
                        let msg = format!("unexpected reply code {}", c.0);
                        return Ok((LuaValue::Nil, error_table(&lua, "proxy", msg)?));
                    }
                };
                st.borrow_mut().reply.extend(answer.attributes);
                if rc != "accounting" {
                    let control: Table = req.raw_get("control")?;
                    control.raw_set("response", rc)?;
                }
                Ok((LuaValue::String(lua.create_string(rc)?), LuaValue::Nil))
            },
        )?,
    )?;
    t.raw_set(
        "status",
        lua.create_function(|lua, name: String| {
            let Some(pool) = xradius_core::proxy::pool(&name) else {
                return Ok(LuaValue::Nil);
            };
            let out = lua.create_table()?;
            for (addr, alive) in pool.status() {
                out.raw_set(addr.to_string(), alive)?;
            }
            Ok(LuaValue::Table(out))
        })?,
    )?;
    lua.globals().raw_set("proxy", t)?;
    Ok(())
}
