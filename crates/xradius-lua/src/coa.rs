//! `coa.disconnect(mac)` and `sessions.get(mac)` for policies.

use mlua::{Lua, LuaSerdeExt, Value as LuaValue};

use crate::util::{error_table, spawn_io};

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let coa = lua.create_table()?;
    coa.raw_set(
        "disconnect",
        lua.create_async_function(|lua, key: String| async move {
            let r = spawn_io(async move { xradius_core::coa::disconnect(&key).await }).await?;
            Ok(match r {
                Ok(a) if a.ack => (true, LuaValue::Nil),
                Ok(_) => (
                    false,
                    error_table(&lua, "nak", "the NAS refused the request")?,
                ),
                Err(e) => (false, error_table(&lua, "coa", e)?),
            })
        })?,
    )?;
    lua.globals().raw_set("coa", coa)?;

    let sessions = lua.create_table()?;
    sessions.raw_set(
        "get",
        lua.create_function(
            |lua, key: String| match xradius_core::sessions::store().get(&key) {
                Some(e) => lua.to_value(&e),
                None => Ok(LuaValue::Nil),
            },
        )?,
    )?;
    lua.globals().raw_set("sessions", sessions)?;
    Ok(())
}
