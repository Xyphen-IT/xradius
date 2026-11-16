//! Globals available to every policy: `require`, `log`, `print`, `time`, `mac`, `config`.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mlua::{Function, Lua, Table, Value as LuaValue, Variadic};
use xradius_proto::attr::parse_mac;

const RADIUS_LUA: &str = include_str!("../lua/radius.lua");
const LOADED_KEY: &str = "xradius.loaded";

pub(crate) fn install(lua: &Lua, path: &[PathBuf], config: &toml::Table) -> mlua::Result<()> {
    let g = lua.globals();
    // No file system access outside `require`.
    g.raw_set("dofile", LuaValue::Nil)?;
    g.raw_set("loadfile", LuaValue::Nil)?;

    g.raw_set("log", log_table(lua)?)?;
    g.raw_set("print", print_fn(lua)?)?;
    g.raw_set("time", time_table(lua)?)?;
    g.raw_set("mac", mac_table(lua)?)?;
    g.raw_set(
        "config",
        toml_to_lua(lua, &toml::Value::Table(config.clone()))?,
    )?;

    crate::util::install(lua)?;
    crate::http::install(lua)?;
    crate::cache::install(lua)?;
    crate::metrics::install(lua)?;

    lua.set_named_registry_value(LOADED_KEY, lua.create_table()?)?;
    let dirs = path.to_vec();
    g.raw_set(
        "require",
        lua.create_function(move |lua, name: String| require(lua, &dirs, &name))?,
    )?;
    Ok(())
}

/// Loads a module once per VM: the built-in `radius`, or `name.lua` / `name/init.lua`
/// from the configured search path.
fn require(lua: &Lua, dirs: &[PathBuf], name: &str) -> mlua::Result<LuaValue> {
    let loaded: Table = lua.named_registry_value(LOADED_KEY)?;
    let cached: LuaValue = loaded.raw_get(name)?;
    if !cached.is_nil() {
        return Ok(cached);
    }
    let value: LuaValue = if name == "radius" {
        lua.load(RADIUS_LUA).set_name("=radius").call(())?
    } else {
        let file = find_module(dirs, name)?;
        let src = std::fs::read(&file)
            .map_err(|e| mlua::Error::runtime(format!("cannot read {}: {e}", file.display())))?;
        lua.load(src)
            .set_name(format!("@{}", file.display()))
            .call(())?
    };
    let value = if value.is_nil() {
        LuaValue::Boolean(true)
    } else {
        value
    };
    loaded.raw_set(name, value.clone())?;
    Ok(value)
}

fn find_module(dirs: &[PathBuf], name: &str) -> mlua::Result<PathBuf> {
    let valid = !name.is_empty()
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !valid {
        return Err(mlua::Error::runtime(format!(
            "invalid module name {name:?}"
        )));
    }
    let rel = name.replace('.', "/");
    for d in dirs {
        for cand in [d.join(format!("{rel}.lua")), d.join(&rel).join("init.lua")] {
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(mlua::Error::runtime(format!(
        "module {name:?} not found in lua.path"
    )))
}

/// Finds a policy script: absolute, or relative to one of the search directories.
pub(crate) fn find_script(dirs: &[PathBuf], script: &Path) -> Option<PathBuf> {
    if script.is_absolute() {
        return script.is_file().then(|| script.to_path_buf());
    }
    dirs.iter().map(|d| d.join(script)).find(|p| p.is_file())
}

fn log_table(lua: &Lua) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set(
        "debug",
        lua.create_function(|_, m: String| {
            tracing::debug!(target: "xradius::lua", "{m}");
            Ok(())
        })?,
    )?;
    t.raw_set(
        "info",
        lua.create_function(|_, m: String| {
            tracing::info!(target: "xradius::lua", "{m}");
            Ok(())
        })?,
    )?;
    t.raw_set(
        "warn",
        lua.create_function(|_, m: String| {
            tracing::warn!(target: "xradius::lua", "{m}");
            Ok(())
        })?,
    )?;
    t.raw_set(
        "error",
        lua.create_function(|_, m: String| {
            tracing::error!(target: "xradius::lua", "{m}");
            Ok(())
        })?,
    )?;
    Ok(t)
}

fn print_fn(lua: &Lua) -> mlua::Result<Function> {
    lua.create_function(|lua, args: Variadic<LuaValue>| {
        let tostring: Function = lua.globals().get("tostring")?;
        let parts = args
            .into_iter()
            .map(|v| tostring.call::<String>(v))
            .collect::<mlua::Result<Vec<_>>>()?;
        tracing::info!(target: "xradius::lua", "{}", parts.join("\t"));
        Ok(())
    })
}

fn time_table(lua: &Lua) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set(
        "now",
        lua.create_function(|_, ()| {
            Ok(SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64()))
        })?,
    )?;
    let start = Instant::now();
    t.raw_set(
        "monotonic_ms",
        lua.create_function(move |_, ()| Ok(start.elapsed().as_millis() as i64))?,
    )?;
    t.raw_set(
        "sleep_ms",
        lua.create_async_function(|_, ms: u64| async move {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            Ok(())
        })?,
    )?;
    Ok(t)
}

pub(crate) fn format_mac(m: &[u8; 6], style: &str) -> Option<String> {
    let hex: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
    Some(match style {
        "colon" => hex.join(":"),
        "dash" => hex.join("-"),
        "bare" => hex.concat(),
        "cisco" => format!(
            "{}{}.{}{}.{}{}",
            hex[0], hex[1], hex[2], hex[3], hex[4], hex[5]
        ),
        _ => return None,
    })
}

fn mac_table(lua: &Lua) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set(
        "parse",
        lua.create_function(|_, s: Option<mlua::LuaString>| {
            Ok(s.and_then(|s| parse_mac(&s.to_string_lossy()))
                .and_then(|m| format_mac(&m, "colon")))
        })?,
    )?;
    t.raw_set(
        "format",
        lua.create_function(
            |_, (s, style, upper): (String, Option<String>, Option<bool>)| {
                let Some(m) = parse_mac(&s) else {
                    return Ok(None);
                };
                let style = style.as_deref().unwrap_or("colon");
                let out = format_mac(&m, style).ok_or_else(|| {
                    mlua::Error::runtime(format!(
                        "unknown MAC style {style:?} (colon, dash, bare, cisco)"
                    ))
                })?;
                Ok(Some(if upper.unwrap_or(false) {
                    out.to_ascii_uppercase()
                } else {
                    out
                }))
            },
        )?,
    )?;
    t.raw_set(
        "oui",
        lua.create_function(|_, s: String| {
            Ok(parse_mac(&s).map(|m| format!("{:02x}:{:02x}:{:02x}", m[0], m[1], m[2])))
        })?,
    )?;
    Ok(t)
}

pub(crate) fn toml_to_lua(lua: &Lua, v: &toml::Value) -> mlua::Result<LuaValue> {
    Ok(match v {
        toml::Value::String(s) => LuaValue::String(lua.create_string(s)?),
        toml::Value::Integer(i) => LuaValue::Integer(*i),
        toml::Value::Float(f) => LuaValue::Number(*f),
        toml::Value::Boolean(b) => LuaValue::Boolean(*b),
        toml::Value::Datetime(d) => LuaValue::String(lua.create_string(d.to_string())?),
        toml::Value::Array(a) => {
            let t = lua.create_table()?;
            for (i, x) in a.iter().enumerate() {
                t.raw_set(i + 1, toml_to_lua(lua, x)?)?;
            }
            LuaValue::Table(t)
        }
        toml::Value::Table(m) => {
            let t = lua.create_table()?;
            for (k, x) in m {
                t.raw_set(k.as_str(), toml_to_lua(lua, x)?)?;
            }
            LuaValue::Table(t)
        }
    })
}
