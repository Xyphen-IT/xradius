//! Globals available to every policy: `require`, `log`, `print`, `time`, `mac`, `config`.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mlua::{Function, Lua, Table, Value as LuaValue, Variadic};
use xradius_proto::attr::parse_mac;

/// Modules shipped in the binary. A file of the same name in `lua.path` takes
/// precedence, except for `radius`.
const BUILTINS: &[(&str, &str)] = &[
    ("radius", include_str!("../lua/radius.lua")),
    ("nas", include_str!("../lua/nas.lua")),
    ("netbox", include_str!("../lua/netbox.lua")),
    (
        "presets.netbox_mab",
        include_str!("../lua/presets/netbox_mab.lua"),
    ),
    (
        "presets.static_mab",
        include_str!("../lua/presets/static_mab.lua"),
    ),
    ("radacct", include_str!("../lua/radacct.lua")),
    ("ippool", include_str!("../lua/ippool.lua")),
    ("isp", include_str!("../lua/isp.lua")),
    (
        "presets.freeradius_sql",
        include_str!("../lua/presets/freeradius_sql.lua"),
    ),
    (
        "presets.isp_pppoe",
        include_str!("../lua/presets/isp_pppoe.lua"),
    ),
    (
        "presets.proxy_realm",
        include_str!("../lua/presets/proxy_realm.lua"),
    ),
    (
        "presets.isp_ipoe_opt82",
        include_str!("../lua/presets/isp_ipoe_opt82.lua"),
    ),
];

fn builtin(name: &str) -> Option<&'static str> {
    BUILTINS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, src)| *src)
}

/// Lua module implementing `preset`, if one is built in or on the path.
pub(crate) fn preset_module(dirs: &[PathBuf], preset: &str) -> Option<String> {
    let module = format!("presets.{}", preset.replace('-', "_"));
    (builtin(&module).is_some() || find_module(dirs, &module).is_ok()).then_some(module)
}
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
    // Native helpers for the shipped modules (radius.std.*).
    let native = lua.create_table()?;
    native.raw_set(
        "mab_detector",
        lua.create_function(|lua, check_password: bool| {
            crate::request::mab_detector(lua, check_password)
        })?,
    )?;
    native.raw_set("render_common", crate::request::render_common(lua)?)?;
    crate::eap::install(lua, &native)?;
    g.raw_set("_xradius", native)?;
    crate::http::install(lua)?;
    crate::cache::install(lua)?;
    crate::metrics::install(lua)?;
    crate::coa::install(lua)?;
    crate::pg::install(lua)?;
    crate::ldap::install(lua)?;
    crate::totp::install(lua)?;
    crate::proxy::install(lua)?;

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
    let file = if name == "radius" {
        None
    } else {
        match find_module(dirs, name) {
            Ok(f) => Some(f),
            Err(e) if builtin(name).is_none() => return Err(e),
            Err(_) => None,
        }
    };
    let value: LuaValue = match (file, builtin(name)) {
        (Some(file), _) => {
            let src = std::fs::read(&file).map_err(|e| {
                mlua::Error::runtime(format!("cannot read {}: {e}", file.display()))
            })?;
            lua.load(src)
                .set_name(format!("@{}", file.display()))
                .call(())?
        }
        (None, Some(src)) => lua.load(src).set_name(format!("={name}")).call(())?,
        (None, None) => return Err(mlua::Error::runtime(format!("module {name:?} not found"))),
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

/// Replaces every `<key>_file = "path"` by `<key> = <file contents>` (trailing
/// whitespace trimmed), so secrets stay out of the configuration file.
pub(crate) fn resolve_files(table: &toml::Table, base: &Path) -> Result<toml::Table, String> {
    let mut out = toml::Table::new();
    for (k, v) in table {
        match (k.strip_suffix("_file"), v) {
            (Some(key), toml::Value::String(path)) if !key.is_empty() => {
                if table.contains_key(key) {
                    return Err(format!("both {key} and {k} are set"));
                }
                let p = Path::new(path);
                let p = if p.is_relative() {
                    base.join(p)
                } else {
                    p.to_path_buf()
                };
                let text = std::fs::read_to_string(&p)
                    .map_err(|e| format!("{k}: cannot read {}: {e}", p.display()))?;
                out.insert(
                    key.to_string(),
                    toml::Value::String(text.trim_end().to_string()),
                );
            }
            (_, toml::Value::Table(t)) => {
                out.insert(k.clone(), toml::Value::Table(resolve_files(t, base)?));
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(out)
}
