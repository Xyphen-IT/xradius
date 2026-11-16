//! `metrics.counter/gauge/histogram`, registered while loading and exported on
//! `/metrics` next to the server counters.
//!
//! ```lua
//! local lookups = metrics.counter("netbox_lookups_total", "NetBox lookups", { "result" })
//! lookups:inc({ result = "hit" })
//! local latency = metrics.histogram("netbox_latency_seconds", "NetBox latency")
//! latency:observe(0.042)
//! ```

use std::sync::Arc;

use mlua::{Lua, Table, UserData, UserDataMethods, Value as LuaValue};
use xradius_core::metrics::{Kind, Metric, registry};

use crate::util::ensure_loading;

struct Handle(Arc<Metric>);

fn rt(e: String) -> mlua::Error {
    mlua::Error::runtime(e)
}

impl Handle {
    fn values(&self, labels: Option<Table>) -> mlua::Result<Vec<String>> {
        let names = &self.0.labels;
        let Some(t) = labels else {
            return if names.is_empty() {
                Ok(Vec::new())
            } else {
                Err(rt(format!(
                    "{}: labels {:?} are required",
                    self.0.name, names
                )))
            };
        };
        names
            .iter()
            .map(|n| match t.get::<LuaValue>(n.as_str())? {
                LuaValue::String(s) => Ok(s.to_str()?.to_string()),
                LuaValue::Integer(i) => Ok(i.to_string()),
                LuaValue::Boolean(b) => Ok(b.to_string()),
                _ => Err(rt(format!("{}: label {n} is missing", self.0.name))),
            })
            .collect()
    }
}

/// `(n, labels)`, `(labels)` or `()`.
fn amount_and_labels(a: LuaValue, b: Option<Table>) -> mlua::Result<(f64, Option<Table>)> {
    match a {
        LuaValue::Nil => Ok((1.0, b)),
        LuaValue::Integer(i) => Ok((i as f64, b)),
        LuaValue::Number(n) => Ok((n, b)),
        LuaValue::Table(t) => Ok((1.0, Some(t))),
        other => Err(rt(format!(
            "expected a number or labels, not {}",
            other.type_name()
        ))),
    }
}

impl UserData for Handle {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("inc", |_, h, (a, b): (LuaValue, Option<Table>)| {
            let (n, labels) = amount_and_labels(a, b)?;
            h.0.add(h.values(labels)?, n).map_err(rt)
        });
        m.add_method("add", |_, h, (n, labels): (f64, Option<Table>)| {
            if h.0.kind != Kind::Gauge {
                return Err(rt(format!("{}: add is for gauges", h.0.name)));
            }
            h.0.add(h.values(labels)?, n).map_err(rt)
        });
        m.add_method("set", |_, h, (v, labels): (f64, Option<Table>)| {
            if h.0.kind != Kind::Gauge {
                return Err(rt(format!("{}: set is for gauges", h.0.name)));
            }
            h.0.set(h.values(labels)?, v).map_err(rt)
        });
        m.add_method("observe", |_, h, (v, labels): (f64, Option<Table>)| {
            if h.0.kind != Kind::Histogram {
                return Err(rt(format!("{}: observe is for histograms", h.0.name)));
            }
            h.0.observe(h.values(labels)?, v).map_err(rt)
        });
    }
}

fn register(
    lua: &Lua,
    kind: Kind,
    (name, help, labels, buckets): (String, String, Option<Vec<String>>, Option<Vec<f64>>),
) -> mlua::Result<Handle> {
    ensure_loading(lua, "metrics")?;
    if kind == Kind::Counter && buckets.is_some() {
        return Err(rt("buckets are only for histograms".into()));
    }
    registry()
        .register(&name, &help, kind, labels.unwrap_or_default(), buckets)
        .map(Handle)
        .map_err(rt)
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    t.raw_set(
        "counter",
        lua.create_function(|lua, (n, h, l): (String, String, Option<Vec<String>>)| {
            register(lua, Kind::Counter, (n, h, l, None))
        })?,
    )?;
    t.raw_set(
        "gauge",
        lua.create_function(|lua, (n, h, l): (String, String, Option<Vec<String>>)| {
            register(lua, Kind::Gauge, (n, h, l, None))
        })?,
    )?;
    t.raw_set(
        "histogram",
        lua.create_function(|lua, args| register(lua, Kind::Histogram, args))?,
    )?;
    lua.globals().raw_set("metrics", t)?;
    Ok(())
}
