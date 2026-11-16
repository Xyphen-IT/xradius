//! The `req` object handed to every step.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use mlua::{
    AnyUserData, Function, Lua, MetaMethod, Table, UserData, UserDataFields, UserDataMethods,
    Value as LuaValue,
};
use subtle::ConstantTimeEq;
use xradius_core::Request;
use xradius_proto::crypto::chap;
use xradius_proto::{AttrDef, Avp, DataType, Dictionary, Value};

/// Mutable per-request state shared by the `req` userdata and its attribute views.
#[derive(Debug)]
pub(crate) struct ReqState {
    pub req: Request,
    pub reply: Vec<Avp>,
    pub deadline: Instant,
    pub defers: Vec<Function>,
}

pub(crate) type Shared = Rc<RefCell<ReqState>>;

pub(crate) struct LuaReq {
    pub st: Shared,
    pub control: Table,
    pub vars: Table,
    pub client: Table,
}

impl LuaReq {
    pub fn new(lua: &Lua, st: Shared) -> mlua::Result<Self> {
        let client = lua.create_table()?;
        {
            let s = st.borrow();
            let c = &s.req.client;
            client.raw_set("name", c.name.as_str())?;
            client.raw_set("ip", s.req.src.ip().to_string())?;
            client.raw_set("nas_type", c.nas_type.as_deref())?;
            client.raw_set(
                "tags",
                lua.create_sequence_from(c.tags.iter().map(String::as_str))?,
            )?;
        }
        Ok(Self {
            st,
            control: lua.create_table()?,
            vars: lua.create_table()?,
            client,
        })
    }
}

impl UserData for LuaReq {
    fn add_fields<F: UserDataFields<Self>>(f: &mut F) {
        f.add_field_method_get("type", |_, t| Ok(t.st.borrow().req.code.name()));
        f.add_field_method_get("id", |_, t| Ok(t.st.borrow().req.identifier));
        f.add_field_method_get("src_ip", |_, t| Ok(t.st.borrow().req.src.ip().to_string()));
        f.add_field_method_get("src_port", |_, t| Ok(t.st.borrow().req.src.port()));
        f.add_field_method_get("listener", |_, t| {
            Ok(t.st.borrow().req.listener.to_string())
        });
        f.add_field_method_get("policy", |_, t| Ok(t.st.borrow().req.policy.to_string()));
        f.add_field_method_get("client", |_, t| Ok(t.client.clone()));
        f.add_field_method_get("control", |_, t| Ok(t.control.clone()));
        f.add_field_method_get("vars", |_, t| Ok(t.vars.clone()));
        f.add_field_method_get("request", |_, t| {
            Ok(AttrView {
                st: t.st.clone(),
                writable: false,
            })
        });
        f.add_field_method_get("reply", |_, t| {
            Ok(AttrView {
                st: t.st.clone(),
                writable: true,
            })
        });
        f.add_field_method_get("log", |_, t| Ok(ReqLog::from(&t.st.borrow().req)));
    }

    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("deadline_remaining_ms", |_, t, ()| {
            let left =
                t.st.borrow()
                    .deadline
                    .saturating_duration_since(Instant::now());
            Ok(left.as_millis() as i64)
        });
        m.add_method("defer", |_, t, f: Function| {
            t.st.borrow_mut().defers.push(f);
            Ok(())
        });
        m.add_method("check_password", |_, t, pw: mlua::LuaString| {
            Ok(check_password(&t.st.borrow().req, &pw.as_bytes()))
        });
    }
}

/// PAP (User-Password) or CHAP check against a known cleartext password.
fn check_password(req: &Request, expected: &[u8]) -> bool {
    if let Some(pw) = req.get("User-Password").and_then(Value::as_bytes) {
        return pw.ct_eq(expected).into();
    }
    if let Some(cp) = req.get("CHAP-Password").and_then(Value::as_bytes) {
        let challenge = req
            .get("CHAP-Challenge")
            .and_then(Value::as_bytes)
            .unwrap_or(&req.authenticator);
        return chap::verify(cp, challenge, expected);
    }
    false
}

/// `req.request` (read-only) or `req.reply` (writable).
struct AttrView {
    st: Shared,
    writable: bool,
}

impl AttrView {
    fn with_list<R>(&self, f: impl FnOnce(&Dictionary, &[Avp]) -> R) -> R {
        let s = self.st.borrow();
        let list = if self.writable {
            &s.reply
        } else {
            &s.req.attributes
        };
        f(&s.req.dict, list)
    }

    fn ensure_writable(&self) -> mlua::Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(mlua::Error::runtime("req.request is read-only"))
        }
    }

    fn get(&self, lua: &Lua, key: &str, tag: Option<u8>) -> mlua::Result<LuaValue> {
        let (name, key_tag) = split_tag(key)?;
        let tag = tag.or(key_tag);
        self.with_list(|dict, list| {
            let def = lookup(dict, name)?;
            match list.iter().find(|a| a.id == def.id && tag_matches(a, tag)) {
                Some(a) => to_lua(lua, dict, a),
                None => Ok(LuaValue::Nil),
            }
        })
    }

    fn remove(&self, name: &str, tag: Option<u8>) -> mlua::Result<()> {
        let mut s = self.st.borrow_mut();
        let id = lookup(&s.req.dict, name)?.id;
        s.reply.retain(|a| !(a.id == id && tag_matches(a, tag)));
        Ok(())
    }

    fn add(&self, key: &str, value: LuaValue, tag: Option<u8>) -> mlua::Result<()> {
        let (name, key_tag) = split_tag(key)?;
        let tag = tag.or(key_tag);
        let mut s = self.st.borrow_mut();
        let dict = s.req.dict.clone();
        let def = lookup(&dict, name)?;
        let values = match value {
            LuaValue::Table(t) => t
                .sequence_values::<LuaValue>()
                .collect::<mlua::Result<_>>()?,
            v => vec![v],
        };
        for v in values {
            let value = from_lua(&dict, def, v)?;
            s.reply.push(match tag {
                Some(t) => Avp::tagged(def.id, t, value),
                None => Avp::new(def.id, value),
            });
        }
        Ok(())
    }
}

fn opt_tag(opts: Option<Table>) -> mlua::Result<Option<u8>> {
    match opts {
        Some(t) => t.get("tag"),
        None => Ok(None),
    }
}

impl UserData for AttrView {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("get", |lua, t, (name, opts): (String, Option<Table>)| {
            t.get(lua, &name, opt_tag(opts)?)
        });
        m.add_method("get_all", |lua, t, name: String| {
            let (name, tag) = split_tag(&name)?;
            t.with_list(|dict, list| {
                let def = lookup(dict, name)?;
                let out = lua.create_table()?;
                for a in list
                    .iter()
                    .filter(|a| a.id == def.id && tag_matches(a, tag))
                {
                    out.raw_push(to_lua(lua, dict, a)?)?;
                }
                Ok(out)
            })
        });
        m.add_method(
            "add",
            |_, t, (name, value, opts): (String, LuaValue, Option<Table>)| {
                t.ensure_writable()?;
                t.add(&name, value, opt_tag(opts)?)
            },
        );
        m.add_method("del", |_, t, (name, opts): (String, Option<Table>)| {
            t.ensure_writable()?;
            let (name, key_tag) = split_tag(&name)?;
            t.remove(name, opt_tag(opts)?.or(key_tag))
        });
        m.add_method("pairs", |lua, t, ()| {
            let items = t.with_list(|dict, list| {
                list.iter()
                    .map(|a| {
                        let name = dict.attr_by_id(a.id).map_or_else(
                            || format!("{}.{}", a.id.vendor, a.id.code),
                            |d| d.name.clone(),
                        );
                        Ok((name, to_lua(lua, dict, a)?, a.tag))
                    })
                    .collect::<mlua::Result<Vec<_>>>()
            })?;
            let pos = Cell::new(0usize);
            lua.create_function(move |_, ()| {
                let i = pos.get();
                pos.set(i + 1);
                Ok(match items.get(i) {
                    Some((n, v, tag)) => (Some(n.clone()), v.clone(), *tag),
                    None => (None, LuaValue::Nil, None),
                })
            })
        });
        m.add_meta_method(MetaMethod::Index, |lua, t, key: String| {
            t.get(lua, &key, None)
        });
        m.add_meta_method(
            MetaMethod::NewIndex,
            |_, t, (key, value): (String, LuaValue)| {
                t.ensure_writable()?;
                let (name, tag) = split_tag(&key)?;
                t.remove(name, tag)?;
                if value.is_nil() {
                    Ok(())
                } else {
                    t.add(&key, value, None)
                }
            },
        );
    }
}

/// `req.log`: logging tagged with the request's client and user.
struct ReqLog {
    client: String,
    user: String,
    id: u8,
}

impl From<&Request> for ReqLog {
    fn from(r: &Request) -> Self {
        Self {
            client: r.client.name.clone(),
            user: r.get_string("User-Name").unwrap_or_default(),
            id: r.identifier,
        }
    }
}

impl UserData for ReqLog {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("debug", |_, l, msg: String| {
            tracing::debug!(target: "xradius::lua", client = %l.client, user = %l.user, id = l.id, "{msg}");
            Ok(())
        });
        m.add_method("info", |_, l, msg: String| {
            tracing::info!(target: "xradius::lua", client = %l.client, user = %l.user, id = l.id, "{msg}");
            Ok(())
        });
        m.add_method("warn", |_, l, msg: String| {
            tracing::warn!(target: "xradius::lua", client = %l.client, user = %l.user, id = l.id, "{msg}");
            Ok(())
        });
        m.add_method("error", |_, l, msg: String| {
            tracing::error!(target: "xradius::lua", client = %l.client, user = %l.user, id = l.id, "{msg}");
            Ok(())
        });
    }
}

/// Splits `"Tunnel-Type:1"` into name and tag.
pub(crate) fn split_tag(key: &str) -> mlua::Result<(&str, Option<u8>)> {
    match key.rsplit_once(':') {
        Some((name, tag)) if !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_digit()) => {
            let t = tag
                .parse::<u8>()
                .map_err(|_| mlua::Error::runtime(format!("bad tag in {key:?}")))?;
            Ok((name, Some(t)))
        }
        _ => Ok((key, None)),
    }
}

fn tag_matches(a: &Avp, tag: Option<u8>) -> bool {
    tag.is_none() || a.tag == tag
}

pub(crate) fn lookup<'d>(dict: &'d Dictionary, name: &str) -> mlua::Result<&'d AttrDef> {
    dict.attr(name)
        .ok_or_else(|| mlua::Error::runtime(format!("unknown attribute {name:?}")))
}

pub(crate) fn to_lua(lua: &Lua, dict: &Dictionary, a: &Avp) -> mlua::Result<LuaValue> {
    Ok(match &a.value {
        Value::Bytes(b) => LuaValue::String(lua.create_string(b)?),
        Value::Integer(n) => match dict.value_name(a.id, u64::from(*n)) {
            Some(name) => LuaValue::String(lua.create_string(name)?),
            None => LuaValue::Integer(i64::from(*n)),
        },
        Value::Integer64(n) => LuaValue::Integer(*n as i64),
        Value::Signed(n) => LuaValue::Integer(i64::from(*n)),
        Value::Byte(n) => LuaValue::Integer(i64::from(*n)),
        Value::Short(n) => LuaValue::Integer(i64::from(*n)),
        Value::Date(n) => LuaValue::Integer(i64::from(*n)),
        other => LuaValue::String(lua.create_string(other.display(dict, a.id))?),
    })
}

pub(crate) fn from_lua(dict: &Dictionary, def: &AttrDef, v: LuaValue) -> mlua::Result<Value> {
    let text = match v {
        // Strings and octets take Lua strings byte for byte.
        LuaValue::String(s) if matches!(def.typ, DataType::String | DataType::Octets) => {
            return Ok(Value::Bytes(s.as_bytes().to_vec()));
        }
        LuaValue::String(s) => s.to_str()?.to_string(),
        LuaValue::Integer(i) => i.to_string(),
        LuaValue::Number(n) if n.fract() == 0.0 => format!("{n:.0}"),
        LuaValue::Boolean(b) if def.typ == DataType::Byte => u8::from(b).to_string(),
        other => {
            return Err(mlua::Error::runtime(format!(
                "{}: cannot use a {} as value",
                def.name,
                other.type_name()
            )));
        }
    };
    Value::parse(dict, def, &text).map_err(|e| mlua::Error::runtime(e.to_string()))
}

/// Wraps the request in Lua objects for one policy run.
pub(crate) fn wrap(lua: &Lua, st: Shared) -> mlua::Result<(AnyUserData, Table)> {
    let r = LuaReq::new(lua, st)?;
    let control = r.control.clone();
    Ok((lua.create_userdata(r)?, control))
}
