//! The `req` object handed to every step.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use mlua::LuaSerdeExt;
use mlua::{
    AnyUserData, Function, Lua, MetaMethod, Table, UserData, UserDataMethods, Value as LuaValue,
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
    /// Sent even when the request is rejected (EAP-Failure).
    pub reject_keep: Vec<Avp>,
}

pub(crate) type Shared = Rc<RefCell<ReqState>>;

/// `req.state` kept between Access-Challenge rounds, keyed by the State we sent.
type ChallengeMap = std::collections::HashMap<[u8; 16], (Instant, serde_json::Value)>;
const CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

fn challenges() -> &'static std::sync::Mutex<ChallengeMap> {
    static C: std::sync::OnceLock<std::sync::Mutex<ChallengeMap>> = std::sync::OnceLock::new();
    C.get_or_init(Default::default)
}

/// Stores `req.state` for the next round; returns the State to send.
pub(crate) fn save_challenge_state(v: serde_json::Value) -> [u8; 16] {
    let key: [u8; 16] = rand::random();
    let mut m = challenges()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    if m.len() > 100_000 {
        m.retain(|_, (t, _)| now.duration_since(*t) < CHALLENGE_TTL);
    }
    m.insert(key, (now, v));
    key
}

fn take_challenge_state(state: &[u8]) -> Option<serde_json::Value> {
    let key: [u8; 16] = state.try_into().ok()?;
    let (t, v) = challenges()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&key)?;
    (t.elapsed() < CHALLENGE_TTL).then_some(v)
}

/// The Rust side of a `req` table, under the hidden key `_st`.
pub(crate) struct ReqHandle(pub Shared);

impl UserData for ReqHandle {}

/// Field under which a `req` table keeps its [`ReqHandle`].
const ST: &str = "_st";

/// The state behind a `req` table.
pub(crate) fn state(req: &Table) -> mlua::Result<Shared> {
    let ud: AnyUserData = req.raw_get(ST)?;
    let h = ud.borrow::<ReqHandle>()?;
    Ok(h.0.clone())
}

/// `req` is a plain table, so `req.vars` and `req.control` cost no call into Rust.
/// Everything else is produced on first access by `__index` and then cached in the
/// table: fields (type, id, src_ip, src_port, listener, policy, nas_type, client,
/// request, reply, log) and methods (defer, check_password, deadline_remaining_ms).
pub(crate) fn req_metatable(lua: &Lua) -> mlua::Result<Table> {
    let methods = lua.create_table()?;
    methods.raw_set(
        "deadline_remaining_ms",
        lua.create_function(|_, t: Table| {
            let left = state(&t)?
                .borrow()
                .deadline
                .saturating_duration_since(Instant::now());
            Ok(left.as_millis() as i64)
        })?,
    )?;
    methods.raw_set(
        "defer",
        lua.create_function(|_, (t, f): (Table, Function)| {
            state(&t)?.borrow_mut().defers.push(f);
            Ok(())
        })?,
    )?;
    methods.raw_set(
        "check_password",
        lua.create_function(|_, (t, pw): (Table, mlua::LuaString)| {
            Ok(check_password(&state(&t)?.borrow().req, &pw.as_bytes()))
        })?,
    )?;
    let index = lua.create_function(move |lua, (t, key): (Table, mlua::LuaString)| {
        let key = key.to_str()?;
        if let Some(m) = methods.raw_get::<Option<Function>>(&*key)? {
            t.raw_set(&*key, m.clone())?;
            return Ok(LuaValue::Function(m));
        }
        let st = state(&t)?;
        let v = {
            let s = st.borrow();
            let r = &s.req;
            match &*key {
                "type" => match r.code.name() {
                    Some(n) => LuaValue::String(lua.create_string(n)?),
                    None => LuaValue::Integer(i64::from(r.code.0)),
                },
                "id" => LuaValue::Integer(i64::from(r.identifier)),
                "src_ip" => LuaValue::String(lua.create_string(r.src.ip().to_string())?),
                "src_port" => LuaValue::Integer(i64::from(r.src.port())),
                "listener" => LuaValue::String(lua.create_string(&*r.listener)?),
                "policy" => LuaValue::String(lua.create_string(&*r.policy)?),
                "nas_type" => match &r.client.nas_type {
                    Some(n) => LuaValue::String(lua.create_string(n)?),
                    None => return Ok(LuaValue::Nil),
                },
                "client" => LuaValue::Table(client_table(lua, r)?),
                "log" => LuaValue::UserData(lua.create_userdata(ReqLog::from(r))?),
                // State of an earlier Access-Challenge round (not for EAP, which keeps
                // its own sessions); a table either way, written back on a challenge.
                "state" => {
                    let saved = (r.get("EAP-Message").is_none())
                        .then(|| {
                            r.get("State")
                                .and_then(Value::as_bytes)
                                .and_then(take_challenge_state)
                        })
                        .flatten();
                    match saved {
                        Some(v) => lua.to_value(&v)?,
                        None => LuaValue::Table(lua.create_table()?),
                    }
                }
                "request" | "reply" => LuaValue::UserData(lua.create_userdata(AttrView {
                    st: st.clone(),
                    writable: &*key == "reply",
                })?),
                _ => return Ok(LuaValue::Nil),
            }
        };
        t.raw_set(&*key, v.clone())?;
        Ok(v)
    })?;
    let mt = lua.create_table()?;
    mt.raw_set("__index", index)?;
    Ok(mt)
}

fn client_table(lua: &Lua, req: &Request) -> mlua::Result<Table> {
    let c = &req.client;
    let t = lua.create_table()?;
    t.raw_set("name", c.name.as_str())?;
    t.raw_set("ip", req.src.ip().to_string())?;
    t.raw_set("nas_type", c.nas_type.as_deref())?;
    t.raw_set(
        "tags",
        lua.create_sequence_from(c.tags.iter().map(String::as_str))?,
    )?;
    Ok(t)
}

fn attr_mac(req: &Request, name: &str) -> Option<Option<[u8; 6]>> {
    let v = req.get(name)?.as_bytes()?;
    Some(
        std::str::from_utf8(v)
            .ok()
            .and_then(xradius_proto::attr::parse_mac),
    )
}

/// Native `radius.std.mab_detector`: the same rules as the Lua version, without a
/// Lua/Rust round trip per attribute. Sets vars.mac, vars.mab and control.auth_type.
pub(crate) fn mab_detector(lua: &Lua, check_password_too: bool) -> mlua::Result<Function> {
    lua.create_function(move |_, t: Table| {
        let shared = state(&t)?;
        let mac = {
            let st = shared.borrow();
            let req = &st.req;
            let Some(Some(user)) = attr_mac(req, "User-Name") else {
                return Ok("noop");
            };
            if let Some(station) = attr_mac(req, "Calling-Station-Id")
                && station != Some(user)
            {
                return Ok("noop");
            }
            if check_password_too {
                if let Some(pw) = attr_mac(req, "User-Password")
                    && pw != Some(user)
                {
                    return Ok("noop");
                }
                if req.get("CHAP-Password").is_some() {
                    let ok = ["bare", "dash", "colon"].iter().any(|style| {
                        crate::stdlib::format_mac(&user, style)
                            .is_some_and(|p| check_password(req, p.as_bytes()))
                    });
                    if !ok {
                        return Ok("noop");
                    }
                }
            }
            crate::stdlib::format_mac(&user, "colon").unwrap_or_default()
        };
        let vars: Table = t.raw_get("vars")?;
        vars.raw_set("mac", mac)?;
        vars.raw_set("mab", true)?;
        let control: Table = t.raw_get("control")?;
        if control.raw_get::<LuaValue>("auth_type")?.is_nil() {
            control.raw_set("auth_type", "mab")?;
        }
        Ok("updated")
    })
}

/// Native common part of the NAS profiles: renders the RFC fields of an abstract
/// result (vlan, ip/pool, IPv6 prefixes, timeouts, class) in one call.
pub(crate) fn render_common(lua: &Lua) -> mlua::Result<Function> {
    lua.create_function(|_, (t, r): (Table, Table)| {
        let shared = state(&t)?;
        let mut st = shared.borrow_mut();
        let dict = st.req.dict.clone();
        let mut set = |name: &str, v: LuaValue| -> mlua::Result<()> {
            let def = lookup(&dict, name)?;
            let value = from_lua(&dict, def, v)?;
            st.reply.retain(|a| a.id != def.id);
            st.reply.push(Avp::new(def.id, value));
            Ok(())
        };
        let field = |k: &str| -> mlua::Result<Option<LuaValue>> {
            Ok(match r.raw_get::<LuaValue>(k)? {
                LuaValue::Nil => None,
                LuaValue::LightUserData(u) if u.0.is_null() => None,
                v => Some(v),
            })
        };
        if let Some(vlan) = field("vlan")? {
            set("Tunnel-Type", LuaValue::Integer(13))?;
            set("Tunnel-Medium-Type", LuaValue::Integer(6))?;
            set("Tunnel-Private-Group-Id", vlan)?;
        }
        if let Some(ip) = field("ip")? {
            set("Framed-IP-Address", ip)?;
        } else if let Some(pool) = field("pool")? {
            set("Framed-Pool", pool)?;
        }
        if let Some(p) = field("ipv6_prefix")? {
            set("Delegated-IPv6-Prefix", p)?;
        }
        if let Some(p) = field("framed_ipv6_prefix")? {
            set("Framed-IPv6-Prefix", p)?;
        }
        if let Some(t) = field("session_timeout")? {
            set("Session-Timeout", t)?;
            if field("reauth")?.is_some_and(|v| !matches!(v, LuaValue::Boolean(false))) {
                set("Termination-Action", LuaValue::Integer(1))?;
            }
        }
        if let Some(t) = field("idle_timeout")? {
            set("Idle-Timeout", t)?;
        }
        if let Some(c) = field("class")? {
            set("Class", c)?;
        }
        Ok(())
    })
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
        m.add_meta_method(MetaMethod::Index, |lua, t, key: mlua::LuaString| {
            t.get(lua, &key.to_str()?, None)
        });
        // Like `reply[name] = value` (or `add` when `add` is true), but returns
        // false, message instead of raising, for callers that skip unknown attributes.
        m.add_method(
            "try_set",
            |_, t, (key, value, add): (String, LuaValue, Option<bool>)| {
                t.ensure_writable()?;
                let r = (|| {
                    if !add.unwrap_or(false) {
                        let (name, tag) = split_tag(&key)?;
                        t.remove(name, tag)?;
                    }
                    t.add(&key, value, None)
                })();
                Ok(match r {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e.to_string())),
                })
            },
        );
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

/// Wraps the request in a `req` table for one policy run.
pub(crate) fn wrap(lua: &Lua, st: Shared, mt: &Table) -> mlua::Result<(Table, Table)> {
    let t = lua.create_table_with_capacity(0, 8)?;
    let control = lua.create_table()?;
    t.raw_set(ST, lua.create_userdata(ReqHandle(st))?)?;
    t.raw_set("control", control.clone())?;
    t.raw_set("vars", lua.create_table()?)?;
    t.set_metatable(Some(mt.clone()))?;
    Ok((t, control))
}
