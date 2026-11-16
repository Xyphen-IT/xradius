//! `ldap.client { ... }`: searches over a shared service connection and password checks
//! by binding as the user.
//!
//! ```lua
//! local dir = ldap.client { url = "ldaps://dc1.example.net", bind_dn = "cn=radius,...",
//!                           bind_password = config.ldap_password, base = "dc=example,dc=net" }
//! local user = dir:find("(uid=" .. ldap.escape(name) .. ")", { "memberOf" })
//! if user and dir:authenticate(user.dn, password) then ... end
//! ```

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use mlua::{Lua, Table, UserData, UserDataMethods, UserDataRef, Value as LuaValue};
use tokio::sync::Mutex;

use crate::util::{ensure_loading, error_table, spawn_io};

#[derive(Clone)]
struct Settings {
    url: String,
    bind_dn: Option<String>,
    bind_password: Option<String>,
    base: String,
    timeout: Duration,
    starttls: bool,
    tls_verify: bool,
}

struct Client {
    s: Arc<Settings>,
    /// The service connection, opened on first use and reopened after an error.
    service: Arc<Mutex<Option<Ldap>>>,
}

type Entry = (String, HashMap<String, Vec<String>>);

async fn connect(s: &Settings) -> Result<Ldap, String> {
    let settings = LdapConnSettings::new()
        .set_conn_timeout(s.timeout)
        .set_starttls(s.starttls)
        .set_no_tls_verify(!s.tls_verify);
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &s.url)
        .await
        .map_err(|e| e.to_string())?;
    ldap3::drive!(conn);
    Ok(ldap)
}

async fn service(c: &Arc<Mutex<Option<Ldap>>>, s: &Settings) -> Result<Ldap, String> {
    let mut g = c.lock().await;
    if let Some(l) = g.as_mut()
        && !l.is_closed()
    {
        return Ok(l.clone());
    }
    let mut l = connect(s).await?;
    if let (Some(dn), Some(pw)) = (&s.bind_dn, &s.bind_password) {
        l.with_timeout(s.timeout)
            .simple_bind(dn, pw)
            .await
            .and_then(|r| r.success())
            .map_err(|e| format!("service bind: {e}"))?;
    }
    *g = Some(l.clone());
    Ok(l)
}

async fn search(
    c: Arc<Mutex<Option<Ldap>>>,
    s: Arc<Settings>,
    base: String,
    filter: String,
    attrs: Vec<String>,
    limit: i32,
) -> Result<Vec<Entry>, String> {
    let mut l = service(&c, &s).await?;
    let r = l
        .with_timeout(s.timeout)
        .with_search_options(ldap3::SearchOptions::new().sizelimit(limit))
        .search(&base, Scope::Subtree, &filter, attrs)
        .await;
    let rs = match r {
        Ok(r) => r,
        Err(e) => {
            // Drop a broken connection so the next call reconnects.
            *c.lock().await = None;
            return Err(e.to_string());
        }
    };
    // A size-limit result (4) still carries the entries found so far.
    let (entries, res) = (rs.0, rs.1);
    if res.rc != 0 && res.rc != 4 {
        return Err(format!("search failed: {res}"));
    }
    Ok(entries
        .into_iter()
        .map(|e| {
            let e = SearchEntry::construct(e);
            (e.dn, e.attrs)
        })
        .collect())
}

fn entry_table(lua: &Lua, (dn, attrs): Entry) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set("dn", dn)?;
    let a = lua.create_table()?;
    for (k, v) in attrs {
        a.raw_set(k, lua.create_sequence_from(v)?)?;
    }
    t.raw_set("attrs", a)?;
    Ok(t)
}

fn opt_attrs(opts: &Option<Table>) -> mlua::Result<Vec<String>> {
    match opts {
        Some(t) => match t.raw_get::<LuaValue>("attrs")? {
            LuaValue::Table(a) => a.sequence_values::<String>().collect(),
            _ => Ok(vec!["*".into()]),
        },
        None => Ok(vec!["*".into()]),
    }
}

impl UserData for Client {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_async_method(
            "search",
            |lua, this: UserDataRef<Client>, (filter, opts): (String, Option<Table>)| async move {
                let attrs = opt_attrs(&opts)?;
                let base = match &opts {
                    Some(t) => t.raw_get::<Option<String>>("base")?,
                    None => None,
                }
                .unwrap_or_else(|| this.s.base.clone());
                let limit = match &opts {
                    Some(t) => t.raw_get::<Option<i32>>("limit")?,
                    None => None,
                }
                .unwrap_or(100);
                let (c, s) = (this.service.clone(), this.s.clone());
                drop(this);
                match spawn_io(search(c, s, base, filter, attrs, limit)).await? {
                    Ok(list) => {
                        let t = lua.create_table()?;
                        for e in list {
                            t.raw_push(entry_table(&lua, e)?)?;
                        }
                        Ok((LuaValue::Table(t), LuaValue::Nil))
                    }
                    Err(e) => Ok((LuaValue::Nil, error_table(&lua, "ldap", e)?)),
                }
            },
        );
        m.add_async_method(
            "find",
            |lua, this: UserDataRef<Client>, (filter, attrs): (String, Option<Vec<String>>)| async move {
                let (c, s) = (this.service.clone(), this.s.clone());
                let base = s.base.clone();
                drop(this);
                let attrs = attrs.unwrap_or_else(|| vec!["*".into()]);
                match spawn_io(search(c, s, base, filter, attrs, 1)).await? {
                    Ok(list) => match list.into_iter().next() {
                        Some(e) => Ok((LuaValue::Table(entry_table(&lua, e)?), LuaValue::Nil)),
                        None => Ok((LuaValue::Nil, LuaValue::Nil)),
                    },
                    Err(e) => Ok((LuaValue::Nil, error_table(&lua, "ldap", e)?)),
                }
            },
        );
        // Verifies a password by binding as `dn` on a separate connection. An empty
        // password is refused: many servers treat it as an anonymous bind that succeeds.
        m.add_async_method(
            "authenticate",
            |lua, this: UserDataRef<Client>, (dn, password): (String, mlua::LuaString)| async move {
                let password = password.to_str()?.to_string();
                if dn.is_empty() || password.is_empty() {
                    return Ok((false, LuaValue::Nil));
                }
                let s = this.s.clone();
                drop(this);
                let r = spawn_io(async move {
                    let mut l = connect(&s).await?;
                    let r = l.with_timeout(s.timeout).simple_bind(&dn, &password).await;
                    let _ = l.unbind().await;
                    r.map_err(|e| e.to_string())
                })
                .await?;
                match r {
                    Ok(res) if res.rc == 0 => Ok((true, LuaValue::Nil)),
                    // 49: invalidCredentials.
                    Ok(res) if res.rc == 49 => Ok((false, LuaValue::Nil)),
                    Ok(res) => Ok((false, error_table(&lua, "ldap", res.to_string())?)),
                    Err(e) => Ok((false, error_table(&lua, "connect", e)?)),
                }
            },
        );
    }
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    t.raw_set(
        "client",
        lua.create_function(|lua, o: Table| {
            ensure_loading(lua, "ldap clients")?;
            let s = Settings {
                url: o
                    .get::<Option<String>>("url")?
                    .ok_or_else(|| mlua::Error::runtime("ldap.client: url is required"))?,
                bind_dn: o.get("bind_dn")?,
                bind_password: o.get("bind_password")?,
                base: o.get::<Option<String>>("base")?.unwrap_or_default(),
                timeout: Duration::from_millis(o.get::<Option<u64>>("timeout_ms")?.unwrap_or(2000)),
                starttls: o.get::<Option<bool>>("starttls")?.unwrap_or(false),
                tls_verify: o.get::<Option<bool>>("tls_verify")?.unwrap_or(true),
            };
            Ok(Client {
                s: Arc::new(s),
                service: Arc::new(Mutex::new(None)),
            })
        })?,
    )?;
    t.raw_set(
        "escape",
        lua.create_function(|_, s: String| Ok(ldap3::ldap_escape(&s).into_owned()))?,
    )?;
    lua.globals().raw_set("ldap", t)?;
    Ok(())
}
