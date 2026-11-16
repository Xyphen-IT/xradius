//! `pg.pool(name)`: PostgreSQL through pools defined in `[pg.<name>]`.
//!
//! ```lua
//! local db = pg.pool("radius")                                   -- load time only
//! local find = db:prepare("SELECT value FROM radcheck WHERE username = $1")
//! local rows, err = find:query(user)       -- { { value = "..." }, ... } | nil, err
//! local row = find:query_one(user)         -- first row, or nil
//! local n = db:prepare("UPDATE ..."):execute(a, b)
//! ```
//!
//! Statements can only be prepared while the policy loads, so every request-time query
//! is parameterised. On worker 0 they are checked against the database when it is
//! reachable at load time. SQL NULL is `pg.null` (the same value as `json.null`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use mlua::{Lua, LuaSerdeExt, Table, UserData, UserDataMethods, Value as LuaValue, Variadic};
use serde::Deserialize;
use serde_json::Value as Json;
use tokio_postgres::NoTls;
use tokio_postgres::types::{IsNull, ToSql, Type, to_sql_checked};

use crate::util::{ensure_loading, error_table, spawn_io};

/// `[pg.<name>]`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PgSettings {
    /// `postgres://user:pass@host/db` or `host=... dbname=...`; or use dsn_file.
    pub dsn: String,
    #[serde(default = "default_max")]
    pub max_size: usize,
    #[serde(default = "default_connect")]
    pub connect_timeout_ms: u64,
}

fn default_max() -> usize {
    8
}
fn default_connect() -> u64 {
    2000
}

/// Pool settings handed to every VM.
#[derive(Debug, Clone, Default)]
pub(crate) struct PgConfigs(pub Arc<BTreeMap<String, PgSettings>>);

/// Whether this VM checks statements against the database at load time.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidateSql(pub bool);

fn pools() -> &'static Mutex<HashMap<String, (PgSettings, Pool)>> {
    static P: OnceLock<Mutex<HashMap<String, (PgSettings, Pool)>>> = OnceLock::new();
    P.get_or_init(Default::default)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn rt(msg: impl Into<String>) -> mlua::Error {
    mlua::Error::runtime(msg.into())
}

fn pool_for(name: &str, s: &PgSettings) -> mlua::Result<Pool> {
    let mut map = lock(pools());
    if let Some((old, p)) = map.get(name)
        && old == s
    {
        return Ok(p.clone());
    }
    let mut cfg = tokio_postgres::Config::from_str(&s.dsn)
        .map_err(|e| rt(format!("pg.{name}: bad dsn: {e}")))?;
    cfg.connect_timeout(Duration::from_millis(s.connect_timeout_ms));
    if cfg.get_application_name().is_none() {
        cfg.application_name("xradius");
    }
    let mgr = Manager::from_config(
        cfg,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        },
    );
    let pool = Pool::builder(mgr)
        .max_size(s.max_size)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_millis(s.connect_timeout_ms)))
        .create_timeout(Some(Duration::from_millis(s.connect_timeout_ms)))
        .build()
        .map_err(|e| rt(format!("pg.{name}: {e}")))?;
    map.insert(name.to_string(), (s.clone(), pool.clone()));
    Ok(pool)
}

/// A Lua argument, converted before it leaves the worker thread.
#[derive(Debug, Clone)]
enum Param {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    Json(Json),
}

impl Param {
    fn from_lua(lua: &Lua, v: LuaValue) -> mlua::Result<Self> {
        Ok(match v {
            LuaValue::Nil => Param::Null,
            LuaValue::LightUserData(u) if u.0.is_null() => Param::Null,
            LuaValue::Boolean(b) => Param::Bool(b),
            LuaValue::Integer(i) => Param::Int(i),
            LuaValue::Number(n) => Param::Float(n),
            LuaValue::String(s) => match s.to_str() {
                Ok(t) => Param::Text(t.to_string()),
                Err(_) => Param::Bytes(s.as_bytes().to_vec()),
            },
            v @ LuaValue::Table(_) => Param::Json(lua.from_value(v)?),
            other => return Err(rt(format!("pg: cannot pass a {}", other.type_name()))),
        })
    }

    fn text(&self) -> Option<String> {
        Some(match self {
            Param::Text(s) => s.clone(),
            Param::Int(i) => i.to_string(),
            Param::Float(f) => f.to_string(),
            Param::Bool(b) => b.to_string(),
            _ => return None,
        })
    }
}

#[derive(Debug)]
struct Unsupported(String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

type BoxError = Box<dyn std::error::Error + Sync + Send>;

impl ToSql for Param {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, BoxError> {
        let bad = || -> BoxError {
            Box::new(Unsupported(format!(
                "cannot pass {self:?} as {ty}; cast the parameter in SQL, e.g. $1::text"
            )))
        };
        if matches!(self, Param::Null) {
            return Ok(IsNull::Yes);
        }
        let int = || -> Result<i64, BoxError> {
            match self {
                Param::Int(i) => Ok(*i),
                Param::Float(f) if f.fract() == 0.0 => Ok(*f as i64),
                Param::Text(s) => s.trim().parse().map_err(|_| bad()),
                _ => Err(bad()),
            }
        };
        match *ty {
            Type::BOOL => match self {
                Param::Bool(b) => b.to_sql(ty, out),
                Param::Text(s) => matches!(s.as_str(), "true" | "t" | "1").to_sql(ty, out),
                _ => Err(bad()),
            },
            Type::INT2 => i16::try_from(int()?)?.to_sql(ty, out),
            Type::INT4 => i32::try_from(int()?)?.to_sql(ty, out),
            Type::INT8 => int()?.to_sql(ty, out),
            Type::FLOAT4 | Type::FLOAT8 => {
                let f = match self {
                    Param::Float(f) => *f,
                    Param::Int(i) => *i as f64,
                    Param::Text(s) => s.trim().parse().map_err(|_| bad())?,
                    _ => return Err(bad()),
                };
                if *ty == Type::FLOAT4 {
                    (f as f32).to_sql(ty, out)
                } else {
                    f.to_sql(ty, out)
                }
            }
            Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                self.text().ok_or_else(bad)?.to_sql(ty, out)
            }
            Type::INET => {
                let s = self.text().ok_or_else(bad)?;
                let ip: IpAddr = s.trim().parse().map_err(|_| bad())?;
                ip.to_sql(ty, out)
            }
            Type::JSON | Type::JSONB => match self {
                Param::Json(j) => j.to_sql(ty, out),
                Param::Text(s) => serde_json::from_str::<Json>(s)?.to_sql(ty, out),
                _ => Err(bad()),
            },
            Type::BYTEA => match self {
                Param::Bytes(b) => b.to_sql(ty, out),
                Param::Text(s) => s.as_bytes().to_sql(ty, out),
                _ => Err(bad()),
            },
            Type::TIMESTAMPTZ | Type::TIMESTAMP => {
                let secs = match self {
                    Param::Int(i) => *i as f64,
                    Param::Float(f) => *f,
                    _ => return Err(bad()),
                };
                (UNIX_EPOCH + Duration::from_secs_f64(secs.max(0.0))).to_sql(ty, out)
            }
            _ => Err(bad()),
        }
    }

    fn accepts(_: &Type) -> bool {
        true
    }

    to_sql_checked!();
}

/// A result cell, converted on the IO runtime and turned into Lua on the worker.
#[derive(Debug)]
enum Cell {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    Json(Json),
}

fn cell(row: &tokio_postgres::Row, i: usize) -> Result<Cell, String> {
    let ty = row.columns()[i].type_().clone();
    macro_rules! get {
        ($t:ty) => {
            row.try_get::<_, Option<$t>>(i).map_err(|e| e.to_string())?
        };
    }
    Ok(match ty {
        Type::BOOL => get!(bool).map_or(Cell::Null, Cell::Bool),
        Type::INT2 => get!(i16).map_or(Cell::Null, |v| Cell::Int(v.into())),
        Type::INT4 => get!(i32).map_or(Cell::Null, |v| Cell::Int(v.into())),
        Type::INT8 => get!(i64).map_or(Cell::Null, Cell::Int),
        Type::OID => get!(u32).map_or(Cell::Null, |v| Cell::Int(v.into())),
        Type::FLOAT4 => get!(f32).map_or(Cell::Null, |v| Cell::Float(v.into())),
        Type::FLOAT8 => get!(f64).map_or(Cell::Null, Cell::Float),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
            get!(String).map_or(Cell::Null, Cell::Text)
        }
        Type::INET => get!(IpAddr).map_or(Cell::Null, |a| Cell::Text(a.to_string())),
        Type::JSON | Type::JSONB => get!(Json).map_or(Cell::Null, Cell::Json),
        Type::BYTEA => get!(Vec<u8>).map_or(Cell::Null, Cell::Bytes),
        Type::TIMESTAMPTZ | Type::TIMESTAMP => get!(SystemTime).map_or(Cell::Null, |t| {
            Cell::Float(
                t.duration_since(UNIX_EPOCH)
                    .map_or(0.0, |d| d.as_secs_f64()),
            )
        }),
        other => {
            return Err(format!(
                "column {} has type {other}, which xradius cannot read; cast it in SQL, e.g. {}::text",
                row.columns()[i].name(),
                row.columns()[i].name()
            ));
        }
    })
}

type Rows = Vec<Vec<(String, Cell)>>;

#[derive(Debug)]
enum Failure {
    Connect(String),
    Query(String),
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        src = c.source();
    }
    s
}

async fn run(
    pool: Pool,
    sql: Arc<str>,
    params: Vec<Param>,
    fetch: bool,
) -> Result<(Rows, u64), Failure> {
    let client = pool.get().await.map_err(|e| Failure::Connect(chain(&e)))?;
    let st = client
        .prepare_cached(&sql)
        .await
        .map_err(|e| Failure::Query(db_error(&e)))?;
    if st.params().len() != params.len() {
        return Err(Failure::Query(format!(
            "statement takes {} parameter(s), got {}",
            st.params().len(),
            params.len()
        )));
    }
    let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
    if !fetch {
        let n = client
            .execute(&st, &refs)
            .await
            .map_err(|e| Failure::Query(db_error(&e)))?;
        return Ok((Vec::new(), n));
    }
    let rows = client
        .query(&st, &refs)
        .await
        .map_err(|e| Failure::Query(db_error(&e)))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let mut cols = Vec::with_capacity(r.len());
        for i in 0..r.len() {
            cols.push((
                r.columns()[i].name().to_string(),
                cell(r, i).map_err(Failure::Query)?,
            ));
        }
        out.push(cols);
    }
    let n = out.len() as u64;
    Ok((out, n))
}

fn db_error(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{} ({})", d.message(), d.code().code()),
        None => chain(e),
    }
}

fn to_lua_row(lua: &Lua, cols: Vec<(String, Cell)>) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    for (k, c) in cols {
        let v = match c {
            Cell::Null => lua.null(),
            Cell::Bool(b) => LuaValue::Boolean(b),
            Cell::Int(i) => LuaValue::Integer(i),
            Cell::Float(f) => LuaValue::Number(f),
            Cell::Text(s) => LuaValue::String(lua.create_string(s)?),
            Cell::Bytes(b) => LuaValue::String(lua.create_string(b)?),
            Cell::Json(j) => lua.to_value(&j)?,
        };
        t.raw_set(k, v)?;
    }
    Ok(t)
}

struct PoolHandle {
    name: String,
    pool: Pool,
}

struct Stmt {
    pool: Pool,
    sql: Arc<str>,
}

#[derive(Clone, Copy)]
enum Mode {
    Rows,
    One,
    Execute,
}

async fn call(
    lua: Lua,
    stmt: (Pool, Arc<str>),
    args: Variadic<LuaValue>,
    mode: Mode,
) -> mlua::Result<(LuaValue, LuaValue)> {
    let params = args
        .into_iter()
        .map(|v| Param::from_lua(&lua, v))
        .collect::<mlua::Result<Vec<_>>>()?;
    let (pool, sql) = stmt;
    let fetch = !matches!(mode, Mode::Execute);
    match spawn_io(run(pool, sql, params, fetch)).await? {
        Ok((rows, n)) => Ok(match mode {
            Mode::Execute => (LuaValue::Integer(n as i64), LuaValue::Nil),
            Mode::One => match rows.into_iter().next() {
                Some(r) => (LuaValue::Table(to_lua_row(&lua, r)?), LuaValue::Nil),
                None => (LuaValue::Nil, LuaValue::Nil),
            },
            Mode::Rows => {
                let t = lua.create_table()?;
                for r in rows {
                    t.raw_push(to_lua_row(&lua, r)?)?;
                }
                (LuaValue::Table(t), LuaValue::Nil)
            }
        }),
        Err(Failure::Connect(m)) => Ok((LuaValue::Nil, error_table(&lua, "connect", m)?)),
        Err(Failure::Query(m)) => Ok((LuaValue::Nil, error_table(&lua, "query", m)?)),
    }
}

impl UserData for Stmt {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for (name, mode) in [
            ("query", Mode::Rows),
            ("query_one", Mode::One),
            ("execute", Mode::Execute),
        ] {
            m.add_async_method(name, move |lua, this, args: Variadic<LuaValue>| {
                let stmt = (this.pool.clone(), this.sql.clone());
                drop(this);
                call(lua, stmt, args, mode)
            });
        }
    }
}

/// Prepares `sql` once on the IO runtime, waiting briefly; `Ok(false)` when the
/// database could not be reached (checked later, at first use).
fn validate(pool: &Pool, sql: &str) -> Result<bool, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let (pool, sql) = (pool.clone(), sql.to_string());
    let task = async move {
        let r = match pool.get().await {
            Ok(c) => c
                .prepare_cached(&sql)
                .await
                .map(|_| true)
                .map_err(|e| db_error(&e)),
            Err(_) => Ok(false),
        };
        let _ = tx.send(r);
    };
    crate::util::spawn_detached(task).map_err(|e| e.to_string())?;
    rx.recv_timeout(Duration::from_secs(3)).unwrap_or(Ok(false))
}

impl UserData for PoolHandle {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("prepare", |lua, this, sql: String| {
            ensure_loading(lua, "prepared statements")?;
            let check = lua.app_data_ref::<ValidateSql>().is_some_and(|v| v.0);
            if check {
                match validate(&this.pool, &sql) {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(target: "xradius::lua", pool = %this.name,
                        "database not reachable at load time; statements are checked at first use"),
                    Err(e) => return Err(rt(format!("pg.{}: {e}\n  in: {sql}", this.name))),
                }
            }
            Ok(Stmt {
                pool: this.pool.clone(),
                sql: Arc::from(sql.as_str()),
            })
        });
    }
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let t = lua.create_table()?;
    t.raw_set(
        "pool",
        lua.create_function(|lua, name: String| {
            ensure_loading(lua, "pg pools")?;
            let settings = lua
                .app_data_ref::<PgConfigs>()
                .and_then(|c| c.0.get(&name).cloned())
                .ok_or_else(|| rt(format!("pg.pool: no [pg.{name}] in the configuration")))?;
            Ok(PoolHandle {
                pool: pool_for(&name, &settings)?,
                name,
            })
        })?,
    )?;
    t.raw_set("null", lua.null())?;
    lua.globals().raw_set("pg", t)?;
    Ok(())
}
