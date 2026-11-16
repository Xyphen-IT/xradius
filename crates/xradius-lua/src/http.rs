//! `http.client { ... }`: outbound HTTP on the shared IO runtime.
//!
//! ```lua
//! local nb = http.client { base_url = config.netbox.url,
//!                          headers = { Authorization = "Token " .. config.netbox.token },
//!                          timeout_ms = 1500 }
//! local resp, err = nb:get("/api/dcim/interfaces/", { query = { mac_address = mac } })
//! if not resp then return "fail" end          -- err.kind: timeout|connect|body_too_large|request
//! local data = resp:json()
//! ```

use std::time::Duration;

use mlua::{Lua, LuaSerdeExt, Table, UserData, UserDataMethods, UserDataRef, Value as LuaValue};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::util::{ensure_loading, error_table, json_decode, spawn_io};

const RESPONSE_MT: &str = "xradius.http.response";

struct HttpClient {
    client: reqwest::Client,
    base_url: Option<String>,
    max_body: usize,
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum Failure {
    Timeout(String),
    Connect(String),
    TooLarge(usize),
    Other(String),
}

impl From<reqwest::Error> for Failure {
    fn from(e: reqwest::Error) -> Self {
        let msg = error_chain(&e);
        if e.is_timeout() {
            Failure::Timeout(msg)
        } else if e.is_connect() {
            Failure::Connect(msg)
        } else {
            Failure::Other(msg)
        }
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

fn headers_from(t: Option<Table>) -> mlua::Result<HeaderMap> {
    let mut map = HeaderMap::new();
    if let Some(t) = t {
        for pair in t.pairs::<String, String>() {
            let (k, v) = pair?;
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| mlua::Error::runtime(format!("bad header name {k:?}")))?;
            let mut value = HeaderValue::from_str(&v)
                .map_err(|_| mlua::Error::runtime(format!("bad value for header {k}")))?;
            if name == reqwest::header::AUTHORIZATION {
                value.set_sensitive(true);
            }
            map.insert(name, value);
        }
    }
    Ok(map)
}

fn ms(t: &Table, key: &str, default: u64) -> mlua::Result<Duration> {
    Ok(Duration::from_millis(
        t.get::<Option<u64>>(key)?.unwrap_or(default),
    ))
}

fn new_client(lua: &Lua, opts: Table) -> mlua::Result<HttpClient> {
    ensure_loading(lua, "http clients")?;
    for pair in opts.pairs::<String, LuaValue>() {
        let (k, _) = pair?;
        if !matches!(
            k.as_str(),
            "base_url"
                | "headers"
                | "timeout_ms"
                | "connect_timeout_ms"
                | "max_body"
                | "follow_redirects"
                | "tls_verify"
                | "ca_file"
        ) {
            return Err(mlua::Error::runtime(format!(
                "http.client: unknown option {k}"
            )));
        }
    }
    let mut b = reqwest::Client::builder()
        .default_headers(headers_from(opts.get("headers")?)?)
        .timeout(ms(&opts, "timeout_ms", 5000)?)
        .connect_timeout(ms(&opts, "connect_timeout_ms", 2000)?)
        .user_agent(concat!("xradius/", env!("CARGO_PKG_VERSION")));
    b = if opts
        .get::<Option<bool>>("follow_redirects")?
        .unwrap_or(false)
    {
        b.redirect(reqwest::redirect::Policy::limited(5))
    } else {
        b.redirect(reqwest::redirect::Policy::none())
    };
    if opts.get::<Option<bool>>("tls_verify")? == Some(false) {
        tracing::warn!(target: "xradius::lua", "http.client with tls_verify = false");
        b = b.danger_accept_invalid_certs(true);
    }
    if let Some(path) = opts.get::<Option<String>>("ca_file")? {
        let pem = std::fs::read(&path)
            .map_err(|e| mlua::Error::runtime(format!("ca_file {path}: {e}")))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| mlua::Error::runtime(format!("ca_file {path}: {e}")))?;
        b = b.tls_certs_merge(certs);
    }
    let client = b
        .build()
        .map_err(|e| mlua::Error::runtime(format!("http.client: {}", error_chain(&e))))?;
    Ok(HttpClient {
        client,
        base_url: opts
            .get::<Option<String>>("base_url")?
            .map(|u| u.trim_end_matches('/').to_string()),
        max_body: opts.get::<Option<usize>>("max_body")?.unwrap_or(1 << 20),
    })
}

impl HttpClient {
    fn url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            return path.to_string();
        }
        match &self.base_url {
            Some(b) if path.starts_with('/') => format!("{b}{path}"),
            Some(b) => format!("{b}/{path}"),
            None => path.to_string(),
        }
    }
}

async fn call(
    lua: Lua,
    this: UserDataRef<HttpClient>,
    method: reqwest::Method,
    path: String,
    opts: Option<Table>,
) -> mlua::Result<(LuaValue, LuaValue)> {
    let mut rb = this.client.request(method, this.url(&path));
    if let Some(o) = &opts {
        if let Some(q) = o.get::<Option<Table>>("query")? {
            let mut pairs = Vec::new();
            for pair in q.pairs::<String, LuaValue>() {
                let (k, v) = pair?;
                match v {
                    LuaValue::Table(list) => {
                        for x in list.sequence_values::<LuaValue>() {
                            pairs.push((k.clone(), query_text(&x?)?));
                        }
                    }
                    v => pairs.push((k, query_text(&v)?)),
                }
            }
            rb = rb.query(&pairs);
        }
        rb = rb.headers(headers_from(o.get("headers")?)?);
        if let Some(ms) = o.get::<Option<u64>>("timeout_ms")? {
            rb = rb.timeout(Duration::from_millis(ms));
        }
        let json: LuaValue = o.get("json")?;
        if !json.is_nil() {
            let v: serde_json::Value = lua.from_value(json)?;
            let body = serde_json::to_vec(&v).map_err(|e| mlua::Error::runtime(e.to_string()))?;
            rb = rb
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        } else if let Some(body) = o.get::<Option<mlua::LuaString>>("body")? {
            rb = rb.body(body.as_bytes().to_vec());
        }
    }
    let max_body = this.max_body;
    drop(this);

    let result = spawn_io(async move {
        let mut resp = rb.send().await?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        if resp.content_length().is_some_and(|n| n > max_body as u64) {
            return Err(Failure::TooLarge(max_body));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > max_body {
                return Err(Failure::TooLarge(max_body));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            headers,
            body,
        })
    })
    .await?;

    match result {
        Ok(r) => Ok((LuaValue::Table(response_table(&lua, r)?), LuaValue::Nil)),
        Err(f) => {
            let (kind, msg) = match f {
                Failure::Timeout(m) => ("timeout", m),
                Failure::Connect(m) => ("connect", m),
                Failure::TooLarge(n) => {
                    ("body_too_large", format!("response body exceeds {n} bytes"))
                }
                Failure::Other(m) => ("request", m),
            };
            Ok((LuaValue::Nil, error_table(&lua, kind, msg)?))
        }
    }
}

fn query_text(v: &LuaValue) -> mlua::Result<String> {
    match v {
        LuaValue::String(s) => Ok(s.to_str()?.to_string()),
        LuaValue::Integer(i) => Ok(i.to_string()),
        LuaValue::Number(n) => Ok(n.to_string()),
        LuaValue::Boolean(b) => Ok(b.to_string()),
        other => Err(mlua::Error::runtime(format!(
            "query values must be strings or numbers, not {}",
            other.type_name()
        ))),
    }
}

fn response_table(lua: &Lua, r: Reply) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.raw_set("status", r.status)?;
    let h = lua.create_table()?;
    for (k, v) in r.headers {
        let joined = match h.raw_get::<Option<String>>(k.as_str())? {
            Some(prev) => format!("{prev}, {v}"),
            None => v,
        };
        h.raw_set(k, joined)?;
    }
    t.raw_set("headers", h)?;
    t.raw_set("body", lua.create_string(&r.body)?)?;
    let mt: Table = lua.named_registry_value(RESPONSE_MT)?;
    t.set_metatable(Some(mt))?;
    Ok(t)
}

impl UserData for HttpClient {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for (name, method) in [
            ("get", reqwest::Method::GET),
            ("post", reqwest::Method::POST),
            ("put", reqwest::Method::PUT),
            ("patch", reqwest::Method::PATCH),
            ("delete", reqwest::Method::DELETE),
        ] {
            m.add_async_method(
                name,
                move |lua, this, (path, opts): (String, Option<Table>)| {
                    call(lua, this, method.clone(), path, opts)
                },
            );
        }
        m.add_async_method(
            "request",
            |lua, this, (method, path, opts): (String, String, Option<Table>)| async move {
                let method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
                    .map_err(|_| mlua::Error::runtime(format!("bad HTTP method {method}")))?;
                call(lua, this, method, path, opts).await
            },
        );
    }
}

pub(crate) fn install(lua: &Lua) -> mlua::Result<()> {
    let methods = lua.create_table()?;
    methods.raw_set(
        "json",
        lua.create_function(|lua, t: Table| {
            let body: mlua::LuaString = t.raw_get("body")?;
            json_decode(lua, &body.as_bytes())
        })?,
    )?;
    let mt = lua.create_table()?;
    mt.raw_set("__index", methods)?;
    lua.set_named_registry_value(RESPONSE_MT, mt)?;

    let http = lua.create_table()?;
    http.raw_set(
        "client",
        lua.create_function(|lua, opts: Option<Table>| {
            let opts = match opts {
                Some(o) => o,
                None => lua.create_table()?,
            };
            new_client(lua, opts)
        })?,
    )?;
    lua.globals().raw_set("http", http)?;
    Ok(())
}
