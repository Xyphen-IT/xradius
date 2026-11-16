//! Process-wide endpoint and session store, filled by every Access-Request outcome and
//! every Accounting-Request. Used for CoA (where is this MAC?), the control API and the
//! registration flow. Kept in memory and snapshotted to `server.state_dir`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use xradius_proto::Value;
use xradius_proto::attr::parse_mac;

use crate::request::Request;

/// At most this many endpoints are kept; the least recently seen go first.
const MAX_ENDPOINTS: usize = 200_000;
/// A session without accounting updates for this long is considered gone.
const SESSION_STALE: Duration = Duration::from_secs(2 * 86400);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Endpoint {
    /// Store key: a canonical MAC (`aa:bb:..`), or `user:<name>` for non-MAC users.
    pub key: String,
    /// Client (NAS) name and the address its requests came from.
    pub client: String,
    pub nas_src: IpAddr,
    /// NAS-IP-Address, when the NAS sent one.
    pub nas_ip: Option<IpAddr>,
    pub nas_port_id: Option<String>,
    /// Calling-Station-Id exactly as the NAS sent it (CoA must match it).
    pub calling_station_id: Option<String>,
    pub user: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// accept, reject, challenge or drop.
    pub last_result: Option<String>,
    pub last_auth: Option<u64>,
    pub session: Option<Session>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Session {
    pub acct_session_id: String,
    pub started: u64,
    pub updated: u64,
    pub framed_ip: Option<String>,
    pub input_octets: u64,
    pub output_octets: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `aa:bb:cc:dd:ee:ff` without allocating.
fn mac_buf(m: [u8; 6]) -> [u8; 17] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b':'; 17];
    for (i, b) in m.iter().enumerate() {
        out[i * 3] = HEX[usize::from(b >> 4)];
        out[i * 3 + 1] = HEX[usize::from(b & 0xf)];
    }
    out
}

/// Canonical store key for a MAC in any notation, else `None`.
pub fn mac_key(s: &str) -> Option<String> {
    parse_mac(s).map(|m| String::from_utf8_lossy(&mac_buf(m)).into_owned())
}

/// A store key built without allocating in the common (MAC) case.
enum Key {
    Mac([u8; 17]),
    User(String),
}

impl Key {
    fn as_str(&self) -> &str {
        match self {
            Key::Mac(b) => std::str::from_utf8(b).unwrap_or(""),
            Key::User(u) => u,
        }
    }
}

fn bytes<'a>(req: &'a Request, name: &str) -> Option<&'a [u8]> {
    req.get(name).and_then(Value::as_bytes)
}

fn mac_of(b: Option<&[u8]>) -> Option<[u8; 6]> {
    std::str::from_utf8(b?).ok().and_then(parse_mac)
}

/// Replaces `slot` only when the request carries a different value.
fn set_text(slot: &mut Option<String>, v: Option<&[u8]>) {
    if let Some(b) = v
        && slot.as_deref().map(str::as_bytes) != Some(b)
    {
        *slot = Some(String::from_utf8_lossy(b).into_owned());
    }
}

#[derive(Debug, Default)]
pub struct SessionStore {
    endpoints: Mutex<HashMap<String, Endpoint>>,
    file: Mutex<Option<PathBuf>>,
}

pub fn store() -> &'static SessionStore {
    static S: OnceLock<SessionStore> = OnceLock::new();
    S.get_or_init(SessionStore::default)
}

fn text(req: &Request, name: &str) -> Option<String> {
    req.get(name)
        .and_then(Value::as_bytes)
        .map(|b| String::from_utf8_lossy(b).into_owned())
}

fn counter(req: &Request, low: &str, high: &str) -> u64 {
    let lo = req.get(low).and_then(Value::as_u64).unwrap_or(0);
    let hi = req.get(high).and_then(Value::as_u64).unwrap_or(0);
    (hi << 32) | lo
}

impl SessionStore {
    /// Persists to `<dir>/sessions.json`, loading an existing snapshot first.
    pub fn attach(&self, dir: &std::path::Path) {
        let file = dir.join("sessions.json");
        if let Ok(bytes) = std::fs::read(&file) {
            match serde_json::from_slice::<Vec<Endpoint>>(&bytes) {
                Ok(list) => {
                    let mut m = lock(&self.endpoints);
                    for e in list {
                        m.entry(e.key.clone()).or_insert(e);
                    }
                    tracing::info!(file = %file.display(), endpoints = m.len(), "restored session store");
                }
                Err(e) => {
                    tracing::warn!(file = %file.display(), error = %e, "ignoring unreadable session snapshot")
                }
            }
        }
        *lock(&self.file) = Some(file);
    }

    pub fn flush(&self) {
        let Some(file) = lock(&self.file).clone() else {
            return;
        };
        let list: Vec<Endpoint> = lock(&self.endpoints).values().cloned().collect();
        let tmp = file.with_extension("json.tmp");
        let r = serde_json::to_vec(&list)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|()| std::fs::rename(&tmp, &file));
        if let Err(e) = r {
            tracing::warn!(file = %file.display(), error = %e, "cannot write session snapshot");
        }
    }

    fn key(req: &Request) -> Option<Key> {
        let user = bytes(req, "User-Name");
        mac_of(bytes(req, "Calling-Station-Id"))
            .or_else(|| mac_of(user))
            .map(|m| Key::Mac(mac_buf(m)))
            .or_else(|| user.map(|u| Key::User(format!("user:{}", String::from_utf8_lossy(u)))))
    }

    /// Records the outcome of an Access-Request.
    pub fn record_auth(&self, req: &Request, result: &str) {
        let Some(key) = Self::key(req) else { return };
        let t = now();
        self.update(req, &key, t, |e| {
            if e.last_result.as_deref() != Some(result) {
                e.last_result = Some(result.to_string());
            }
            e.last_auth = Some(t);
        });
    }

    /// Applies an Accounting-Request (Start, Interim-Update, Stop, Accounting-On/Off).
    pub fn record_accounting(&self, req: &Request) {
        let status = req
            .get("Acct-Status-Type")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        // Accounting-On (7) / -Off (8): the NAS restarted; its sessions are gone.
        if status == 7 || status == 8 {
            let client = req.client.name.clone();
            for e in lock(&self.endpoints).values_mut() {
                if e.client == client {
                    e.session = None;
                }
            }
            return;
        }
        let Some(key) = Self::key(req) else { return };
        let t = now();
        let sid = text(req, "Acct-Session-Id").unwrap_or_default();
        self.update(req, &key, t, |e| match status {
            2 => e.session = None,
            _ => {
                let started = match &e.session {
                    Some(s) if s.acct_session_id == sid => s.started,
                    _ => t,
                };
                e.session = Some(Session {
                    acct_session_id: sid.clone(),
                    started,
                    updated: t,
                    framed_ip: req
                        .get("Framed-IP-Address")
                        .map(|v| v.display(&req.dict, xradius_proto::AttrId::std(8))),
                    input_octets: counter(req, "Acct-Input-Octets", "Acct-Input-Gigawords"),
                    output_octets: counter(req, "Acct-Output-Octets", "Acct-Output-Gigawords"),
                });
            }
        });
    }

    fn update(&self, req: &Request, key: &Key, t: u64, f: impl FnOnce(&mut Endpoint)) {
        let mut m = lock(&self.endpoints);
        let key = key.as_str();
        if !m.contains_key(key) {
            m.insert(
                key.to_string(),
                Endpoint {
                    key: key.to_string(),
                    client: String::new(),
                    nas_src: req.src.ip(),
                    nas_ip: None,
                    nas_port_id: None,
                    calling_station_id: None,
                    user: None,
                    first_seen: t,
                    last_seen: t,
                    last_result: None,
                    last_auth: None,
                    session: None,
                },
            );
        }
        let Some(e) = m.get_mut(key) else { return };
        if e.client != req.client.name {
            e.client = req.client.name.clone();
        }
        e.nas_src = req.src.ip();
        e.nas_ip = req.get("NAS-IP-Address").and_then(|v| match v {
            Value::Ipv4(a) => Some(IpAddr::V4(*a)),
            _ => None,
        });
        set_text(&mut e.nas_port_id, bytes(req, "NAS-Port-Id"));
        set_text(&mut e.calling_station_id, bytes(req, "Calling-Station-Id"));
        set_text(&mut e.user, bytes(req, "User-Name"));
        e.last_seen = t;
        f(e);
        if m.len() > MAX_ENDPOINTS
            && let Some(oldest) = m
                .values()
                .min_by_key(|e| e.last_seen)
                .map(|e| e.key.clone())
        {
            m.remove(&oldest);
        }
    }

    /// The endpoint for a MAC (any notation) or `user:<name>` key. Sessions without
    /// recent accounting are reported as gone.
    pub fn get(&self, key: &str) -> Option<Endpoint> {
        let key = mac_key(key).unwrap_or_else(|| key.to_string());
        let mut e = lock(&self.endpoints).get(&key).cloned()?;
        if e.session
            .as_ref()
            .is_some_and(|s| now().saturating_sub(s.updated) > SESSION_STALE.as_secs())
        {
            e.session = None;
        }
        Some(e)
    }

    /// Endpoints, most recently seen first.
    pub fn list(&self, active_only: bool, limit: usize) -> Vec<Endpoint> {
        let keys: Vec<String> = lock(&self.endpoints).keys().cloned().collect();
        let mut v: Vec<Endpoint> = keys
            .iter()
            .filter_map(|k| self.get(k))
            .filter(|e| !active_only || e.session.is_some())
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.last_seen));
        v.truncate(limit);
        v
    }
}
