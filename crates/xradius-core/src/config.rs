//! TOML configuration: what the process needs before any policy runs, plus credentials.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default, rename = "listener")]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default, rename = "client")]
    pub clients: Vec<ClientConfig>,
    /// Dynamic client sources (`type = "netbox"`), interpreted by the daemon.
    #[serde(default, rename = "client_source")]
    pub client_sources: Vec<toml::Table>,
    /// Policy name → policy-specific settings, interpreted by the policy factory.
    #[serde(default, rename = "policy")]
    pub policies: BTreeMap<String, toml::Table>,
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// HTTP control API; off when absent.
    pub control: Option<ControlConfig>,
    /// `[pg.<name>]` database pools, interpreted by the Lua engine.
    #[serde(default)]
    pub pg: BTreeMap<String, toml::Table>,
    /// Upstream RADIUS servers for proxying.
    #[serde(default)]
    pub proxy: ProxyConfig,
    /// `[eap]` settings, interpreted by the Lua engine.
    #[serde(default)]
    pub eap: toml::Table,
    /// `[lua]` settings, interpreted by the Lua engine.
    #[serde(default)]
    pub lua: toml::Table,
    /// Directory of the configuration file; relative paths resolve against it.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub bind: SocketAddr,
    /// Bearer token clients must send; required.
    pub token_file: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    /// Address for the Prometheus `/metrics` endpoint; off when unset.
    pub metrics_bind: Option<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_workers")]
    pub workers: usize,
    /// FreeRADIUS dictionary to load on top of the embedded set: `"auto"` (use an
    /// installed one if found, e.g. from the `freeradius-common` package), `"off"`,
    /// or the path of its main `dictionary` file.
    #[serde(default = "default_freeradius")]
    pub freeradius_dictionary: String,
    /// Extra dictionary files loaded last (they override earlier definitions).
    #[serde(default)]
    pub dictionaries: Vec<PathBuf>,
    /// Time a policy may take before the request is dropped.
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    /// How long a reply is kept to answer retransmits.
    #[serde(default = "default_dedup_secs")]
    pub dedup_secs: u64,
    /// Persistent state: cache snapshots, last-known client lists.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Receive buffer per listener socket, in bytes. A burst larger than the buffer is
    /// dropped by the kernel before xradius sees it; Linux caps the value at
    /// `net.core.rmem_max`.
    #[serde(default = "default_recv_buffer")]
    pub recv_buffer: usize,
    /// Maximum requests queued per worker.
    #[serde(default = "default_queue")]
    pub worker_queue: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            workers: default_workers(),
            freeradius_dictionary: default_freeradius(),
            dictionaries: Vec::new(),
            deadline_ms: default_deadline_ms(),
            dedup_secs: default_dedup_secs(),
            worker_queue: default_queue(),
            state_dir: default_state_dir(),
            recv_buffer: default_recv_buffer(),
        }
    }
}

fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(8)
}
fn default_recv_buffer() -> usize {
    4 << 20
}
fn default_state_dir() -> PathBuf {
    "/var/lib/xradius".into()
}
fn default_freeradius() -> String {
    "auto".into()
}
fn default_deadline_ms() -> u64 {
    3000
}
fn default_dedup_secs() -> u64 {
    30
}
fn default_queue() -> usize {
    1024
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerKind {
    Auth,
    Acct,
    /// RADIUS over TLS (RFC 6614): authentication, accounting and Status-Server.
    Radsec,
}

/// Certificates for a RadSec listener or upstream.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// CA that signed the peer's certificate (required: RadSec authenticates both ends).
    pub ca_file: PathBuf,
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
    /// Name in the server certificate (upstreams); default: the address's IP.
    pub server_name: Option<String>,
}

/// `[proxy.pool.<name>]`: upstream servers tried in order (failover).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    #[serde(rename = "server")]
    pub servers: Vec<UpstreamConfig>,
    /// Wait per try.
    #[serde(default = "default_proxy_timeout")]
    pub timeout_ms: u64,
    /// Extra tries per server over UDP (RadSec does not retransmit).
    #[serde(default = "default_proxy_retries")]
    pub retries: u32,
    /// Status-Server probe interval; 0 turns health checks off.
    #[serde(default = "default_status_interval")]
    pub status_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Authentication (and RadSec) address.
    pub address: SocketAddr,
    /// Accounting address over UDP; default: the authentication port + 1.
    pub acct_address: Option<SocketAddr>,
    pub secret: Option<String>,
    pub secret_file: Option<PathBuf>,
    #[serde(default)]
    pub transport: Transport,
    pub tls: Option<TlsFiles>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Udp,
    Radsec,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default, rename = "pool")]
    pub pools: BTreeMap<String, PoolConfig>,
}

fn default_proxy_timeout() -> u64 {
    1000
}
fn default_proxy_retries() -> u32 {
    2
}
fn default_status_interval() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub name: String,
    pub bind: SocketAddr,
    #[serde(rename = "type")]
    pub kind: ListenerKind,
    pub policy: String,
    /// Policy for Access-Requests that carry EAP-Message (802.1X), so MAB and 802.1X
    /// from one switch port can share this listener.
    pub eap_policy: Option<String>,
    /// Required for `type = "radsec"`.
    pub tls: Option<TlsFiles>,
}

/// Message-Authenticator requirement for a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(untagged)]
pub enum RequireMa {
    Bool(bool),
    #[default]
    #[serde(skip)]
    AutoDefault,
    Mode(MaMode),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MaMode {
    Auto,
}

/// Normalised Message-Authenticator policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaPolicy {
    Required,
    Optional,
    /// Required once the client has sent a valid one.
    Auto,
}

impl From<RequireMa> for MaPolicy {
    fn from(r: RequireMa) -> Self {
        match r {
            RequireMa::Bool(true) => MaPolicy::Required,
            RequireMa::Bool(false) => MaPolicy::Optional,
            RequireMa::AutoDefault | RequireMa::Mode(MaMode::Auto) => MaPolicy::Auto,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    pub networks: Vec<IpNet>,
    /// File holding the shared secret (trailing newline stripped).
    pub secret_file: Option<PathBuf>,
    /// Inline secret; for development only.
    pub secret: Option<String>,
    #[serde(default)]
    pub require_message_authenticator: RequireMa,
    pub nas_type: Option<String>,
    /// Overrides the listener's policy for this client.
    pub policy: Option<String>,
    /// Overrides the listener's eap_policy for this client.
    pub eap_policy: Option<String>,
    pub rate_limit_pps: Option<u32>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Port for Disconnect/CoA requests to this client (default 3799).
    pub coa_port: Option<u16>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg = Self::parse(&text)?;
        cfg.base_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        cfg.resolve_paths();
        Ok(cfg)
    }

    /// Makes relative paths absolute against `base_dir` (the configuration's directory),
    /// so they do not depend on the working directory.
    pub fn resolve_paths(&mut self) {
        let base = self.base_dir.clone();
        let fix = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        fix(&mut self.server.state_dir);
        self.server.dictionaries.iter_mut().for_each(fix);
        for c in &mut self.clients {
            if let Some(p) = &mut c.secret_file {
                fix(p);
            }
        }
        if let Some(c) = &mut self.control {
            fix(&mut c.token_file);
        }
        let fix_tls = |t: &mut TlsFiles| {
            for p in [&mut t.cert_file, &mut t.key_file, &mut t.ca_file] {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
            for p in &mut t.crl_files {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        };
        for l in &mut self.listeners {
            if let Some(t) = &mut l.tls {
                fix_tls(t);
            }
        }
        for p in self.proxy.pools.values_mut() {
            for u in &mut p.servers {
                if let Some(f) = &mut u.secret_file
                    && f.is_relative()
                {
                    *f = base.join(&*f);
                }
                if let Some(t) = &mut u.tls {
                    fix_tls(t);
                }
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError::Invalid(m));
        if self.listeners.is_empty() {
            return bad("at least one [[listener]] is required".into());
        }
        if self.server.workers == 0 {
            return bad("server.workers must be at least 1".into());
        }
        let known = |p: &str| self.policies.contains_key(p);
        for l in &self.listeners {
            if (l.kind == ListenerKind::Radsec) != l.tls.is_some() {
                return bad(format!(
                    "listener {}: tls is required for type = \"radsec\" and only allowed there",
                    l.name
                ));
            }
            for p in std::iter::once(&l.policy).chain(&l.eap_policy) {
                if !known(p) {
                    return bad(format!("listener {} uses unknown policy {p}", l.name));
                }
            }
        }
        for c in &self.clients {
            if c.secret.is_none() == c.secret_file.is_none() {
                return bad(format!(
                    "client {}: set exactly one of secret or secret_file",
                    c.name
                ));
            }
            if c.networks.is_empty() {
                return bad(format!("client {}: networks is empty", c.name));
            }
            for p in c.policy.iter().chain(&c.eap_policy) {
                if !known(p) {
                    return bad(format!("client {} uses unknown policy {p}", c.name));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[server]
workers = 2

[[listener]]
name = "auth"
bind = "127.0.0.1:1812"
type = "auth"
policy = "mab"

[[client]]
name = "switches"
networks = ["10.20.0.0/24", "2001:db8::/32"]
secret = "testing123"
require_message_authenticator = "auto"
nas_type = "fs"

[[client]]
name = "legacy"
networks = ["10.30.0.1/32"]
secret_file = "/etc/xradius/secrets/legacy"
require_message_authenticator = false

[policy.mab]
preset = "static"
"#;

    #[test]
    fn relative_paths_follow_the_config_file() {
        let dir = std::env::temp_dir().join(format!("xradius-cfg-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        std::fs::write(
            dir.join("x.toml"),
            "[[listener]]\nname = \"a\"\nbind = \"127.0.0.1:0\"\ntype = \"auth\"\npolicy = \"p\"\n\
             [[client]]\nname = \"c\"\nnetworks = [\"10.0.0.0/8\"]\nsecret_file = \"secrets/c\"\n\
             [policy.p]\npreset = \"static\"\n",
        )
        .unwrap();
        let cfg = Config::load(&dir.join("x.toml")).unwrap();
        assert_eq!(
            cfg.clients[0].secret_file.as_deref(),
            Some(dir.join("secrets/c").as_path())
        );
        assert_eq!(cfg.server.state_dir, PathBuf::from("/var/lib/xradius"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_sample() {
        let c = Config::parse(SAMPLE).unwrap();
        assert_eq!(c.server.workers, 2);
        assert_eq!(c.listeners[0].kind, ListenerKind::Auth);
        assert_eq!(
            MaPolicy::from(c.clients[0].require_message_authenticator),
            MaPolicy::Auto
        );
        assert_eq!(
            MaPolicy::from(c.clients[1].require_message_authenticator),
            MaPolicy::Optional
        );
        assert!(c.policies.contains_key("mab"));
    }

    #[test]
    fn rejects_unknown_policy_and_fields() {
        assert!(Config::parse(&SAMPLE.replace("policy = \"mab\"", "policy = \"nope\"")).is_err());
        assert!(Config::parse(&SAMPLE.replace("nas_type", "nas_typo")).is_err());
        let eap = SAMPLE.replacen(
            "policy = \"mab\"",
            "policy = \"mab\"\neap_policy = \"nope\"",
            1,
        );
        assert!(Config::parse(&eap).is_err());
        assert!(Config::parse(&eap.replace("\"nope\"", "\"mab\"")).is_ok());
    }
}
