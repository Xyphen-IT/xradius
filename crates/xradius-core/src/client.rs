//! RADIUS clients (NAS devices): longest-prefix lookup by source address.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ipnet::IpNet;
use xradius_proto::SharedSecret;

use crate::config::{ClientConfig, ConfigError, MaPolicy};

#[derive(Debug)]
pub struct Client {
    pub name: String,
    pub secret: SharedSecret,
    pub ma_policy: MaPolicy,
    /// Set once a valid Message-Authenticator was seen (for `MaPolicy::Auto`).
    ma_seen: AtomicBool,
    pub nas_type: Option<String>,
    pub policy: Option<String>,
    pub rate_limit_pps: Option<u32>,
    pub tags: Vec<String>,
}

impl Client {
    pub fn new(name: impl Into<String>, secret: SharedSecret, ma_policy: MaPolicy) -> Self {
        Self {
            name: name.into(),
            secret,
            ma_policy,
            ma_seen: AtomicBool::new(false),
            nas_type: None,
            policy: None,
            rate_limit_pps: None,
            tags: Vec::new(),
        }
    }

    pub fn from_config(c: &ClientConfig) -> Result<Self, ConfigError> {
        let secret = match (&c.secret, &c.secret_file) {
            (Some(s), _) => SharedSecret::new(s.as_bytes()),
            (None, Some(p)) => read_secret(p)?,
            (None, None) => {
                return Err(ConfigError::Invalid(format!(
                    "client {}: no secret",
                    c.name
                )));
            }
        };
        if secret.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "client {}: empty secret",
                c.name
            )));
        }
        if secret.len() < 16 {
            tracing::warn!(client = %c.name, "shared secret is shorter than 16 characters");
        }
        Ok(Self {
            nas_type: c.nas_type.clone(),
            policy: c.policy.clone(),
            rate_limit_pps: c.rate_limit_pps,
            tags: c.tags.clone(),
            ..Self::new(
                c.name.clone(),
                secret,
                c.require_message_authenticator.into(),
            )
        })
    }

    /// Whether a request from this client must carry Message-Authenticator.
    pub fn requires_message_authenticator(&self) -> bool {
        match self.ma_policy {
            MaPolicy::Required => true,
            MaPolicy::Optional => false,
            MaPolicy::Auto => self.ma_seen.load(Ordering::Relaxed),
        }
    }

    pub fn note_message_authenticator(&self) {
        if self.ma_policy == MaPolicy::Auto && !self.ma_seen.swap(true, Ordering::Relaxed) {
            tracing::info!(client = %self.name, "client sends Message-Authenticator; now required");
        }
    }
}

fn read_secret(p: &Path) -> Result<SharedSecret, ConfigError> {
    let mut s = std::fs::read(p).map_err(|source| ConfigError::Read {
        path: p.to_path_buf(),
        source,
    })?;
    while matches!(s.last(), Some(b'\n' | b'\r')) {
        s.pop();
    }
    Ok(SharedSecret::new(s))
}

#[derive(Debug, Default)]
pub struct ClientTable {
    /// Sorted by prefix length, longest first.
    entries: Vec<(IpNet, Arc<Client>)>,
}

impl ClientTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_config(clients: &[ClientConfig]) -> Result<Self, ConfigError> {
        let mut t = Self::new();
        for c in clients {
            t.insert(c.networks.clone(), Client::from_config(c)?);
        }
        Ok(t)
    }

    pub fn insert(&mut self, networks: Vec<IpNet>, client: Client) {
        let client = Arc::new(client);
        for n in networks {
            self.entries.push((n.trunc(), client.clone()));
        }
        self.entries
            .sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Arc<Client>> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        self.entries
            .iter()
            .find(|(n, _)| n.contains(&ip))
            .map(|(_, c)| c.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        let mut t = ClientTable::new();
        t.insert(
            vec!["10.0.0.0/8".parse().unwrap()],
            Client::new("wide", SharedSecret::new("a"), MaPolicy::Optional),
        );
        t.insert(
            vec!["10.1.2.3/32".parse().unwrap()],
            Client::new("narrow", SharedSecret::new("b"), MaPolicy::Optional),
        );
        assert_eq!(
            t.lookup("10.1.2.3".parse().unwrap()).unwrap().name,
            "narrow"
        );
        assert_eq!(t.lookup("10.9.9.9".parse().unwrap()).unwrap().name, "wide");
        assert_eq!(
            t.lookup("::ffff:10.1.2.3".parse().unwrap()).unwrap().name,
            "narrow"
        );
        assert!(t.lookup("192.0.2.1".parse().unwrap()).is_none());
    }

    #[test]
    fn auto_message_authenticator_latches() {
        let c = Client::new("x", SharedSecret::new("s"), MaPolicy::Auto);
        assert!(!c.requires_message_authenticator());
        c.note_message_authenticator();
        assert!(c.requires_message_authenticator());
    }
}
