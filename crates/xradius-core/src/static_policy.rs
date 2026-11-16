//! `preset = "static"`: users and replies from the TOML file. Used for tests, labs and
//! as a fallback before Lua policies are configured.
//!
//! ```toml
//! [policy.lab]
//! preset = "static"
//! default = "reject"            # or "accept"
//! [[policy.lab.user]]
//! name = "aa:bb:cc:dd:ee:ff"    # MAC notations are normalised
//! password = "optional"
//! reply = { "Tunnel-Type:1" = "VLAN", "Tunnel-Medium-Type:1" = "IEEE-802", "Tunnel-Private-Group-Id:1" = "120" }
//! ```

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;
use subtle::ConstantTimeEq;
use xradius_proto::attr::parse_mac;
use xradius_proto::crypto::chap;
use xradius_proto::{Avp, Code, Dictionary, Value};

use crate::request::{LocalBoxFuture, Outcome, Policy, PolicyFactory, Request};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticConfig {
    #[allow(dead_code)]
    preset: String,
    #[serde(default)]
    default: DefaultAction,
    #[serde(default, rename = "user")]
    users: Vec<UserConfig>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DefaultAction {
    #[default]
    Reject,
    Accept,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserConfig {
    name: String,
    password: Option<String>,
    #[serde(default)]
    reply: toml::Table,
}

#[derive(Debug)]
struct User {
    password: Option<Vec<u8>>,
    reply: Vec<Avp>,
}

#[derive(Debug)]
struct StaticData {
    default: DefaultAction,
    users: HashMap<String, User>,
}

/// Factory for every policy in the config with `preset = "static"`.
#[derive(Debug, Clone, Default)]
pub struct StaticPolicyFactory {
    policies: Arc<HashMap<String, StaticData>>,
}

impl StaticPolicyFactory {
    /// Builds static policies from `[policy.*]` tables with `preset = "static"`.
    pub fn from_config(
        dict: &Dictionary,
        policies: &std::collections::BTreeMap<String, toml::Table>,
    ) -> Result<Self, String> {
        let mut out = HashMap::new();
        for (name, table) in policies {
            if table.get("preset").and_then(|v| v.as_str()) != Some("static") {
                continue;
            }
            let cfg: StaticConfig = table
                .clone()
                .try_into()
                .map_err(|e| format!("policy {name}: {e}"))?;
            let mut users = HashMap::new();
            for u in cfg.users {
                let reply = parse_reply(dict, &u.reply)
                    .map_err(|e| format!("policy {name}, user {}: {e}", u.name))?;
                users.insert(
                    normalize_user(&u.name),
                    User {
                        password: u.password.map(String::into_bytes),
                        reply,
                    },
                );
            }
            out.insert(
                name.clone(),
                StaticData {
                    default: cfg.default,
                    users,
                },
            );
        }
        Ok(Self {
            policies: Arc::new(out),
        })
    }

    pub fn handles(&self, policy: &str) -> bool {
        self.policies.contains_key(policy)
    }
}

/// Parses `{ "Attr[:tag]" = value }` into AVPs using the dictionary.
pub fn parse_reply(dict: &Dictionary, table: &toml::Table) -> Result<Vec<Avp>, String> {
    let mut out = Vec::new();
    for (key, value) in table {
        let (name, tag) = match key.rsplit_once(':') {
            Some((n, t)) => (
                n,
                Some(t.parse::<u8>().map_err(|_| format!("bad tag in {key}"))?),
            ),
            None => (key.as_str(), None),
        };
        let def = dict
            .attr(name)
            .ok_or_else(|| format!("unknown attribute {name}"))?;
        let values: Vec<String> = match value {
            toml::Value::Array(a) => a.iter().map(toml_text).collect(),
            v => vec![toml_text(v)],
        };
        for v in values {
            let parsed = Value::parse(dict, def, &v).map_err(|e| e.to_string())?;
            out.push(match tag {
                Some(t) => Avp::tagged(def.id, t, parsed),
                None => Avp::new(def.id, parsed),
            });
        }
    }
    Ok(out)
}

fn toml_text(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn normalize_user(name: &str) -> String {
    match parse_mac(name) {
        Some(m) => Value::Ether(m).to_string(),
        None => name.to_string(),
    }
}

impl PolicyFactory for StaticPolicyFactory {
    fn create(&self, _worker: usize) -> Result<Box<dyn Policy>, String> {
        Ok(Box::new(self.clone()))
    }
}

impl Policy for StaticPolicyFactory {
    fn handle<'a>(&'a self, req: &'a Request) -> LocalBoxFuture<'a, Outcome> {
        let out = self.decide(req);
        Box::pin(async move { out })
    }
}

impl StaticPolicyFactory {
    fn decide(&self, req: &Request) -> Outcome {
        let Some(data) = self.policies.get(&*req.policy) else {
            return Outcome::Drop(format!("no static policy {}", req.policy));
        };
        if req.code == Code::ACCOUNTING_REQUEST {
            return Outcome::AccountingResponse(Vec::new());
        }
        let user = req
            .get("User-Name")
            .and_then(Value::as_bytes)
            .map(|b| normalize_user(&String::from_utf8_lossy(b)));
        let Some(user) = user else {
            return Outcome::Reject(Vec::new());
        };
        match data.users.get(&user) {
            Some(u) if password_ok(req, u) => Outcome::Accept(u.reply.clone()),
            Some(_) => Outcome::Reject(Vec::new()),
            None if data.default == DefaultAction::Accept => Outcome::Accept(Vec::new()),
            None => Outcome::Reject(Vec::new()),
        }
    }
}

fn password_ok(req: &Request, u: &User) -> bool {
    let Some(expected) = &u.password else {
        return true;
    };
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
