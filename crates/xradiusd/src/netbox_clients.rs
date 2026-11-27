//! `[[client_source]] type = "netbox"`: switches become RADIUS clients because NetBox
//! says so (tag, role, site), at their primary IP. Secrets never come from NetBox; they
//! are local files, one per source with optional per-device overrides.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use xradius_core::config::{ClientConfig, RequireMa};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetBoxSource {
    #[serde(rename = "type")]
    pub kind: String,
    /// Name used in logs and for the last-known-good file.
    #[serde(default = "default_name")]
    pub name: String,
    pub url: String,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    /// Device filters (slugs); at least one is required.
    pub tag: Option<String>,
    pub role: Option<String>,
    pub site: Option<String>,
    /// Shared secret for every device of this source.
    pub secret_file: PathBuf,
    /// Optional directory with a secret file per device name, overriding `secret_file`.
    pub secret_dir: Option<PathBuf>,
    /// Platform or manufacturer slug → nas_type.
    #[serde(default)]
    pub nas_type_map: BTreeMap<String, String>,
    pub nas_type: Option<String>,
    #[serde(default)]
    pub require_message_authenticator: RequireMa,
    pub policy: Option<String>,
    pub eap_policy: Option<String>,
    pub rate_limit_pps: Option<u32>,
    pub coa_port: Option<u16>,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub tls_verify: bool,
}

impl std::fmt::Debug for NetBoxSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetBoxSource")
            .field("name", &self.name)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

fn default_name() -> String {
    "netbox".into()
}
fn default_refresh() -> u64 {
    300
}
fn default_true() -> bool {
    true
}

/// A device as remembered between runs (no secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub name: String,
    pub networks: Vec<IpNet>,
    pub nas_type: Option<String>,
    pub tags: Vec<String>,
}

fn abs(base: &Path, p: &Path) -> PathBuf {
    if p.is_relative() {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

impl NetBoxSource {
    pub fn parse(t: &toml::Table, base: &Path) -> anyhow::Result<Self> {
        let mut s: NetBoxSource = t.clone().try_into().context("[[client_source]]")?;
        if s.kind != "netbox" {
            bail!(
                "client_source {}: unknown type {:?} (available: netbox)",
                s.name,
                s.kind
            );
        }
        if s.tag.is_none() && s.role.is_none() && s.site.is_none() {
            bail!(
                "client_source {}: set tag, role or site, so not every device becomes a client",
                s.name
            );
        }
        if s.token.is_some() == s.token_file.is_some() {
            bail!(
                "client_source {}: set exactly one of token and token_file",
                s.name
            );
        }
        if let Some(f) = &s.token_file {
            let f = abs(base, f);
            let tok = std::fs::read_to_string(&f)
                .with_context(|| format!("token_file {}", f.display()))?;
            s.token = Some(tok.trim_end().to_string());
        }
        s.secret_file = abs(base, &s.secret_file);
        s.secret_dir = s.secret_dir.as_deref().map(|d| abs(base, d));
        s.ca_file = s.ca_file.as_deref().map(|d| abs(base, d));
        // Fail now rather than at the first sync.
        std::fs::metadata(&s.secret_file)
            .with_context(|| format!("secret_file {}", s.secret_file.display()))?;
        Ok(s)
    }

    fn client(&self) -> anyhow::Result<reqwest::Client> {
        let token = self.token.as_deref().unwrap_or_default();
        let auth = if token.starts_with("nbt_") {
            format!("Bearer {token}")
        } else {
            format!("Token {token}")
        };
        let mut headers = reqwest::header::HeaderMap::new();
        let mut v = reqwest::header::HeaderValue::from_str(&auth).context("token")?;
        v.set_sensitive(true);
        headers.insert(reqwest::header::AUTHORIZATION, v);
        headers.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        let mut b = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(!self.tls_verify);
        if let Some(f) = &self.ca_file {
            let pem = std::fs::read(f).with_context(|| format!("ca_file {}", f.display()))?;
            b = b.tls_certs_merge(reqwest::Certificate::from_pem_bundle(&pem)?);
        }
        Ok(b.build()?)
    }

    /// Fetches the matching devices from NetBox, following pagination.
    pub async fn fetch(&self) -> anyhow::Result<Vec<Device>> {
        let http = self.client()?;
        let mut query: Vec<(&str, String)> = vec![("limit", "250".into())];
        for (k, v) in [
            ("tag", &self.tag),
            ("role", &self.role),
            ("site", &self.site),
        ] {
            if let Some(v) = v {
                query.push((k, v.clone()));
            }
        }
        let first = format!("{}/api/dcim/devices/", self.url.trim_end_matches('/'));
        let mut next = Some(http.get(&first).query(&query));
        let mut devices = Vec::new();
        while let Some(req) = next.take() {
            let resp = req.send().await.context("NetBox request")?;
            let status = resp.status();
            if !status.is_success() {
                // NetBox explains a 400 in the body, e.g. a tag slug that does not exist.
                let body = resp.text().await.unwrap_or_default();
                let body: String = body.chars().take(300).collect();
                bail!("NetBox answered {status} for /api/dcim/devices/: {body}");
            }
            let body = resp.bytes().await.context("NetBox response")?;
            let page: Json = serde_json::from_slice(&body).context("NetBox response")?;
            for d in page["results"].as_array().into_iter().flatten() {
                if let Some(dev) = self.device(d) {
                    devices.push(dev);
                }
            }
            if let Some(url) = page["next"].as_str() {
                next = Some(http.get(url));
            }
        }
        Ok(devices)
    }

    fn device(&self, d: &Json) -> Option<Device> {
        let name = d["name"].as_str()?.to_string();
        let networks: Vec<IpNet> = ["primary_ip4", "primary_ip6"]
            .iter()
            .filter_map(|k| d[*k]["address"].as_str())
            .filter_map(|a| a.split('/').next()?.parse::<IpAddr>().ok())
            .map(IpNet::from)
            .collect();
        if networks.is_empty() {
            tracing::warn!(source = %self.name, device = %name, "device has no primary IP; skipped");
            return None;
        }
        let slug = |v: &Json| v["slug"].as_str().map(str::to_string);
        let nas_type = [
            slug(&d["platform"]),
            slug(&d["device_type"]["manufacturer"]),
        ]
        .into_iter()
        .flatten()
        .find_map(|s| self.nas_type_map.get(&s).cloned())
        .or_else(|| self.nas_type.clone());
        let tags = d["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["slug"].as_str().map(str::to_string))
            .collect();
        Some(Device {
            name,
            networks,
            nas_type,
            tags,
        })
    }

    /// Client configurations for `devices`, with secrets read from local files.
    pub fn clients(&self, devices: &[Device]) -> anyhow::Result<Vec<ClientConfig>> {
        let shared = read_secret(&self.secret_file)?;
        devices
            .iter()
            .map(|d| {
                let own = self
                    .secret_dir
                    .as_ref()
                    .map(|dir| dir.join(&d.name))
                    .filter(|p| p.is_file());
                let secret = match own {
                    Some(p) => read_secret(&p)?,
                    None => shared.clone(),
                };
                Ok(ClientConfig {
                    name: d.name.clone(),
                    networks: d.networks.clone(),
                    secret_file: None,
                    secret: Some(secret),
                    require_message_authenticator: self.require_message_authenticator,
                    nas_type: d.nas_type.clone(),
                    policy: self.policy.clone(),
                    eap_policy: self.eap_policy.clone(),
                    rate_limit_pps: self.rate_limit_pps,
                    tags: d.tags.clone(),
                    coa_port: self.coa_port,
                })
            })
            .collect()
    }

    fn snapshot_path(&self, state_dir: &Path) -> PathBuf {
        state_dir.join(format!("clients-{}.json", self.name))
    }

    pub fn save(&self, state_dir: &Path, devices: &[Device]) {
        let path = self.snapshot_path(state_dir);
        let tmp = path.with_extension("json.tmp");
        let r = serde_json::to_vec_pretty(devices)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = r {
            tracing::warn!(file = %path.display(), error = %e, "cannot save client list");
        }
    }

    pub fn load_saved(&self, state_dir: &Path) -> Option<Vec<Device>> {
        let bytes = std::fs::read(self.snapshot_path(state_dir)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

fn read_secret(p: &Path) -> anyhow::Result<String> {
    let s = std::fs::read_to_string(p).with_context(|| format!("secret {}", p.display()))?;
    let s = s.trim_end_matches(['\n', '\r']).to_string();
    if s.is_empty() {
        bail!("secret {} is empty", p.display());
    }
    Ok(s)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn stub() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (s, b) = (seen.clone(), base.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap().to_string();
                s.lock().unwrap().push(target.clone());
                let body = if !head.contains("Token tok") {
                    String::new()
                } else if target.contains("offset=1") {
                    serde_json::json!({ "next": null, "results": [
                        { "name": "sw2", "primary_ip4": null, "primary_ip6": { "address": "2001:db8::2/64" },
                          "platform": null, "device_type": { "manufacturer": { "slug": "huawei" } }, "tags": [] },
                        { "name": "no-ip", "primary_ip4": null, "primary_ip6": null, "tags": [] }
                    ]}).to_string()
                } else {
                    serde_json::json!({ "next": format!("{b}/api/dcim/devices/?limit=1&offset=1&tag=xradius"), "results": [
                        { "name": "sw1", "primary_ip4": { "address": "192.0.2.11/24" }, "primary_ip6": null,
                          "platform": { "slug": "fs-os" }, "device_type": { "manufacturer": { "slug": "fs" } },
                          "tags": [{ "slug": "xradius" }] }
                    ]}).to_string()
                };
                let status = if body.is_empty() {
                    "403 Forbidden"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (base, seen)
    }

    #[tokio::test]
    async fn devices_become_clients() {
        let dir = std::env::temp_dir().join(format!("xradius-nbc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("per-device")).unwrap();
        std::fs::write(dir.join("shared"), "shared-secret-123\n").unwrap();
        std::fs::write(dir.join("per-device/sw2"), "sw2-own-secret\n").unwrap();
        let (base, seen) = stub().await;
        let t: toml::Table = toml::from_str(&format!(
            r#"type = "netbox"
url = "{base}"
token = "tok"
tag = "xradius"
secret_file = "shared"
secret_dir = "per-device"
nas_type_map = {{ fs-os = "fs", huawei = "huawei" }}
"#
        ))
        .unwrap();
        let src = NetBoxSource::parse(&t, &dir).unwrap();
        let devices = src.fetch().await.unwrap();
        assert_eq!(
            seen.lock().unwrap()[0],
            "/api/dcim/devices/?limit=250&tag=xradius"
        );
        assert_eq!(devices.len(), 2, "device without IP skipped");
        assert_eq!(devices[0].nas_type.as_deref(), Some("fs"), "platform first");
        assert_eq!(
            devices[1].nas_type.as_deref(),
            Some("huawei"),
            "then manufacturer"
        );
        assert_eq!(devices[1].networks[0].to_string(), "2001:db8::2/128");

        let clients = src.clients(&devices).unwrap();
        assert_eq!(clients[0].secret.as_deref(), Some("shared-secret-123"));
        assert_eq!(clients[1].secret.as_deref(), Some("sw2-own-secret"));
        let table = xradius_core::ClientTable::from_config(&clients).unwrap();
        assert_eq!(
            table.lookup("192.0.2.11".parse().unwrap()).unwrap().name,
            "sw1"
        );
        assert!(table.lookup("192.0.2.12".parse().unwrap()).is_none());

        src.save(&dir, &devices);
        assert_eq!(src.load_saved(&dir).unwrap(), devices);

        let mut bad = t.clone();
        bad.insert("token".into(), "wrong".into());
        let err = NetBoxSource::parse(&bad, &dir)
            .unwrap()
            .fetch()
            .await
            .unwrap_err();
        assert!(err.to_string().contains("403"), "{err}");
        let mut unfiltered = t.clone();
        unfiltered.remove("tag");
        assert!(NetBoxSource::parse(&unfiltered, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
