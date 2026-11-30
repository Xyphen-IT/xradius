//! Operator tools: `test-auth`, `snippet` and `init`.

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, bail};
use xradius_core::config::{ListenerKind, MaPolicy};
use xradius_core::{Client, Outcome, Policy, PolicyFactory, Request};
use xradius_proto::{Avp, Code, SharedSecret, Value};

use crate::Loaded;

pub struct TestAuth {
    pub mac: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub client: Option<String>,
    pub nas_type: Option<String>,
    pub policy: Option<String>,
}

/// Runs one Access-Request through the configured policy, without a switch.
pub fn test_auth(l: &Loaded, t: TestAuth) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    let dict = l.dict.clone();

    let client = match &t.client {
        Some(name) => {
            let table = rt.block_on(l.clients.sync())?;
            let c = table
                .clients()
                .into_iter()
                .find(|c| &c.name == name)
                .with_context(|| format!("no client named {name}"))?;
            let mut copy = Client::new(
                c.name.clone(),
                SharedSecret::new(*b"test-auth"),
                MaPolicy::Optional,
            );
            copy.nas_type = t.nas_type.clone().or_else(|| c.nas_type.clone());
            copy.policy = c.policy.clone();
            copy.tags = c.tags.clone();
            copy
        }
        None => {
            let mut c = Client::new(
                "test-auth",
                SharedSecret::new(*b"test-auth"),
                MaPolicy::Optional,
            );
            c.nas_type = t.nas_type.clone();
            c
        }
    };
    let policy = t
        .policy
        .clone()
        .or_else(|| client.policy.clone())
        .or_else(|| {
            l.cfg
                .listeners
                .iter()
                .find(|x| x.kind == ListenerKind::Auth)
                .map(|x| x.policy.clone())
        })
        .context("no policy: pass --policy")?;

    let mut attrs: Vec<(&str, String)> = Vec::new();
    match (&t.mac, &t.user) {
        (Some(mac), None) => {
            let m = xradius_proto::attr::parse_mac(mac).context("--mac is not a MAC address")?;
            let bare: String = m.iter().map(|b| format!("{b:02x}")).collect();
            let dash: Vec<String> = m.iter().map(|b| format!("{b:02X}")).collect();
            attrs.push(("User-Name", bare.clone()));
            attrs.push(("User-Password", bare));
            attrs.push(("Calling-Station-Id", dash.join("-")));
            attrs.push(("Service-Type", "Call-Check".into()));
        }
        (None, Some(user)) => {
            attrs.push(("User-Name", user.clone()));
            attrs.push(("User-Password", t.password.clone().unwrap_or_default()));
        }
        _ => bail!("pass either --mac or --user"),
    }
    attrs.push(("NAS-Port-Id", "test-auth".into()));
    let attributes = attrs
        .iter()
        .map(|(n, v)| {
            let def = dict
                .attr(n)
                .with_context(|| format!("dictionary lacks {n}"))?;
            Ok(Avp::new(def.id, Value::parse(&dict, def, v)?))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let req = Request {
        code: Code::ACCESS_REQUEST,
        identifier: 0,
        authenticator: rand::random(),
        src: SocketAddr::from(([192, 0, 2, 1], 50000)),
        listener: Arc::from("test-auth"),
        policy: Arc::from(policy.as_str()),
        client: Arc::new(client),
        dict: dict.clone(),
        attributes,
        received: Instant::now(),
    };

    println!(
        "request (policy {policy}, client {}, nas_type {}):",
        req.client.name,
        req.client.nas_type.as_deref().unwrap_or("-")
    );
    for (n, v) in &attrs {
        let shown = if *n == "User-Password" {
            "<hidden>"
        } else {
            v.as_str()
        };
        println!("  {n} = {shown}");
    }
    let outcome = local.block_on(&rt, async {
        let p: std::rc::Rc<dyn Policy> =
            std::rc::Rc::from(l.factory.create(0).map_err(anyhow::Error::msg)?);
        let t0 = Instant::now();
        let o = p.handle(&req).await;
        anyhow::Ok((o, t0.elapsed()))
    })?;
    let (outcome, took) = outcome;
    // Let deferred steps (notfound hooks) finish.
    rt.block_on(local);

    let (label, avps) = match &outcome {
        Outcome::Accept(a) => ("Access-Accept", a.as_slice()),
        Outcome::Reject(a) => ("Access-Reject", a.as_slice()),
        Outcome::Challenge(a) => ("Access-Challenge", a.as_slice()),
        Outcome::AccountingResponse(a) => ("Accounting-Response", a.as_slice()),
        Outcome::Drop(reason) => {
            println!("result: no reply ({reason}) after {took:?}");
            return Ok(());
        }
    };
    println!("result: {label} after {took:?}");
    for a in avps {
        let name = dict.attr_by_id(a.id).map_or("?", |d| d.name.as_str());
        let tag = a.tag.map(|t| format!(":{t}")).unwrap_or_default();
        println!("  {name}{tag} = {}", a.value.display(&dict, a.id));
    }
    Ok(())
}

/// Switch configuration for MAB against this server.
pub fn snippet(nas: &str, server: &str, interface: &str) -> anyhow::Result<String> {
    Ok(match nas {
        "fs" => format!(
            "! FS.com S3900-R (e.g. S3900-48T6S-R; interfaces g0/N). MAB follows the 802.1X
! timeout (tx-period). VLAN assignment from RADIUS is not documented: verify in the lab.
aaa authentication dot1x default group radius
aaa accounting network default start-stop group radius
radius-server host {server} auth-port 1812 acct-port 1813
radius-server key <secret>
dot1x enable
dot1x mabformat 3
dot1x timeout tx-period 5
interface {interface}
 switchport mode access
 dot1x port-control auto
 dot1x mab
 dot1x accounting enable
"
        ),
        "huawei" => format!(
            "# Huawei VRP (S6730 and similar), unified NAC mode
radius-server template xradius
 radius-server shared-key cipher <secret>
 radius-server authentication {server} 1812
 radius-server accounting {server} 1813
 radius-server retransmit 2 timeout 5
radius-server authorization {server} shared-key cipher <secret>
aaa
 authentication-scheme xradius
  authentication-mode radius
 domain xradius
  authentication-scheme xradius
  radius-server xradius
mac-access-profile name xradius
authentication-profile name xradius-mab
 mac-access-profile xradius
 access-domain xradius force
interface {interface}
 port link-type hybrid
 authentication-profile xradius-mab
"
        ),
        "juniper" => format!(
            "# Juniper EX (non-ELS, e.g. EX3300); the VLAN must exist on the switch
set access radius-server {server} secret \"<secret>\" timeout 3 retry 2
set access profile xradius authentication-order radius
set access profile xradius radius authentication-server {server}
set protocols dot1x authenticator authentication-profile-name xradius
set protocols dot1x authenticator interface {interface} mac-radius restrict
set protocols dot1x authenticator interface {interface} mac-radius authentication-protocol pap
"
        ),
        other => bail!("no snippet for nas type {other:?} (fs, huawei, juniper)"),
    })
}

/// Writes a starter configuration for NetBox MAB.
pub fn init(
    dir: &Path,
    url: Option<String>,
    tag: Option<String>,
    force: bool,
) -> anyhow::Result<()> {
    let config = dir.join("xradius.toml");
    if config.exists() && !force {
        bail!("{} exists; pass --force to overwrite", config.display());
    }
    let stdin = std::io::stdin();
    let ask = |q: &str, default: Option<&str>| -> anyhow::Result<String> {
        match default {
            Some(d) => print!("{q} [{d}]: "),
            None => print!("{q}: "),
        }
        std::io::stdout().flush()?;
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        let line = line.trim().to_string();
        match (line.is_empty(), default) {
            (true, Some(d)) => Ok(d.to_string()),
            (true, None) => bail!("{q} is required"),
            _ => Ok(line),
        }
    };
    let url = match url {
        Some(u) => u,
        None => ask("NetBox URL", None)?,
    };
    let url = url.trim_end_matches('/').to_string();
    let token = ask("NetBox API token (read-only is enough)", None)?;
    let tag = match tag {
        Some(t) => t,
        None => ask(
            "NetBox tag of switches that may use this server",
            Some("xradius"),
        )?,
    };

    print!("testing NetBox ... ");
    std::io::stdout().flush()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let version = rt.block_on(netbox_version(&url, &token))?;
    println!("NetBox {version}");
    let major_minor: Vec<u32> = version
        .split('.')
        .take(2)
        .filter_map(|p| p.parse().ok())
        .collect();
    if major_minor.as_slice() < [4, 2].as_slice() {
        println!("warning: netbox-mab needs NetBox 4.2 or newer (MAC address objects)");
    }

    let secrets = dir.join("secrets");
    std::fs::create_dir_all(&secrets)?;
    write_secret(&secrets.join("netbox"), &token)?;
    let shared = random_secret();
    write_secret(&secrets.join("switches"), &shared)?;
    std::fs::write(&config, starter_config(&url, &tag))?;
    println!("wrote {}", config.display());
    println!(
        "wrote {} and {} (mode 0600)",
        secrets.join("netbox").display(),
        secrets.join("switches").display()
    );
    println!(
        "next: put the switch secret in your switches (see `xradiusd snippet`), then `xradiusd check`"
    );
    Ok(())
}

async fn netbox_version(url: &str, token: &str) -> anyhow::Result<String> {
    let auth = if token.starts_with("nbt_") {
        format!("Bearer {token}")
    } else {
        format!("Token {token}")
    };
    let resp = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?
        .get(format!("{url}/api/status/"))
        .header(reqwest::header::AUTHORIZATION, auth)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .context("cannot reach NetBox")?;
    if !resp.status().is_success() {
        bail!("NetBox answered {} (check the token)", resp.status());
    }
    let v: serde_json::Value = serde_json::from_slice(&resp.bytes().await?)?;
    Ok(v["netbox-version"]
        .as_str()
        .unwrap_or("unknown")
        .to_string())
}

fn write_secret(path: &Path, value: &str) -> anyhow::Result<()> {
    let mut f = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(path)
            .with_context(|| format!("{}", path.display()))?
    };
    writeln!(f, "{value}")?;
    share_with_service_group(path);
    Ok(())
}

/// When run as root on a packaged install, lets the `xradius` service group read the file.
fn share_with_service_group(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gid = std::fs::read_to_string("/etc/group").ok().and_then(|g| {
            g.lines().find_map(|l| {
                let mut f = l.split(':');
                (f.next() == Some("xradius")).then(|| f.nth(1)?.parse::<u32>().ok())?
            })
        });
        if let Some(gid) = gid
            && std::os::unix::fs::chown(path, Some(0), Some(gid)).is_ok()
        {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));
        }
    }
}

fn random_secret() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..32)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

pub fn starter_config(url: &str, tag: &str) -> String {
    format!(
        r#"# Generated by `xradiusd init`. See xradius.toml(5) and /usr/share/xradius/xradius.toml for every option.

[[listener]]
name = "auth"
bind = "0.0.0.0:1812"
type = "auth"
policy = "mab"

[[listener]]
name = "acct"
bind = "0.0.0.0:1813"
type = "acct"
policy = "mab"

# Switches tagged "{tag}" in NetBox are clients at their primary IP.
[[client_source]]
type = "netbox"
url = "{url}"
token_file = "secrets/netbox"
tag = "{tag}"
secret_file = "secrets/switches"
nas_type_map = {{ fs = "fs", huawei = "huawei", juniper = "juniper", junos = "juniper" }}

[policy.mab]
preset = "netbox-mab"
url = "{url}"
token_file = "secrets/netbox"
# monitor = true            # accept everything, log what would be rejected
# on_unavailable = "drop"   # drop | reject | accept_fallback (+ fallback_vlan)
# portal_webhook_url = "https://portal.example.net/hooks/unknown-mac"
"#
    )
}
