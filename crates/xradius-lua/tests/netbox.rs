#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The netbox-mab preset against a NetBox 4.2+ API stub.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xradius_core::config::MaPolicy;
use xradius_core::{Client, Config, Outcome, Policy, PolicyFactory, Request};
use xradius_lua::LuaPolicyFactory;
use xradius_proto::{Avp, Code, Dictionary, SharedSecret, Value};

const TOKEN: &str = "0123456789abcdef";

#[derive(Default)]
struct NetBox {
    failing: AtomicBool,
    hits: Mutex<u64>,
    portal: Mutex<Vec<Json>>,
}

fn mac_object(mac: &str) -> Json {
    let iface = |kind: &str, id: u64| {
        json!([{ "id": 1, "url": format!("/mac/{mac}"), "mac_address": mac.to_uppercase(),
                  "assigned_object_type": kind, "assigned_object_id": id }])
    };
    let results = match mac {
        "aa:bb:cc:00:00:01" => iface("dcim.interface", 10),
        "aa:bb:cc:00:00:02" => iface("dcim.interface", 11),
        "aa:bb:cc:00:00:03" => iface("dcim.interface", 12),
        "aa:bb:cc:00:00:04" => json!([{ "id": 4, "url": "/mac/4", "mac_address": mac,
                                         "assigned_object_type": null, "assigned_object_id": null }]),
        "aa:bb:cc:00:00:05" => {
            json!([{ "id": 5, "url": "/mac/5a" }, { "id": 6, "url": "/mac/5b" }])
        }
        "aa:bb:cc:00:00:06" => iface("virtualization.vminterface", 20),
        "aa:bb:cc:00:00:07" => iface("dcim.interface", 13),
        _ => json!([]),
    };
    json!({ "count": results.as_array().unwrap().len(), "results": results })
}

fn object(path: &str) -> Option<Json> {
    let vlan = |vid: u64| json!({ "id": vid, "vid": vid, "name": format!("vlan{vid}") });
    let iface = |id: u64, dev: u64, enabled: bool, v: Json| {
        json!({ "id": id, "name": format!("eth{id}"), "enabled": enabled,
                "mode": { "value": "access", "label": "Access" }, "untagged_vlan": v,
                "custom_fields": { "mgmt_vlan": null }, "tags": [],
                "device": { "id": dev, "name": format!("host{dev}") } })
    };
    let device = |id: u64, status: &str| {
        json!({ "id": id, "name": format!("host{id}"), "status": { "value": status },
                "role": { "id": 1, "name": "Server", "slug": "server" },
                "tenant": null, "site": { "id": 1, "name": "DC1", "slug": "dc1" },
                "platform": null, "custom_fields": {}, "tags": [{ "slug": "managed" }] })
    };
    Some(match path {
        "/api/dcim/interfaces/10/" => iface(10, 100, true, vlan(120)),
        "/api/dcim/interfaces/11/" => iface(11, 101, true, vlan(120)),
        "/api/dcim/interfaces/12/" => iface(12, 100, false, vlan(120)),
        "/api/dcim/interfaces/13/" => iface(13, 100, true, Json::Null),
        "/api/dcim/devices/100/" => device(100, "active"),
        "/api/dcim/devices/101/" => device(101, "offline"),
        "/api/virtualization/interfaces/20/" => json!({ "id": 20, "name": "vnic0", "enabled": true,
            "mode": null, "untagged_vlan": vlan(130), "custom_fields": {}, "tags": [],
            "virtual_machine": { "id": 200, "name": "vm200" } }),
        "/api/virtualization/virtual-machines/200/" => device(200, "active"),
        _ => return None,
    })
}

async fn netbox() -> (SocketAddr, Arc<NetBox>) {
    let st = Arc::new(NetBox::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = st.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut n = 0;
                let head_end = loop {
                    if let Some(i) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    match sock.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(m) => n += m,
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                while n < head_end + len {
                    n += sock.read(&mut buf[n..]).await.unwrap();
                }
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("/").replace("%3A", ":");
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let query: HashMap<&str, &str> = query
                    .split('&')
                    .filter_map(|kv| kv.split_once('='))
                    .collect();
                let authorized = head.contains(&format!("authorization: Token {TOKEN}"))
                    || head.contains(&format!("Authorization: Token {TOKEN}"));
                let (status, body) = if method == "POST" && path == "/portal" {
                    st.portal
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&buf[head_end..n]).unwrap());
                    ("204 No Content", String::new())
                } else if st.failing.load(Ordering::Relaxed) {
                    *st.hits.lock().unwrap() += 1;
                    ("500 Internal Server Error", "{}".into())
                } else if !authorized {
                    ("403 Forbidden", r#"{"detail":"Invalid token"}"#.into())
                } else if path == "/api/dcim/mac-addresses/" {
                    *st.hits.lock().unwrap() += 1;
                    (
                        "200 OK",
                        mac_object(query.get("mac_address").unwrap_or(&"")).to_string(),
                    )
                } else if let Some(o) = object(path) {
                    *st.hits.lock().unwrap() += 1;
                    ("200 OK", o.to_string())
                } else {
                    ("404 Not Found", r#"{"detail":"Not found."}"#.into())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, st)
}

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xradius-nb-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        std::fs::write(dir.join("token"), format!("{TOKEN}\n")).unwrap();
        Self { dir }
    }

    fn config(&self, name: &str, nb: SocketAddr, extra: &str) -> Config {
        let mut cfg = Config::parse(&format!(
            r#"
[server]
deadline_ms = 3000
[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "{name}"
[lua]
path = []
state_dir = "state"
[policy.{name}]
preset = "netbox-mab"
url = "http://{nb}"
token_file = "token"
{extra}
"#
        ))
        .unwrap();
        cfg.base_dir = self.dir.clone();
        cfg
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mab(dict: &Arc<Dictionary>, policy: &str, mac: &str) -> Request {
    let bare = mac.replace(':', "");
    let attr = |n: &str, v: &str| {
        let d = dict.attr(n).unwrap();
        Avp::new(d.id, Value::parse(dict, d, v).unwrap())
    };
    let mut client = Client::new("sw1", SharedSecret::new(*b"s"), MaPolicy::Optional);
    client.nas_type = Some("fs".into());
    Request {
        code: Code::ACCESS_REQUEST,
        identifier: 1,
        authenticator: [0; 16],
        src: SocketAddr::from(([192, 0, 2, 10], 50000)),
        listener: Arc::from("auth"),
        policy: Arc::from(policy),
        client: Arc::new(client),
        dict: dict.clone(),
        attributes: vec![
            attr("User-Name", &bare),
            attr("User-Password", &bare),
            attr("Calling-Station-Id", &mac.replace(':', "-").to_uppercase()),
            attr("NAS-Port-Id", "Eth1/0/7"),
        ],
        received: Instant::now(),
    }
}

fn vlan(dict: &Dictionary, o: &Outcome) -> Option<String> {
    let id = dict.attr("Tunnel-Private-Group-Id").unwrap().id;
    match o {
        Outcome::Accept(a) => a
            .iter()
            .find(|x| x.id == id)
            .map(|x| String::from_utf8_lossy(x.value.as_bytes().unwrap()).into()),
        _ => None,
    }
}

fn on_worker<F, Fut>(f: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&rt, f());
}

fn policy(cfg: &Config) -> Rc<dyn Policy> {
    let f = LuaPolicyFactory::from_config(cfg).unwrap();
    Rc::from(f.create(0).unwrap())
}

#[test]
fn known_macs_get_their_vlan_and_bad_ones_are_rejected() {
    on_worker(|| async {
        let (nb, _) = netbox().await;
        let env = Env::new("decide");
        let cfg = env.config("mgmt", nb, "");
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&cfg);
        let o = p.handle(&mab(&dict, "mgmt", "aa:bb:cc:00:00:01")).await;
        assert_eq!(vlan(&dict, &o).as_deref(), Some("120"), "{o:?}");
        let o = p.handle(&mab(&dict, "mgmt", "aa:bb:cc:00:00:06")).await;
        assert_eq!(
            vlan(&dict, &o).as_deref(),
            Some("130"),
            "VM interface: {o:?}"
        );
        let o = p.handle(&mab(&dict, "mgmt", "aa:bb:cc:00:00:07")).await;
        assert!(
            matches!(&o, Outcome::Accept(a) if a.is_empty()),
            "no VLAN: {o:?}"
        );

        for mac in [
            "aa:bb:cc:00:00:02", // device offline
            "aa:bb:cc:00:00:03", // interface disabled
            "aa:bb:cc:00:00:04", // not assigned
            "aa:bb:cc:00:00:05", // ambiguous
            "aa:bb:cc:00:00:99", // unknown
        ] {
            let o = p.handle(&mab(&dict, "mgmt", mac)).await;
            assert_eq!(o, Outcome::Reject(Vec::new()), "{mac}");
        }
        // Not MAB: User-Name does not match Calling-Station-Id.
        let mut r = mab(&dict, "mgmt", "aa:bb:cc:00:00:01");
        r.attributes[2] = Avp::new(
            dict.attr("Calling-Station-Id").unwrap().id,
            Value::Bytes(b"00-00-00-00-00-01".to_vec()),
        );
        assert_eq!(p.handle(&r).await, Outcome::Reject(Vec::new()));
    });
}

/// Accepts are cached; rejects are not, so a fix in NetBox applies on the next attempt
/// (e.g. replugging). `cache_rejects = true` restores negative caching.
#[test]
fn rejects_are_not_cached_unless_asked() {
    on_worker(|| async {
        let (nb, st) = netbox().await;
        let env = Env::new("rejects");
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let hits = || *st.hits.lock().unwrap();
        let p = policy(&env.config("rejects", nb, ""));

        let before = hits();
        for _ in 0..2 {
            let o = p.handle(&mab(&dict, "rejects", "aa:bb:cc:00:00:01")).await;
            assert_eq!(vlan(&dict, &o).as_deref(), Some("120"), "{o:?}");
        }
        assert_eq!(
            hits() - before,
            3,
            "accept: one lookup (MAC, interface, device)"
        );

        for mac in ["aa:bb:cc:00:00:99", "aa:bb:cc:00:00:03"] {
            let before = hits();
            for _ in 0..2 {
                let o = p.handle(&mab(&dict, "rejects", mac)).await;
                assert_eq!(o, Outcome::Reject(Vec::new()), "{mac}");
            }
            let per_try = if mac.ends_with("99") { 1 } else { 3 };
            assert_eq!(
                hits() - before,
                2 * per_try,
                "{mac}: NetBox asked on every try"
            );
        }

        let p = policy(&env.config("cached", nb, "cache_rejects = true"));
        let before = hits();
        for _ in 0..2 {
            let o = p.handle(&mab(&dict, "cached", "aa:bb:cc:00:00:98")).await;
            assert_eq!(o, Outcome::Reject(Vec::new()));
        }
        assert_eq!(
            hits() - before,
            1,
            "cache_rejects keeps the negative answer"
        );
    });
}

#[test]
fn unknown_mac_is_reported_to_the_portal_once() {
    on_worker(|| async {
        let (nb, st) = netbox().await;
        let env = Env::new("portal");
        let cfg = env.config(
            "portal",
            nb,
            &format!(r#"portal_webhook_url = "http://{nb}/portal""#),
        );
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&cfg);
        for _ in 0..3 {
            let o = p.handle(&mab(&dict, "portal", "de:ad:be:ef:00:01")).await;
            assert_eq!(o, Outcome::Reject(Vec::new()));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let posts = st.portal.lock().unwrap().clone();
        assert_eq!(posts.len(), 1, "{posts:?}");
        assert_eq!(posts[0]["mac"], "de:ad:be:ef:00:01");
        assert_eq!(posts[0]["nas"], "sw1");
        assert_eq!(posts[0]["nas_port_id"], "Eth1/0/7");
    });
}

#[test]
fn outages_use_stale_answers_breaker_and_on_unavailable() {
    on_worker(|| async {
        let (nb, st) = netbox().await;
        let env = Env::new("outage");
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&env.config("outage", nb, "ttl = 0.2\nbreaker_failures = 3"));
        let fb = policy(&env.config(
            "fallback",
            nb,
            "on_unavailable = \"accept_fallback\"\nfallback_vlan = 999",
        ));

        assert_eq!(
            vlan(
                &dict,
                &p.handle(&mab(&dict, "outage", "aa:bb:cc:00:00:01")).await
            )
            .as_deref(),
            Some("120")
        );
        st.failing.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(300)).await;

        let o = p.handle(&mab(&dict, "outage", "aa:bb:cc:00:00:01")).await;
        assert_eq!(
            vlan(&dict, &o).as_deref(),
            Some("120"),
            "stale answer: {o:?}"
        );
        let o = p.handle(&mab(&dict, "outage", "aa:bb:cc:00:00:07")).await;
        assert!(
            matches!(o, Outcome::Drop(_)),
            "no stale entry: drop, so the switch retries: {o:?}"
        );

        // After 3 failures the breaker skips NetBox entirely.
        for i in 0..5 {
            p.handle(&mab(&dict, "outage", &format!("aa:bb:cc:00:01:0{i}")))
                .await;
        }
        let before = *st.hits.lock().unwrap();
        p.handle(&mab(&dict, "outage", "aa:bb:cc:00:02:01")).await;
        assert_eq!(*st.hits.lock().unwrap(), before, "breaker open");

        let o = fb
            .handle(&mab(&dict, "fallback", "aa:bb:cc:00:00:02"))
            .await;
        assert_eq!(vlan(&dict, &o).as_deref(), Some("999"));
    });
}

#[test]
fn monitor_mode_accepts_everything_without_vlans() {
    on_worker(|| async {
        let (nb, _) = netbox().await;
        let env = Env::new("monitor");
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&env.config("monitor", nb, "monitor = true"));
        for mac in [
            "aa:bb:cc:00:00:01",
            "aa:bb:cc:00:00:02",
            "aa:bb:cc:00:00:99",
        ] {
            let o = p.handle(&mab(&dict, "monitor", mac)).await;
            assert_eq!(o, Outcome::Accept(Vec::new()), "{mac}");
        }
    });
}

#[test]
fn cache_snapshot_survives_a_restart_during_an_outage() {
    on_worker(|| async {
        let (nb, st) = netbox().await;
        let env = Env::new("persist");
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&env.config("before", nb, ""));
        assert!(
            vlan(
                &dict,
                &p.handle(&mab(&dict, "before", "aa:bb:cc:00:00:01")).await
            )
            .is_some()
        );
        xradius_lua::flush_caches();
        // A fresh process would load the same file; a new policy name gets a new cache.
        let state = env.dir.join("state");
        std::fs::copy(
            state.join("cache-netbox_mab_before.json"),
            state.join("cache-netbox_mab_after.json"),
        )
        .unwrap();
        st.failing.store(true, Ordering::Relaxed);
        let p = policy(&env.config("after", nb, ""));
        let o = p.handle(&mab(&dict, "after", "aa:bb:cc:00:00:01")).await;
        assert_eq!(vlan(&dict, &o).as_deref(), Some("120"), "{o:?}");
    });
}

#[test]
fn bad_settings_are_refused() {
    let env = Env::new("settings");
    let nb: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for (extra, expected) in [
        ("colour = \"blue\"", "unknown setting colour"),
        ("on_unavailable = \"accept_fallback\"", "fallback_vlan"),
        ("vlan_source = \"magic\"", "vlan_source"),
    ] {
        let f = LuaPolicyFactory::from_config(&env.config("bad", nb, extra)).unwrap();
        let err = match f.create(0) {
            Ok(_) => panic!("{extra}: accepted"),
            Err(e) => e,
        };
        assert!(err.contains(expected), "{extra}: {err}");
    }
    std::fs::remove_file(env.dir.join("token")).unwrap();
    assert!(LuaPolicyFactory::from_config(&env.config("bad", nb, "")).is_err());
}

#[test]
fn static_mab_from_table_and_csv() {
    on_worker(|| async {
        let env = Env::new("static");
        std::fs::write(
            env.dir.join("macs.csv"),
            "# lab devices\naa:bb:cc:00:00:01, 120\nAA-BB-CC-00-00-02\naabb.cc00.0003;voice\n",
        )
        .unwrap();
        let mut cfg = Config::parse(
            r#"
[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "csv"
[lua]
state_dir = "state"
[policy.csv]
preset = "static-mab"
macs_file = "macs.csv"
[policy.inline]
preset = "static-mab"
macs = { "aa:bb:cc:00:00:01" = 130, "aa:bb:cc:00:00:02" = false }
"#,
        )
        .unwrap();
        cfg.base_dir = env.dir.clone();
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let p = policy(&cfg);
        let ask = |pol: &'static str, mac: &'static str| {
            let p = p.clone();
            let dict = dict.clone();
            async move { p.handle(&mab(&dict, pol, mac)).await }
        };
        let o = ask("csv", "aa:bb:cc:00:00:01").await;
        assert_eq!(vlan(&dict, &o).as_deref(), Some("120"), "{o:?}");
        assert_eq!(
            ask("csv", "aa:bb:cc:00:00:02").await,
            Outcome::Accept(Vec::new())
        );
        assert_eq!(
            vlan(&dict, &ask("csv", "aa:bb:cc:00:00:03").await).as_deref(),
            Some("voice")
        );
        assert_eq!(
            ask("csv", "aa:bb:cc:00:00:04").await,
            Outcome::Reject(Vec::new())
        );
        assert_eq!(
            vlan(&dict, &ask("inline", "aa:bb:cc:00:00:01").await).as_deref(),
            Some("130")
        );
        assert_eq!(
            ask("inline", "aa:bb:cc:00:00:02").await,
            Outcome::Reject(Vec::new())
        );
    });
}
