#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Proxy pools against an in-process upstream over UDP and RadSec.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use xradius_core::static_policy::StaticPolicyFactory;
use xradius_core::{ClientTable, Config, proxy};
use xradius_proto::{Avp, Code, Dictionary, Value};

/// A CA with a server certificate for 127.0.0.1 and a client certificate.
fn pki(dir: &Path) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "test ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
    let issuer = Issuer::from_params(&ca, &ca_key);
    for (name, sans) in [
        ("server", vec!["127.0.0.1".to_string()]),
        ("client", vec!["client.test".to_string()]),
    ] {
        let mut p = CertificateParams::new(sans).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &issuer).unwrap();
        std::fs::write(dir.join(format!("{name}.pem")), c.pem()).unwrap();
        std::fs::write(dir.join(format!("{name}.key")), k.serialize_pem()).unwrap();
    }
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("xradius-proxy-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn avps(dict: &Dictionary, list: &[(&str, &str)]) -> Vec<Avp> {
    list.iter()
        .map(|(n, v)| {
            let d = dict.attr(n).unwrap();
            Avp::new(d.id, Value::parse(dict, d, v).unwrap())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_failover_and_radsec() {
    let dir = tmpdir();
    pki(&dir);
    let d = dir.display();
    let cfg = Config::parse(&format!(
        r#"
[server]
workers = 2

[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "p"

[[listener]]
name = "acct"
bind = "127.0.0.1:0"
type = "acct"
policy = "p"

[[listener]]
name = "tls"
bind = "127.0.0.1:0"
type = "radsec"
policy = "p"
tls = {{ cert_file = "{d}/server.pem", key_file = "{d}/server.key", ca_file = "{d}/ca.pem" }}

[[client]]
name = "proxy"
networks = ["127.0.0.1/32"]
secret = "upstream-secret"

[policy.p]
preset = "static"
[[policy.p.user]]
name = "alice"
password = "wonderland"
reply = {{ "Reply-Message" = "hello" }}
"#
    ))
    .unwrap();
    let dict = Arc::new(Dictionary::embedded().unwrap());
    let f = StaticPolicyFactory::from_config(&dict, &cfg.policies).unwrap();
    let clients = Arc::new(ClientTable::from_config(&cfg.clients).unwrap());
    let up = xradius_core::start(&cfg, dict.clone(), clients, Arc::new(f))
        .await
        .unwrap();
    // Silent: receives and never answers.
    let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();

    let (auth, acct, tls) = (
        up.addr("auth").unwrap(),
        up.addr("acct").unwrap(),
        up.addr("tls").unwrap(),
    );
    let pcfg: xradius_core::config::ProxyConfig = toml::from_str(&format!(
        r#"
[pool.udp]
timeout_ms = 200
retries = 1
status_interval_secs = 0
[[pool.udp.server]]
address = "{dead_addr}"
acct_address = "{dead_addr}"
secret = "x"
[[pool.udp.server]]
address = "{auth}"
acct_address = "{acct}"
secret = "upstream-secret"

[pool.tls]
status_interval_secs = 1
[[pool.tls.server]]
address = "{tls}"
transport = "radsec"
secret = "upstream-secret"
tls = {{ cert_file = "{d}/client.pem", key_file = "{d}/client.key", ca_file = "{d}/ca.pem" }}
"#
    ))
    .unwrap();
    proxy::configure(&pcfg, dict.clone()).unwrap();

    let udp = proxy::pool("udp").unwrap();
    let ok = avps(
        &dict,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
    );
    let a = udp
        .send(dict.clone(), Code::ACCESS_REQUEST, ok.clone())
        .await
        .unwrap();
    assert_eq!(a.code, Code::ACCESS_ACCEPT);
    assert_eq!(a.server, auth, "failed over past the silent server");
    let msg = dict.attr("Reply-Message").unwrap().id;
    assert!(a.attributes.iter().any(|x| x.id == msg));

    let bad = avps(&dict, &[("User-Name", "alice"), ("User-Password", "nope")]);
    let a = udp
        .send(dict.clone(), Code::ACCESS_REQUEST, bad)
        .await
        .unwrap();
    assert_eq!(a.code, Code::ACCESS_REJECT);

    let acc = avps(
        &dict,
        &[
            ("User-Name", "alice"),
            ("Acct-Status-Type", "Start"),
            ("Acct-Session-Id", "s1"),
        ],
    );
    let a = udp
        .send(dict.clone(), Code::ACCOUNTING_REQUEST, acc.clone())
        .await
        .unwrap();
    assert_eq!(a.code, Code::ACCOUNTING_RESPONSE);
    // Three failed requests marked the silent server dead; it is skipped now.
    let st = udp.status();
    assert_eq!(st, vec![(dead_addr, false), (auth, true)]);

    let t = proxy::pool("tls").unwrap();
    let a = t
        .send(dict.clone(), Code::ACCESS_REQUEST, ok)
        .await
        .unwrap();
    assert_eq!(a.code, Code::ACCESS_ACCEPT);
    let a = t
        .send(dict.clone(), Code::ACCOUNTING_REQUEST, acc)
        .await
        .unwrap();
    assert_eq!(a.code, Code::ACCOUNTING_RESPONSE);
    // Concurrent requests share the connection.
    let mut set = tokio::task::JoinSet::new();
    for i in 0..50 {
        let (t, dict) = (t.clone(), dict.clone());
        let pw = if i % 2 == 0 { "wonderland" } else { "nope" };
        let r = avps(&dict, &[("User-Name", "alice"), ("User-Password", pw)]);
        set.spawn(async move { (i, t.send(dict, Code::ACCESS_REQUEST, r).await.unwrap().code) });
    }
    while let Some(r) = set.join_next().await {
        let (i, code) = r.unwrap();
        let want = if i % 2 == 0 {
            Code::ACCESS_ACCEPT
        } else {
            Code::ACCESS_REJECT
        };
        assert_eq!(code, want);
    }
    // Status-Server over RadSec keeps the upstream alive.
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(t.status(), vec![(tls, true)]);
    let _ = std::fs::remove_dir_all(&dir);
}
