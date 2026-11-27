#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end tests over UDP on localhost.

use std::sync::Arc;
use std::time::Duration;

use xradius_core::static_policy::StaticPolicyFactory;
use xradius_core::testing::TestClient;
use xradius_core::{ClientTable, Config, FnPolicy, Outcome, PolicyFactory, ServerHandle};
use xradius_proto::{Code, Dictionary, Value};

fn config(extra_client: &str) -> Config {
    Config::parse(&config_text(extra_client)).unwrap()
}

fn config_text(extra_client: &str) -> String {
    format!(
        r#"
[server]
workers = 2
deadline_ms = 300

[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "mab"

[[listener]]
name = "acct"
bind = "127.0.0.1:0"
type = "acct"
policy = "mab"

[[client]]
name = "lab"
networks = ["127.0.0.1/32"]
secret = "testing123-long-secret"
{extra_client}

[policy.mab]
preset = "static"
[[policy.mab.user]]
name = "AA-BB-CC-DD-EE-FF"
reply = {{ "Tunnel-Type:1" = "VLAN", "Tunnel-Medium-Type:1" = "IEEE-802", "Tunnel-Private-Group-Id:1" = "120" }}
[[policy.mab.user]]
name = "alice"
password = "wonderland"
"#
    )
}

async fn start_with(
    cfg: &Config,
    factory: Arc<dyn PolicyFactory>,
) -> (ServerHandle, Arc<Dictionary>) {
    let dict = Arc::new(Dictionary::embedded().unwrap());
    let clients = Arc::new(ClientTable::from_config(&cfg.clients).unwrap());
    let h = xradius_core::start(cfg, dict.clone(), clients, factory)
        .await
        .unwrap();
    (h, dict)
}

async fn start_static(extra_client: &str) -> (ServerHandle, Arc<Dictionary>) {
    let cfg = config(extra_client);
    let dict = Dictionary::embedded().unwrap();
    let f = StaticPolicyFactory::from_config(&dict, &cfg.policies).unwrap();
    start_with(&cfg, Arc::new(f)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn mab_accept_with_vlan() {
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict.clone()).await;
    let (wire, auth) = c.build(
        Code::ACCESS_REQUEST,
        1,
        &[
            ("User-Name", "aabbccddeeff"),
            ("Calling-Station-Id", "AA-BB-CC-DD-EE-FF"),
            ("Service-Type", "Call-Check"),
        ],
        true,
    );
    let reply = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
    let (p, avps) = c.check_reply(&reply, &auth);
    assert_eq!(p.code, Code::ACCESS_ACCEPT);
    let tpg = dict.attr("Tunnel-Private-Group-Id").unwrap().id;
    let vlan = avps.iter().find(|a| a.id == tpg).unwrap();
    assert_eq!(vlan.value, Value::Bytes(b"120".to_vec()));
    assert_eq!(vlan.tag, Some(1));
    assert_eq!(h.stats().accepted, 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pap_password_checked_and_unknown_rejected() {
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict).await;
    let to = h.addr("auth").unwrap();
    for (pw, expected) in [
        ("wonderland", Code::ACCESS_ACCEPT),
        ("nope", Code::ACCESS_REJECT),
    ] {
        let (wire, auth) = c.build(
            Code::ACCESS_REQUEST,
            2,
            &[("User-Name", "alice"), ("User-Password", pw)],
            true,
        );
        let r = c.exchange(to, &wire).await.unwrap();
        assert_eq!(c.check_reply(&r, &auth).0.code, expected);
    }
    let (wire, auth) = c.build(
        Code::ACCESS_REQUEST,
        3,
        &[("User-Name", "11:22:33:44:55:66")],
        true,
    );
    let r = c.exchange(to, &wire).await.unwrap();
    assert_eq!(c.check_reply(&r, &auth).0.code, Code::ACCESS_REJECT);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn message_authenticator_policies() {
    // Required: a request without it is dropped.
    let (h, dict) = start_static("require_message_authenticator = true").await;
    let c = TestClient::new(dict).await;
    let (wire, _) = c.build(
        Code::ACCESS_REQUEST,
        4,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
        false,
    );
    assert!(c.exchange(h.addr("auth").unwrap(), &wire).await.is_none());
    assert_eq!(h.stats().dropped_missing_message_authenticator, 1);
    h.shutdown().await;

    // Auto: accepted without it until one was seen, then required.
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict).await;
    let to = h.addr("auth").unwrap();
    let (wire, _) = c.build(
        Code::ACCESS_REQUEST,
        5,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
        false,
    );
    assert!(c.exchange(to, &wire).await.is_some());
    let (wire, _) = c.build(
        Code::ACCESS_REQUEST,
        6,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
        true,
    );
    assert!(c.exchange(to, &wire).await.is_some());
    let (wire, _) = c.build(
        Code::ACCESS_REQUEST,
        7,
        &[("User-Name", "alice"), ("User-Password", "wonderland")],
        false,
    );
    assert!(c.exchange(to, &wire).await.is_none());
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_secret_is_dropped() {
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict).await;
    let (mut wire, _) = c.build(Code::ACCESS_REQUEST, 8, &[("User-Name", "alice")], true);
    let last = wire.len() - 1;
    wire[last] ^= 0xff;
    assert!(c.exchange(h.addr("auth").unwrap(), &wire).await.is_none());
    assert_eq!(h.stats().dropped_bad_authenticator, 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn retransmit_gets_identical_reply() {
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict).await;
    let to = h.addr("auth").unwrap();
    let (wire, _) = c.build(
        Code::ACCESS_REQUEST,
        9,
        &[("User-Name", "aa:bb:cc:dd:ee:ff")],
        true,
    );
    let a = c.exchange(to, &wire).await.unwrap();
    let b = c.exchange(to, &wire).await.unwrap();
    assert_eq!(a, b);
    let s = h.stats();
    assert_eq!((s.accepted, s.duplicates_resent), (1, 1));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_server_and_accounting() {
    let (h, dict) = start_static("").await;
    let c = TestClient::new(dict).await;
    let (wire, auth) = c.build(Code::STATUS_SERVER, 10, &[], true);
    let r = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
    assert_eq!(c.check_reply(&r, &auth).0.code, Code::ACCESS_ACCEPT);

    let (wire, auth) = c.build(
        Code::ACCOUNTING_REQUEST,
        11,
        &[("Acct-Status-Type", "Start"), ("Acct-Session-Id", "abc")],
        false,
    );
    let r = c.exchange(h.addr("acct").unwrap(), &wire).await.unwrap();
    assert_eq!(c.check_reply(&r, &auth).0.code, Code::ACCOUNTING_RESPONSE);

    // Access-Request on the accounting port is ignored.
    let (wire, _) = c.build(Code::ACCESS_REQUEST, 12, &[("User-Name", "alice")], true);
    assert!(c.exchange(h.addr("acct").unwrap(), &wire).await.is_none());
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_policy_hits_deadline_without_blocking_others() {
    #[derive(Debug)]
    struct Slow;
    impl xradius_core::Policy for Slow {
        fn handle<'a>(
            &'a self,
            req: &'a xradius_core::Request,
        ) -> xradius_core::request::LocalBoxFuture<'a, Outcome> {
            Box::pin(async move {
                if req.get_string("User-Name").as_deref() == Some("slow") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Outcome::Accept(Vec::new())
            })
        }
    }
    #[derive(Debug)]
    struct SlowFactory;
    impl PolicyFactory for SlowFactory {
        fn create(&self, _: usize) -> Result<Box<dyn xradius_core::Policy>, String> {
            Ok(Box::new(Slow))
        }
    }
    let mut cfg = config("");
    cfg.server.workers = 1;
    let (h, dict) = start_with(&cfg, Arc::new(SlowFactory)).await;
    let c = TestClient::new(dict.clone()).await;
    let to = h.addr("auth").unwrap();
    let (slow, _) = c.build(Code::ACCESS_REQUEST, 13, &[("User-Name", "slow")], true);
    c.sock.send_to(&slow, to).await.unwrap();
    let c2 = TestClient::new(dict).await;
    let (fast, _) = c2.build(Code::ACCESS_REQUEST, 14, &[("User-Name", "fast")], true);
    assert!(
        c2.exchange(to, &fast).await.is_some(),
        "fast request must not wait for the slow one"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(h.stats().policy_timeouts, 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fn_policy_and_proxy_state_echo() {
    let cfg = config("");
    let (h, dict) = start_with(
        &cfg,
        Arc::new(FnPolicy(|_: &xradius_core::Request| {
            Outcome::Reject(Vec::new())
        })),
    )
    .await;
    let c = TestClient::new(dict.clone()).await;
    let (wire, auth) = c.build(
        Code::ACCESS_REQUEST,
        15,
        &[("User-Name", "x"), ("Proxy-State", "0x0102")],
        true,
    );
    let r = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
    let (p, _) = c.check_reply(&r, &auth);
    assert_eq!(p.code, Code::ACCESS_REJECT);
    assert_eq!(p.find(33).unwrap().value, vec![1, 2]);
    h.shutdown().await;
}

/// Asks a policy that echoes its own name in Reply-Message.
async fn policy_for(h: &ServerHandle, c: &TestClient, id: u8, eap: bool) -> Value {
    let mut attrs = vec![("User-Name", "aabbccddeeff")];
    if eap {
        attrs.push(("EAP-Message", "0x0201000a01616c696365"));
    }
    let (wire, auth) = c.build(Code::ACCESS_REQUEST, id, &attrs, true);
    let r = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
    let (_, avps) = c.check_reply(&r, &auth);
    let rm = c.dict.attr("Reply-Message").unwrap().id;
    avps.into_iter().find(|a| a.id == rm).unwrap().value
}

/// EAP-carrying Access-Requests go to eap_policy (the client's over the listener's);
/// everything else stays on policy.
#[tokio::test(flavor = "multi_thread")]
async fn eap_policy_dispatch() {
    let text = config_text("eap_policy = \"client-eap\"").replacen(
        "policy = \"mab\"",
        "policy = \"mab\"\neap_policy = \"eap\"",
        1,
    ) + "[policy.eap]\npreset = \"static\"\n[policy.client-eap]\npreset = \"static\"\n";
    let echo = || {
        Arc::new(FnPolicy(|req: &xradius_core::Request| {
            let id = req.dict.attr("Reply-Message").unwrap().id;
            let msg = xradius_proto::Avp::new(id, Value::Bytes(req.policy.as_bytes().to_vec()));
            Outcome::Reject(vec![msg])
        }))
    };
    let name = |s: &str| Value::Bytes(s.as_bytes().to_vec());

    let cfg = Config::parse(&text).unwrap();
    let (h, dict) = start_with(&cfg, echo()).await;
    let c = TestClient::new(dict).await;
    assert_eq!(policy_for(&h, &c, 1, true).await, name("client-eap"));
    assert_eq!(policy_for(&h, &c, 2, false).await, name("mab"));
    h.shutdown().await;

    let cfg = Config::parse(&text.replace("eap_policy = \"client-eap\"", "")).unwrap();
    let (h, dict) = start_with(&cfg, echo()).await;
    let c = TestClient::new(dict).await;
    assert_eq!(policy_for(&h, &c, 3, true).await, name("eap"));
    assert_eq!(policy_for(&h, &c, 4, false).await, name("mab"));
    h.shutdown().await;
}
