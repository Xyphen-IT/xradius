#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end tests over UDP on localhost.

use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use xradius_core::static_policy::StaticPolicyFactory;
use xradius_core::{ClientTable, Config, FnPolicy, Outcome, PolicyFactory, ServerHandle};
use xradius_proto::crypto::MessageAuthenticator;
use xradius_proto::{
    Avp, Code, CryptoCtx, Dictionary, Packet, Value, decode_attributes, encode_attributes, sign,
};

const SECRET: &[u8] = b"testing123-long-secret";

fn config(extra_client: &str) -> Config {
    Config::parse(&format!(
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
    ))
    .unwrap()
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

struct TestClient {
    sock: UdpSocket,
    dict: Arc<Dictionary>,
}

impl TestClient {
    async fn new(dict: Arc<Dictionary>) -> Self {
        Self {
            sock: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            dict,
        }
    }

    fn build(&self, code: Code, id: u8, attrs: &[(&str, &str)], ma: bool) -> (Vec<u8>, [u8; 16]) {
        let auth: [u8; 16] = rand::random();
        let avps: Vec<Avp> = attrs
            .iter()
            .map(|(n, v)| {
                let def = self.dict.attr(n).unwrap();
                Avp::new(def.id, Value::parse(&self.dict, def, v).unwrap())
            })
            .collect();
        let ctx = CryptoCtx {
            secret: SECRET,
            authenticator: &auth,
        };
        let mut p = Packet::new(code, id, auth);
        p.attributes = encode_attributes(&self.dict, &avps, Some(ctx), &mut || [1, 2]).unwrap();
        let wire = sign::encode_request(&p, SECRET, ma).unwrap();
        let mut sent_auth = [0u8; 16];
        sent_auth.copy_from_slice(&wire[4..20]);
        (wire, sent_auth)
    }

    async fn exchange(&self, to: std::net::SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        self.sock.send_to(wire, to).await.unwrap();
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(Duration::from_millis(800), self.sock.recv_from(&mut buf)).await
        {
            Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    fn check_reply(&self, reply: &[u8], auth: &[u8; 16]) -> (Packet, Vec<Avp>) {
        let v = sign::verify_response(reply, auth, SECRET);
        assert_eq!(
            v.request_authenticator,
            Some(true),
            "response authenticator"
        );
        let p = Packet::decode(reply).unwrap();
        if p.code != Code::ACCOUNTING_RESPONSE {
            assert_eq!(v.message_authenticator, MessageAuthenticator::Valid);
            assert_eq!(p.attributes[0].typ, 80, "Message-Authenticator first");
        }
        let avps = decode_attributes(&self.dict, &p.attributes, None);
        (p, avps)
    }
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
