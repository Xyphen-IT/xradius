#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The stdlib against a local HTTP stub: concurrency, single-flight, stale-on-error.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xradius_core::config::MaPolicy;
use xradius_core::{Client, Config, Outcome, Policy, PolicyFactory, Request};
use xradius_lua::LuaPolicyFactory;
use xradius_proto::{Avp, Code, Dictionary, SharedSecret, Value};

#[derive(Default)]
struct Stub {
    hits: Mutex<HashMap<String, u64>>,
    failing: AtomicBool,
    delay_ms: AtomicU64,
}

/// A minimal HTTP/1.1 server, one request per connection.
async fn stub() -> (SocketAddr, Arc<Stub>) {
    let state = Arc::new(Stub::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(m) => n += m,
                    }
                }
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = if path == "/slow" {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    ("200 OK", "{}".to_string())
                } else if path == "/big" {
                    ("200 OK", "x".repeat(1000))
                } else if let Some(key) = path.strip_prefix("/user?key=") {
                    *st.hits.lock().unwrap().entry(key.to_string()).or_default() += 1;
                    tokio::time::sleep(Duration::from_millis(st.delay_ms.load(Ordering::Relaxed)))
                        .await;
                    if st.failing.load(Ordering::Relaxed) {
                        ("500 Internal Server Error", "{}".to_string())
                    } else if key.starts_with("none") {
                        ("404 Not Found", "{}".to_string())
                    } else {
                        ("200 OK", r#"{"vlan":120}"#.to_string())
                    }
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, state)
}

fn config(stub: SocketAddr, cache_name: &str, ttl: f64) -> Config {
    let mut cfg = Config::parse(&format!(
        r#"
[server]
deadline_ms = 3000
[[listener]]
name = "auth"
bind = "127.0.0.1:0"
type = "auth"
policy = "upstream"
[lua.config]
stub = "http://{stub}"
cache_name = "{cache_name}"
ttl = {ttl}
[policy.upstream]
preset = "lua"
script = "upstream.lua"
"#
    ))
    .unwrap();
    cfg.base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/lua");
    cfg
}

fn request(dict: &Arc<Dictionary>, user: &str) -> Request {
    let def = dict.attr("User-Name").unwrap();
    Request {
        code: Code::ACCESS_REQUEST,
        identifier: 1,
        authenticator: [0; 16],
        src: SocketAddr::from(([192, 0, 2, 1], 50000)),
        listener: Arc::from("auth"),
        policy: Arc::from("upstream"),
        client: Arc::new(Client::new(
            "test",
            SharedSecret::new(*b"s"),
            MaPolicy::Optional,
        )),
        dict: dict.clone(),
        attributes: vec![Avp::new(def.id, Value::Bytes(user.as_bytes().to_vec()))],
        received: Instant::now(),
    }
}

fn message(dict: &Dictionary, o: &Outcome) -> String {
    let id = dict.attr("Reply-Message").unwrap().id;
    match o {
        Outcome::Accept(a) => a
            .iter()
            .find(|x| x.id == id)
            .map(|x| String::from_utf8_lossy(x.value.as_bytes().unwrap()).into())
            .unwrap_or_default(),
        other => format!("<{}>", other.label()),
    }
}

/// Runs `f` on a single-threaded runtime with a LocalSet, like a worker.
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

async fn handle_all(policy: Rc<dyn Policy>, reqs: Vec<Request>) -> Vec<Outcome> {
    let tasks: Vec<_> = reqs
        .into_iter()
        .map(|r| {
            let p = policy.clone();
            tokio::task::spawn_local(async move { p.handle(&r).await })
        })
        .collect();
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[test]
fn thousand_concurrent_lookups_on_one_worker_overlap() {
    on_worker(|| async {
        let (addr, st) = stub().await;
        st.delay_ms.store(500, Ordering::Relaxed);
        let cfg = config(addr, "concurrency", 300.0);
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        let policy: Rc<dyn Policy> = Rc::from(f.create(0).unwrap());
        // Distinct keys: every request goes upstream.
        let reqs = (0..1000)
            .map(|i| request(&dict, &format!("u{i}")))
            .collect();
        let t0 = Instant::now();
        let outcomes = handle_all(policy, reqs).await;
        let elapsed = t0.elapsed();
        for o in &outcomes {
            assert_eq!(message(&dict, o), "miss");
        }
        assert_eq!(st.hits.lock().unwrap().len(), 1000);
        // Serial would take 500 s; the margin covers slow CI runners.
        assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
        println!("1000 lookups against a 500 ms upstream took {elapsed:?}");
    });
}

#[test]
fn one_upstream_call_per_key_across_vms() {
    on_worker(|| async {
        let (addr, st) = stub().await;
        st.delay_ms.store(200, Ordering::Relaxed);
        let cfg = config(addr, "single-flight", 300.0);
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        // Two VMs, as on two workers, share the cache by name.
        let a: Rc<dyn Policy> = Rc::from(f.create(0).unwrap());
        let b: Rc<dyn Policy> = Rc::from(f.create(1).unwrap());
        let ra = (0..100).map(|_| request(&dict, "same")).collect();
        let rb = (0..100).map(|_| request(&dict, "same")).collect();
        let (oa, ob) = tokio::join!(handle_all(a.clone(), ra), handle_all(b, rb));
        let statuses: Vec<String> = oa.iter().chain(&ob).map(|o| message(&dict, o)).collect();
        assert_eq!(statuses.iter().filter(|s| *s == "miss").count(), 1);
        assert!(
            statuses.iter().all(|s| s == "miss" || s == "hit"),
            "{statuses:?}"
        );
        assert_eq!(st.hits.lock().unwrap()["same"], 1);

        // Negative caching: an unknown key goes upstream once.
        let o = a.handle(&request(&dict, "none-1")).await;
        assert_eq!(message(&dict, &o), "negative");
        let o = a.handle(&request(&dict, "none-1")).await;
        assert_eq!(message(&dict, &o), "negative");
        assert_eq!(st.hits.lock().unwrap()["none-1"], 1);
    });
}

#[test]
fn stale_value_is_served_when_upstream_fails() {
    on_worker(|| async {
        let (addr, st) = stub().await;
        let cfg = config(addr, "stale", 0.2);
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        let p: Rc<dyn Policy> = Rc::from(f.create(0).unwrap());

        assert_eq!(
            message(&dict, &p.handle(&request(&dict, "k")).await),
            "miss"
        );
        st.failing.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let o = p.handle(&request(&dict, "k")).await;
        assert_eq!(message(&dict, &o), "stale");
        let vlan = dict.attr("Tunnel-Private-Group-Id").unwrap().id;
        let Outcome::Accept(avps) = &o else { panic!() };
        assert!(avps.iter().any(|a| a.id == vlan));

        // Never seen and upstream down: error, so the policy fails (drop).
        let o = p.handle(&request(&dict, "fresh-key")).await;
        assert!(matches!(o, Outcome::Drop(_)), "{o:?}");

        let mut text = String::new();
        xradius_core::metrics::registry().render(&mut text);
        assert!(
            text.contains(r#"test_upstream_lookups_total{status="stale"}"#),
            "{text}"
        );
    });
}

#[test]
fn http_failures_are_values_and_clients_only_at_load() {
    on_worker(|| async {
        let (addr, _) = stub().await;
        let cfg = config(addr, "failures", 300.0);
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let f = LuaPolicyFactory::from_config(&cfg).unwrap();
        let p: Rc<dyn Policy> = Rc::from(f.create(0).unwrap());
        for (user, kind) in [
            ("timeout", "timeout"),
            ("big", "body_too_large"),
            ("refused", "connect"),
        ] {
            assert_eq!(message(&dict, &p.handle(&request(&dict, user)).await), kind);
        }
        let o = p.handle(&request(&dict, "runtime_client")).await;
        assert!(matches!(o, Outcome::Drop(_)), "{o:?}");
    });
}
