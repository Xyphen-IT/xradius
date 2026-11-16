//! HTTP control API (`[control]`), token-authenticated:
//!
//! | Method | Path | |
//! |---|---|---|
//! | GET  | `/v1/endpoints?active=true&limit=100` | endpoints, most recent first |
//! | GET  | `/v1/endpoints/{mac}` | one endpoint with its session |
//! | POST | `/v1/endpoints/{mac}/reauth` | forget cached answers, then disconnect so the NAS asks again |
//! | POST | `/v1/endpoints/{mac}/disconnect` | Disconnect-Request only |
//! | POST | `/v1/cache/invalidate` | `{"key": "...", "prefix": "netbox_mab_"}` |
//! | GET  | `/v1/stats` | server counters |

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use xradius_core::sessions::{mac_key, store};
use xradius_core::stats::Stats;

#[derive(Clone)]
pub struct ControlState {
    pub token: Arc<String>,
    pub stats: Arc<Stats>,
}

pub fn router(state: ControlState) -> Router {
    Router::new()
        .route("/v1/endpoints", get(list))
        .route("/v1/endpoints/{key}", get(one))
        .route("/v1/endpoints/{key}/reauth", post(reauth))
        .route("/v1/endpoints/{key}/disconnect", post(disconnect))
        .route("/v1/cache/invalidate", post(invalidate))
        .route("/v1/stats", get(stats))
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .with_state(state)
}

pub async fn serve(addr: SocketAddr, state: ControlState) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "control API listening");
    serve_on(listener, state).await
}

pub async fn serve_on(
    listener: tokio::net::TcpListener,
    state: ControlState,
) -> std::io::Result<()> {
    axum::serve(listener, router(state)).await
}

async fn auth(State(s): State<ControlState>, req: Request, next: Next) -> Response {
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if bool::from(given.as_bytes().ct_eq(s.token.as_bytes())) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or wrong bearer token" })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    active: bool,
    limit: Option<usize>,
}

async fn list(Query(q): Query<ListQuery>) -> Response {
    Json(store().list(q.active, q.limit.unwrap_or(100).min(10_000))).into_response()
}

async fn one(Path(key): Path<String>) -> Response {
    match store().get(&key) {
        Some(e) => Json(e).into_response(),
        None => not_seen(&key),
    }
}

fn not_seen(key: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("{key} has not been seen") })),
    )
        .into_response()
}

async fn send_disconnect(key: &str, extra: serde_json::Value) -> Response {
    if store().get(key).is_none() {
        let mut body = json!({ "error": format!("{key} has not been seen") });
        merge(&mut body, extra);
        return (StatusCode::NOT_FOUND, Json(body)).into_response();
    }
    let (status, mut body) = match xradius_core::coa::disconnect(key).await {
        Ok(a) if a.ack => (StatusCode::OK, json!({ "result": "ack" })),
        Ok(a) => {
            let cause = xradius_core::coa::live().and_then(|l| {
                let id = l.dict.attr("Error-Cause")?.id;
                a.attributes
                    .iter()
                    .find(|x| x.id == id)
                    .map(|x| x.value.display(&l.dict, id))
            });
            (
                StatusCode::CONFLICT,
                json!({ "result": "nak", "error_cause": cause }),
            )
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            json!({ "result": "error", "error": e }),
        ),
    };
    merge(&mut body, extra);
    (status, Json(body)).into_response()
}

fn merge(body: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(b), serde_json::Value::Object(e)) = (body.as_object_mut(), extra) {
        b.extend(e);
    }
}

async fn reauth(Path(key): Path<String>) -> Response {
    let cache_key = mac_key(&key).unwrap_or_else(|| key.clone());
    let invalidated = xradius_lua::invalidate(&cache_key, None);
    send_disconnect(&key, json!({ "invalidated": invalidated })).await
}

async fn disconnect(Path(key): Path<String>) -> Response {
    send_disconnect(&key, json!({})).await
}

#[derive(Deserialize)]
struct Invalidate {
    key: String,
    prefix: Option<String>,
}

async fn invalidate(Json(b): Json<Invalidate>) -> Response {
    let key = mac_key(&b.key).unwrap_or(b.key);
    let n = xradius_lua::invalidate(&key, b.prefix.as_deref());
    Json(json!({ "invalidated": n })).into_response()
}

async fn stats(State(s): State<ControlState>) -> Response {
    let map: serde_json::Map<String, serde_json::Value> = s
        .stats
        .snapshot()
        .fields()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.into()))
        .collect();
    Json(map).into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xradius_core::testing::{SECRET, TestClient};
    use xradius_core::{ClientTable, Config};
    use xradius_lua::LuaPolicyFactory;
    use xradius_proto::{Code, Dictionary, Packet, Value, decode_attributes, sign};

    use super::*;

    const MAC: &str = "aa:bb:cc:00:00:01";
    const TOKEN: &str = "control-token-0123456789";

    /// NetBox that knows MAC only once `registered` is set.
    async fn netbox(registered: Arc<AtomicBool>) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = l.accept().await.unwrap();
                let registered = registered.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap();
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap().replace("%3A", ":");
                    let body = if path.starts_with("/api/dcim/mac-addresses/") {
                        if registered.load(Ordering::Relaxed) && path.contains(MAC) {
                            json!({ "results": [{ "id": 1, "assigned_object_type": "dcim.interface", "assigned_object_id": 10 }] })
                        } else {
                            json!({ "results": [] })
                        }
                    } else if path == "/api/dcim/interfaces/10/" {
                        json!({ "id": 10, "name": "eth0", "enabled": true, "untagged_vlan": { "id": 1, "vid": 120 },
                                "device": { "id": 100 }, "tags": [] })
                    } else {
                        json!({ "id": 100, "name": "pc1", "status": { "value": "active" }, "tags": [] })
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// A NAS that ACKs Disconnect-Requests and records their attributes.
    async fn nas(dict: Arc<Dictionary>, seen: Arc<Mutex<Vec<String>>>) -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let req = Packet::decode(&buf[..n]).unwrap();
                assert_eq!(req.code, Code::DISCONNECT_REQUEST);
                let check = sign::verify_request(&buf[..n], req.code, SECRET);
                assert!(check.is_acceptable(true), "signed with the client secret");
                for a in decode_attributes(&dict, &req.attributes, None) {
                    let name = dict
                        .attr_by_id(a.id)
                        .map(|d| d.name.clone())
                        .unwrap_or_default();
                    seen.lock()
                        .unwrap()
                        .push(format!("{name}={}", a.value.display(&dict, a.id)));
                }
                let reply = Packet::new(Code::DISCONNECT_ACK, req.identifier, [0; 16]);
                let wire = sign::encode_response(&reply, &req.authenticator, SECRET, true).unwrap();
                sock.send_to(&wire, from).await.unwrap();
            }
        });
        port
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_mac_registered_then_reauthenticated() {
        let dict = Arc::new(Dictionary::embedded().unwrap());
        let registered = Arc::new(AtomicBool::new(false));
        let nb = netbox(registered.clone()).await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let coa_port = nas(dict.clone(), seen.clone()).await;
        let dir = std::env::temp_dir().join(format!("xradius-flow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "nb-token\n").unwrap();

        let mut cfg = Config::parse(&format!(
            r#"
[server]
workers = 1
state_dir = "{state}"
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
name = "sw1"
networks = ["127.0.0.1/32"]
secret = "testing123-long-secret"
coa_port = {coa_port}
[policy.mab]
preset = "netbox-mab"
url = "http://{nb}"
token_file = "token"
persist = false
"#,
            state = dir.display()
        ))
        .unwrap();
        cfg.base_dir = dir.clone();
        let clients = Arc::new(ClientTable::from_config(&cfg.clients).unwrap());
        let factory = LuaPolicyFactory::from_config(&cfg).unwrap();
        let h = xradius_core::start(&cfg, dict.clone(), clients, Arc::new(factory))
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let state = ControlState {
            token: Arc::new(TOKEN.into()),
            stats: h.live_stats(),
        };
        tokio::spawn(serve_on(listener, state));
        let http = reqwest::Client::new();

        let c = TestClient::new(dict.clone()).await;
        let mab = |id: u8| {
            c.build(
                Code::ACCESS_REQUEST,
                id,
                &[
                    ("User-Name", "aabbcc000001"),
                    ("User-Password", "aabbcc000001"),
                    ("Calling-Station-Id", "AA-BB-CC-00-00-01"),
                    ("NAS-Port-Id", "Eth1/0/3"),
                ],
                true,
            )
        };
        // 1. Unknown: rejected.
        let (wire, auth) = mab(1);
        let reply = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
        assert_eq!(c.check_reply(&reply, &auth).0.code, Code::ACCESS_REJECT);

        // The API needs the token.
        let r = http
            .get(format!("{api}/v1/endpoints/{MAC}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        let e: serde_json::Value = http
            .get(format!("{api}/v1/endpoints/{MAC}"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .map(|b| serde_json::from_slice(&b).unwrap())
            .unwrap();
        assert_eq!(e["last_result"], "reject");
        assert_eq!(e["client"], "sw1");
        assert_eq!(e["nas_port_id"], "Eth1/0/3");

        // 2. The portal links the MAC in NetBox and asks for re-authentication.
        registered.store(true, Ordering::Relaxed);
        let r = http
            .post(format!("{api}/v1/endpoints/{MAC}/reauth"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let body: serde_json::Value = serde_json::from_slice(&r.bytes().await.unwrap()).unwrap();
        assert_eq!(body["result"], "ack");
        assert!(body["invalidated"].as_u64().unwrap() >= 1, "{body}");
        let got = seen.lock().unwrap().clone();
        assert!(
            got.contains(&"Calling-Station-Id=AA-BB-CC-00-00-01".to_string()),
            "{got:?}"
        );

        // 3. The switch asks again and the MAC is accepted with its VLAN.
        let (wire, auth) = mab(2);
        let reply = c.exchange(h.addr("auth").unwrap(), &wire).await.unwrap();
        let (p, avps) = c.check_reply(&reply, &auth);
        assert_eq!(p.code, Code::ACCESS_ACCEPT);
        let tpg = dict.attr("Tunnel-Private-Group-Id").unwrap().id;
        assert_eq!(
            avps.iter().find(|a| a.id == tpg).unwrap().value,
            Value::Bytes(b"120".to_vec())
        );

        // Accounting fills the session; Stop ends it.
        for (id, status) in [(3u8, "Start"), (4, "Stop")] {
            let (wire, auth) = c.build(
                Code::ACCOUNTING_REQUEST,
                id,
                &[
                    ("Acct-Status-Type", status),
                    ("Acct-Session-Id", "s-1"),
                    ("Calling-Station-Id", "AA-BB-CC-00-00-01"),
                    ("User-Name", "aabbcc000001"),
                ],
                false,
            );
            let reply = c.exchange(h.addr("acct").unwrap(), &wire).await.unwrap();
            c.check_reply(&reply, &auth);
            let e = store().get(MAC).unwrap();
            assert_eq!(e.session.is_some(), status == "Start", "{status}");
        }
        let unknown = http
            .post(format!("{api}/v1/endpoints/00:00:00:00:00:09/disconnect"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), 404);

        h.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
