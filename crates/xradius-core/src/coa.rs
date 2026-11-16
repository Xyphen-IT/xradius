//! RFC 5176 Disconnect and CoA requests to a NAS.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use xradius_proto::crypto::MessageAuthenticator;
use xradius_proto::{
    Avp, Code, Dictionary, Packet, Value, decode_attributes, encode_attributes, sign,
};

use crate::client::{Client, LiveClients};
use crate::sessions::{Endpoint, store};

pub const DEFAULT_PORT: u16 = 3799;
const TRIES: u32 = 3;
const WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Disconnect,
    Coa,
}

/// The NAS's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub ack: bool,
    /// Error-Cause and other attributes from the NAS.
    pub attributes: Vec<Avp>,
}

/// What the running server shares with code outside the request path (Lua, the
/// control API): its clients and dictionary.
#[derive(Debug)]
pub struct Live {
    pub clients: Arc<LiveClients>,
    pub dict: Arc<Dictionary>,
}

fn slot() -> &'static RwLock<Option<Arc<Live>>> {
    static L: RwLock<Option<Arc<Live>>> = RwLock::new(None);
    &L
}

pub(crate) fn set_live(live: Arc<Live>) {
    *slot()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(live);
}

/// The running server's clients and dictionary, if a server was started.
pub fn live() -> Option<Arc<Live>> {
    slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Sends a Disconnect- or CoA-Request and waits for ACK or NAK, retrying on silence.
pub async fn send(
    dict: &Dictionary,
    client: &Client,
    to: SocketAddr,
    kind: Kind,
    avps: &[Avp],
) -> Result<Answer, String> {
    let secret = client.secret.expose();
    let code = match kind {
        Kind::Disconnect => Code::DISCONNECT_REQUEST,
        Kind::Coa => Code::COA_REQUEST,
    };
    let raw = encode_attributes(dict, avps, None, &mut rand::random::<[u8; 2]>)
        .map_err(|e| e.to_string())?;
    let mut p = Packet::new(code, rand::random(), [0; 16]);
    p.attributes = raw;
    let wire = sign::encode_request(&p, secret, true).map_err(|e| e.to_string())?;
    let mut auth = [0u8; 16];
    auth.copy_from_slice(&wire[4..20]);

    let bind: SocketAddr = match to.ip() {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    }
    .parse()
    .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    for _ in 0..TRIES {
        sock.send_to(&wire, to).await.map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + WAIT;
        while let Ok(r) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            let (n, from) = r.map_err(|e| e.to_string())?;
            let reply = &buf[..n];
            if from.ip() != to.ip() || reply.len() < 20 || reply[1] != wire[1] {
                continue;
            }
            let check = sign::verify_response(reply, &auth, secret);
            if check.request_authenticator != Some(true)
                || check.message_authenticator == MessageAuthenticator::Invalid
            {
                tracing::warn!(nas = %to, "ignoring CoA reply with a bad authenticator");
                continue;
            }
            let Ok(pkt) = Packet::decode(reply) else {
                continue;
            };
            let ack = match (kind, pkt.code) {
                (Kind::Disconnect, Code::DISCONNECT_ACK) | (Kind::Coa, Code::COA_ACK) => true,
                (Kind::Disconnect, Code::DISCONNECT_NAK) | (Kind::Coa, Code::COA_NAK) => false,
                _ => continue,
            };
            return Ok(Answer {
                ack,
                attributes: decode_attributes(dict, &pkt.attributes, None),
            });
        }
    }
    Err(format!("no answer from {to} after {TRIES} tries"))
}

/// Where and with what to reach the session of `e`: its client, the NAS address
/// (NAS-IP-Address if sent, else the request source) and identifying attributes.
pub fn target(live: &Live, e: &Endpoint) -> Result<(Arc<Client>, SocketAddr, Vec<Avp>), String> {
    let table = live.clients.load();
    let client = table
        .clients()
        .into_iter()
        .find(|c| c.name == e.client)
        .or_else(|| table.lookup(e.nas_src))
        .ok_or_else(|| format!("client {} is no longer configured", e.client))?;
    let ip = e.nas_ip.unwrap_or(e.nas_src);
    let to = SocketAddr::new(ip, client.coa_port.unwrap_or(DEFAULT_PORT));
    let dict = &live.dict;
    let mut avps = Vec::new();
    let mut push = |name: &str, v: Value| {
        if let Some(d) = dict.attr(name) {
            avps.push(Avp::new(d.id, v));
        }
    };
    if let Some(IpAddr::V4(a)) = e.nas_ip {
        push("NAS-IP-Address", Value::Ipv4(a));
    }
    // Sent back exactly as the NAS formatted it; NASes match it literally.
    if let Some(cs) = &e.calling_station_id {
        push("Calling-Station-Id", Value::Bytes(cs.as_bytes().to_vec()));
    } else if let Some(u) = &e.user {
        push("User-Name", Value::Bytes(u.as_bytes().to_vec()));
    }
    if let Some(s) = &e.session {
        push(
            "Acct-Session-Id",
            Value::Bytes(s.acct_session_id.as_bytes().to_vec()),
        );
    }
    Ok((client, to, avps))
}

/// Disconnects the session of a MAC (any notation) or `user:<name>`, so the NAS
/// authenticates it again. Works for MAB ports without accounting too: the switch
/// re-authenticates on the next frame.
pub async fn disconnect(key: &str) -> Result<Answer, String> {
    let live = live().ok_or("the server is not running")?;
    let e = store()
        .get(key)
        .ok_or_else(|| format!("{key} has not been seen"))?;
    let (client, to, avps) = target(&live, &e)?;
    tracing::info!(endpoint = %e.key, client = %client.name, nas = %to, "sending Disconnect-Request");
    send(&live.dict, &client, to, Kind::Disconnect, &avps).await
}
