//! Proxying to upstream RADIUS servers: pools tried in order with failover, over UDP
//! or RadSec, with Status-Server health checks (RFC 5997).
//!
//! A request is re-encoded for each upstream with its own secret and a fresh
//! authenticator; the reply is verified and decoded, so the caller can answer the
//! NAS with its own secret. All IO runs on the runtime that called [`configure`].

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use xradius_proto::crypto::{ATTR_MESSAGE_AUTHENTICATOR, MessageAuthenticator};
use xradius_proto::packet::{HEADER_LEN, MAX_PACKET_LEN};
use xradius_proto::{
    Avp, Code, CryptoCtx, Dictionary, Packet, SharedSecret, decode_attributes, encode_attributes,
    sign,
};

use crate::config::{PoolConfig, ProxyConfig, Transport, UpstreamConfig};

const ATTR_PROXY_STATE: u8 = 33;
/// Requests that fail in a row before an upstream counts as dead.
const DEAD_AFTER: u32 = 3;
/// Without health checks, a dead upstream is tried again after this.
const REVIVE_AFTER: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Sockets (or connections) per upstream, each with 256 identifiers.
const MAX_CHANNELS: usize = 32;

/// The upstream's answer, decoded with its secret.
#[derive(Debug, Clone)]
pub struct Answer {
    pub code: Code,
    pub attributes: Vec<Avp>,
    /// The upstream that answered.
    pub server: SocketAddr,
}

struct Pending {
    auth: [u8; 16],
    tx: oneshot::Sender<Vec<u8>>,
}

enum Out {
    Udp(Arc<UdpSocket>),
    Stream(mpsc::UnboundedSender<Vec<u8>>),
}

/// One UDP socket or TLS connection with its outstanding identifiers.
struct Channel {
    out: Out,
    pending: Mutex<HashMap<u8, Pending>>,
    next: Mutex<u8>,
    closed: std::sync::atomic::AtomicBool,
}

impl Channel {
    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn close(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        lock(&self.pending).clear();
    }

    /// Hands a received reply to its waiter if it matches an outstanding request.
    fn dispatch(&self, reply: &[u8], secret: &[u8]) {
        if reply.len() < HEADER_LEN {
            return;
        }
        let mut p = lock(&self.pending);
        let Some(w) = p.get(&reply[1]) else { return };
        let check = sign::verify_response(reply, &w.auth, secret);
        if check.request_authenticator != Some(true)
            || check.message_authenticator == MessageAuthenticator::Invalid
        {
            tracing::warn!("ignoring an upstream reply with a bad authenticator");
            return;
        }
        if let Some(w) = p.remove(&reply[1]) {
            let _ = w.tx.send(reply.to_vec());
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Default)]
struct Health {
    dead: bool,
    fails: u32,
    since: Option<Instant>,
}

struct Upstream {
    address: SocketAddr,
    acct_address: SocketAddr,
    secret: SharedSecret,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    channels: tokio::sync::Mutex<Vec<Arc<Channel>>>,
    health: Mutex<Health>,
}

impl Upstream {
    fn new(c: &UpstreamConfig) -> Result<Self, String> {
        let secret = match (&c.secret, &c.secret_file, c.transport) {
            (Some(s), _, _) => SharedSecret::new(s.as_bytes()),
            (None, Some(p), _) => crate::client::read_secret(p).map_err(|e| e.to_string())?,
            (None, None, Transport::Radsec) => SharedSecret::new(&b"radsec"[..]),
            (None, None, Transport::Udp) => return Err("no secret".into()),
        };
        let tls = match (c.transport, &c.tls) {
            (Transport::Radsec, Some(t)) => Some((
                crate::tls::client_config(t)?,
                crate::tls::server_name(t, c.address)?,
            )),
            (Transport::Radsec, None) => return Err("transport radsec needs a [tls] block".into()),
            (Transport::Udp, Some(_)) => return Err("tls is only for transport radsec".into()),
            (Transport::Udp, None) => None,
        };
        let acct_address = c
            .acct_address
            .unwrap_or_else(|| SocketAddr::new(c.address.ip(), c.address.port().wrapping_add(1)));
        Ok(Upstream {
            address: c.address,
            acct_address,
            secret,
            tls,
            channels: tokio::sync::Mutex::new(Vec::new()),
            health: Mutex::new(Health::default()),
        })
    }

    fn is_dead(&self) -> bool {
        let mut h = lock(&self.health);
        if h.dead && h.since.is_some_and(|t| t.elapsed() >= REVIVE_AFTER) {
            // Probed by the next request when health checks are off.
            h.dead = false;
            h.fails = DEAD_AFTER - 1;
        }
        h.dead
    }

    fn succeeded(&self) {
        let mut h = lock(&self.health);
        if h.dead {
            tracing::info!(upstream = %self.address, "upstream is alive again");
        }
        *h = Health::default();
    }

    fn failed(&self, checks: bool) {
        let mut h = lock(&self.health);
        h.fails += 1;
        if !h.dead && h.fails >= DEAD_AFTER {
            tracing::warn!(upstream = %self.address, "upstream marked dead");
            h.dead = true;
            // With health checks, only a Status-Server reply revives it.
            h.since = (!checks).then(Instant::now);
        }
    }

    async fn open(&self) -> Result<Arc<Channel>, String> {
        match &self.tls {
            None => {
                let bind: SocketAddr = match self.address.ip() {
                    IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
                    IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
                };
                let sock = Arc::new(UdpSocket::bind(bind).await.map_err(|e| e.to_string())?);
                let ch = Arc::new(Channel {
                    out: Out::Udp(sock.clone()),
                    pending: Mutex::new(HashMap::new()),
                    next: Mutex::new(rand::random()),
                    closed: false.into(),
                });
                let (weak, secret) = (Arc::downgrade(&ch), self.secret.expose().to_vec());
                let peers = [self.address, self.acct_address];
                tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_PACKET_LEN];
                    loop {
                        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                            break;
                        };
                        let Some(ch) = weak.upgrade() else { break };
                        if peers.contains(&from) {
                            ch.dispatch(&buf[..n], &secret);
                        }
                    }
                });
                Ok(ch)
            }
            Some((cfg, name)) => {
                let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.address))
                    .await
                    .map_err(|_| "connect timed out".to_string())?
                    .map_err(|e| e.to_string())?;
                let _ = tcp.set_nodelay(true);
                let tls = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio_rustls::TlsConnector::from(cfg.clone()).connect(name.clone(), tcp),
                )
                .await
                .map_err(|_| "TLS handshake timed out".to_string())?
                .map_err(|e| format!("TLS: {e}"))?;
                let (mut rd, mut wr) = tokio::io::split(tls);
                let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let ch = Arc::new(Channel {
                    out: Out::Stream(tx),
                    pending: Mutex::new(HashMap::new()),
                    next: Mutex::new(rand::random()),
                    closed: false.into(),
                });
                tokio::spawn(async move {
                    while let Some(b) = rx.recv().await {
                        if wr.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                    let _ = wr.shutdown().await;
                });
                let (weak, secret) = (Arc::downgrade(&ch), self.secret.expose().to_vec());
                let addr = self.address;
                tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_PACKET_LEN];
                    loop {
                        if rd.read_exact(&mut buf[..4]).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
                        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&len)
                            || rd.read_exact(&mut buf[4..len]).await.is_err()
                        {
                            break;
                        }
                        match weak.upgrade() {
                            Some(ch) => ch.dispatch(&buf[..len], &secret),
                            None => break,
                        }
                    }
                    tracing::debug!(upstream = %addr, "RadSec connection closed");
                    if let Some(ch) = weak.upgrade() {
                        ch.close();
                    }
                });
                tracing::debug!(upstream = %addr, "RadSec connection open");
                Ok(ch)
            }
        }
    }

    /// Reserves an identifier on a channel with one free, opening a channel if needed.
    async fn reserve(&self) -> Result<(Arc<Channel>, u8, oneshot::Receiver<Vec<u8>>), String> {
        let mut chans = self.channels.lock().await;
        chans.retain(|c| !c.is_closed());
        for ch in chans.iter() {
            if let Some((id, rx)) = take_id(ch) {
                return Ok((ch.clone(), id, rx));
            }
        }
        // One connection is enough for RadSec until it runs out of identifiers.
        if chans.len() >= MAX_CHANNELS {
            return Err("all identifiers in use".into());
        }
        let ch = self.open().await?;
        chans.push(ch.clone());
        let (id, rx) = take_id(&ch).ok_or("no identifier")?;
        Ok((ch, id, rx))
    }

    /// One request/response exchange with retransmission over UDP.
    async fn exchange(
        &self,
        dict: &Dictionary,
        code: Code,
        avps: &[Avp],
        timeout: Duration,
        retries: u32,
    ) -> Result<Answer, String> {
        let (ch, id, mut rx) = self.reserve().await?;
        let auth: [u8; 16] = rand::random();
        let wire = (|| {
            let ctx = CryptoCtx {
                secret: self.secret.expose(),
                authenticator: &auth,
            };
            let mut p = Packet::new(code, id, auth);
            p.attributes = encode_attributes(dict, avps, Some(ctx), &mut rand::random::<[u8; 2]>)
                .map_err(|e| e.to_string())?;
            sign::encode_request(&p, self.secret.expose(), code == Code::ACCESS_REQUEST)
                .map_err(|e| e.to_string())
        })();
        let wire = match wire {
            Ok(w) => w,
            Err(e) => {
                lock(&ch.pending).remove(&id);
                return Err(e);
            }
        };
        let mut sent_auth = [0u8; 16];
        sent_auth.copy_from_slice(&wire[4..20]);
        if let Some(p) = lock(&ch.pending).get_mut(&id) {
            p.auth = sent_auth;
        }
        let to = if code == Code::ACCOUNTING_REQUEST {
            self.acct_address
        } else {
            self.address
        };
        let tries = match ch.out {
            Out::Udp(_) => retries + 1,
            Out::Stream(_) => 1,
        };
        let mut result = Err(format!("no answer from {to}"));
        for _ in 0..tries {
            let sent = match &ch.out {
                Out::Udp(s) => s
                    .send_to(&wire, to)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Out::Stream(tx) => tx
                    .send(wire.clone())
                    .map_err(|_| "connection closed".into()),
            };
            if let Err(e) = sent {
                result = Err(e);
                break;
            }
            let wait = match ch.out {
                Out::Udp(_) => timeout,
                Out::Stream(_) => timeout * (retries + 1),
            };
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(reply)) => {
                    result = decode_reply(dict, &reply, &sent_auth, self.secret.expose(), to);
                    break;
                }
                Ok(Err(_)) => {
                    result = Err("connection closed".into());
                    break;
                }
                Err(_) => {}
            }
        }
        lock(&ch.pending).remove(&id);
        result
    }
}

fn take_id(ch: &Channel) -> Option<(u8, oneshot::Receiver<Vec<u8>>)> {
    if ch.is_closed() {
        return None;
    }
    let mut p = lock(&ch.pending);
    if p.len() >= 256 {
        return None;
    }
    let mut next = lock(&ch.next);
    while p.contains_key(&*next) {
        *next = next.wrapping_add(1);
    }
    let id = *next;
    *next = next.wrapping_add(1);
    let (tx, rx) = oneshot::channel();
    p.insert(id, Pending { auth: [0; 16], tx });
    Some((id, rx))
}

fn decode_reply(
    dict: &Dictionary,
    reply: &[u8],
    auth: &[u8; 16],
    secret: &[u8],
    from: SocketAddr,
) -> Result<Answer, String> {
    let mut pkt = Packet::decode(reply).map_err(|e| e.to_string())?;
    // Ours to recompute; Proxy-State of the NAS is echoed by the reply path itself.
    pkt.attributes
        .retain(|a| a.typ != ATTR_MESSAGE_AUTHENTICATOR && a.typ != ATTR_PROXY_STATE);
    let ctx = CryptoCtx {
        secret,
        authenticator: auth,
    };
    Ok(Answer {
        code: pkt.code,
        attributes: decode_attributes(dict, &pkt.attributes, Some(ctx)),
        server: from,
    })
}

pub struct Pool {
    name: String,
    servers: Vec<Arc<Upstream>>,
    timeout: Duration,
    retries: u32,
    checks: bool,
    rt: Handle,
    /// To reuse the pool (and its connections) when a reload leaves it unchanged.
    fingerprint: String,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("name", &self.name).finish()
    }
}

impl Pool {
    fn new(name: &str, c: &PoolConfig, rt: Handle) -> Result<Self, String> {
        if c.servers.is_empty() {
            return Err(format!("pool {name}: no servers"));
        }
        let servers = c
            .servers
            .iter()
            .map(|s| Upstream::new(s).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("pool {name}: {e}"))?;
        Ok(Pool {
            name: name.to_string(),
            servers,
            timeout: Duration::from_millis(c.timeout_ms.max(1)),
            retries: c.retries,
            checks: c.status_interval_secs > 0,
            rt,
            fingerprint: fingerprint(c),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sends `avps` as a `code` request to the first live server, failing over to
    /// the next when one does not answer. Proxy-State and Message-Authenticator in
    /// `avps` are not sent.
    pub async fn send(
        self: &Arc<Self>,
        dict: Arc<Dictionary>,
        code: Code,
        mut avps: Vec<Avp>,
    ) -> Result<Answer, String> {
        for (name, keep) in [("Message-Authenticator", false), ("Proxy-State", false)] {
            if let Some(d) = dict.attr(name) {
                avps.retain(|a| (a.id == d.id) == keep);
            }
        }
        let pool = self.clone();
        self.rt
            .spawn(async move {
                // Live servers first, in configured order; dead ones as a last resort.
                let (alive, dead): (Vec<_>, Vec<_>) =
                    pool.servers.iter().partition(|s| !s.is_dead());
                let mut last = String::from("no servers");
                for s in alive.into_iter().chain(dead) {
                    match s
                        .exchange(&dict, code, &avps, pool.timeout, pool.retries)
                        .await
                    {
                        Ok(a) => {
                            s.succeeded();
                            return Ok(a);
                        }
                        Err(e) => {
                            tracing::info!(pool = %pool.name, upstream = %s.address, error = %e, "upstream failed");
                            s.failed(pool.checks);
                            last = e;
                        }
                    }
                }
                Err(format!("pool {}: {last}", pool.name))
            })
            .await
            .map_err(|e| e.to_string())?
    }

    /// (address, alive) per server.
    pub fn status(&self) -> Vec<(SocketAddr, bool)> {
        self.servers
            .iter()
            .map(|s| (s.address, !lock(&s.health).dead))
            .collect()
    }
}

fn fingerprint(c: &PoolConfig) -> String {
    let mut s = format!("{c:?}");
    // A changed secret file must rebuild the pool too.
    for u in &c.servers {
        if let Some(p) = &u.secret_file {
            s.push_str(&std::fs::read_to_string(p).unwrap_or_default());
        }
    }
    s
}

async fn health_loop(pool: Weak<Pool>, dict: Arc<Dictionary>, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(p) = pool.upgrade() else { return };
        for s in p.servers.clone() {
            let (dict, timeout) = (dict.clone(), p.timeout);
            tokio::spawn(async move {
                match s
                    .exchange(&dict, Code::STATUS_SERVER, &[], timeout, 0)
                    .await
                {
                    Ok(_) => s.succeeded(),
                    Err(e) => {
                        tracing::debug!(upstream = %s.address, error = %e, "Status-Server failed");
                        s.failed(true);
                    }
                }
            });
        }
    }
}

fn registry() -> &'static RwLock<BTreeMap<String, Arc<Pool>>> {
    static R: RwLock<BTreeMap<String, Arc<Pool>>> = RwLock::new(BTreeMap::new());
    &R
}

/// Checks secrets and certificates of every upstream without starting anything.
pub fn validate(cfg: &ProxyConfig) -> Result<(), String> {
    for (name, c) in &cfg.pools {
        if c.servers.is_empty() {
            return Err(format!("pool {name}: no servers"));
        }
        for s in &c.servers {
            Upstream::new(s).map_err(|e| format!("pool {name}: {e}"))?;
        }
    }
    Ok(())
}

/// Builds the pools of `cfg`, keeping those whose configuration did not change.
/// Must be called on the runtime that is to run the proxy IO.
pub fn configure(cfg: &ProxyConfig, dict: Arc<Dictionary>) -> Result<(), String> {
    let rt = Handle::current();
    let old = registry()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut new = BTreeMap::new();
    let mut started = Vec::new();
    for (name, c) in &cfg.pools {
        if let Some(p) = old.get(name)
            && p.fingerprint == fingerprint(c)
        {
            new.insert(name.clone(), p.clone());
            continue;
        }
        let p = Arc::new(Pool::new(name, c, rt.clone())?);
        if c.status_interval_secs > 0 {
            started.push((Arc::downgrade(&p), c.status_interval_secs));
        }
        new.insert(name.clone(), p);
    }
    for (w, secs) in started {
        rt.spawn(health_loop(w, dict.clone(), Duration::from_secs(secs)));
    }
    *registry()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
    Ok(())
}

pub fn pool(name: &str) -> Option<Arc<Pool>> {
    registry()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(name)
        .cloned()
}

pub fn pools() -> Vec<Arc<Pool>> {
    registry()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .cloned()
        .collect()
}
