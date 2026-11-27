//! Listeners, dispatch to workers, rate limiting and shutdown.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use xradius_proto::Code;
use xradius_proto::packet::{HEADER_LEN, MAX_PACKET_LEN};

use crate::client::{Client, ClientTable, LiveClients};
use crate::config::{Config, ListenerKind};
use crate::request::PolicyFactory;
use crate::stats::{Stats, StatsSnapshot, inc};
use crate::worker::{self, Control, Job, ListenerInfo, Shared, Sink};

#[derive(Debug, Error)]
pub enum StartError {
    #[error("cannot bind listener {name} on {addr}: {source}")]
    Bind {
        name: String,
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("{0}")]
    Worker(String),
}

/// A running server.
#[derive(Debug)]
pub struct ServerHandle {
    addrs: Vec<(String, SocketAddr)>,
    stats: Arc<Stats>,
    shutdown: watch::Sender<bool>,
    listeners: Vec<tokio::task::JoinHandle<()>>,
    workers: Vec<std::thread::JoinHandle<()>>,
    control: Vec<mpsc::UnboundedSender<Control>>,
    reloading: tokio::sync::Mutex<()>,
    clients: Arc<LiveClients>,
}

impl ServerHandle {
    /// Bound address of the listener named `name`.
    pub fn addr(&self, name: &str) -> Option<SocketAddr> {
        self.addrs.iter().find(|(n, _)| n == name).map(|(_, a)| *a)
    }

    pub fn stats(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// Replaces the client table; requests already queued keep their client.
    pub fn set_clients(&self, table: ClientTable) {
        self.clients.store(table);
    }

    pub fn clients(&self) -> Arc<ClientTable> {
        self.clients.load()
    }

    /// Live counters, e.g. for the metrics endpoint.
    pub fn live_stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Replaces the policies on every worker. Each worker builds the new generation
    /// alongside the current one; only if all succeed is it swapped in. Requests in
    /// flight finish on the generation they started with.
    pub async fn reload(&self, factory: Arc<dyn PolicyFactory>) -> Result<(), String> {
        let _guard = self.reloading.lock().await;
        let mut waits = Vec::with_capacity(self.control.len());
        for c in &self.control {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if c.send(Control::Prepare(factory.clone(), tx)).is_err() {
                return Err("worker stopped".into());
            }
            waits.push(rx);
        }
        let mut errors = Vec::new();
        for w in waits {
            match w.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => errors.push(e),
                Err(_) => errors.push("worker stopped".into()),
            }
        }
        let commit = errors.is_empty();
        for c in &self.control {
            let _ = c.send(if commit {
                Control::Commit
            } else {
                Control::Abort
            });
        }
        if commit {
            inc(&self.stats.reloads);
            Ok(())
        } else {
            inc(&self.stats.reload_failures);
            errors.dedup();
            Err(errors.join("; "))
        }
    }

    /// Stops listening, lets in-flight requests finish, and joins the workers.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for l in self.listeners {
            let _ = l.await;
        }
        let workers = self.workers;
        let _ = tokio::task::spawn_blocking(move || {
            for w in workers {
                let _ = w.join();
            }
        })
        .await;
    }
}

/// Starts listeners and workers on the current (multi-thread) runtime.
pub async fn start(
    cfg: &Config,
    dict: Arc<xradius_proto::Dictionary>,
    clients: Arc<ClientTable>,
    factory: Arc<dyn PolicyFactory>,
) -> Result<ServerHandle, StartError> {
    let clients = Arc::new(LiveClients::new(clients));
    crate::coa::set_live(Arc::new(crate::coa::Live {
        clients: clients.clone(),
        dict: dict.clone(),
    }));
    crate::proxy::configure(&cfg.proxy, dict.clone()).map_err(StartError::Worker)?;
    let stats = Arc::new(Stats::default());
    let shared = Arc::new(Shared {
        dict,
        stats: stats.clone(),
        deadline: Duration::from_millis(cfg.server.deadline_ms),
        dedup_ttl: Duration::from_secs(cfg.server.dedup_secs),
    });

    let mut senders = Vec::with_capacity(cfg.server.workers);
    let mut workers = Vec::with_capacity(cfg.server.workers);
    let mut control = Vec::with_capacity(cfg.server.workers);
    for i in 0..cfg.server.workers {
        let (tx, rx) = mpsc::channel(cfg.server.worker_queue);
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        workers.push(
            worker::spawn(i, rx, ctl_rx, shared.clone(), factory.clone())
                .map_err(StartError::Worker)?,
        );
        senders.push(tx);
        control.push(ctl_tx);
    }
    let senders: Arc<[mpsc::Sender<Job>]> = senders.into();

    let (shutdown, shutdown_rx) = watch::channel(false);
    let mut addrs = Vec::new();
    let mut listeners = Vec::new();
    for l in &cfg.listeners {
        let info = Arc::new(ListenerInfo {
            name: Arc::from(l.name.as_str()),
            kind: l.kind,
            policy: Arc::from(l.policy.as_str()),
            eap_policy: l.eap_policy.as_deref().map(Arc::from),
        });
        if l.kind == ListenerKind::Radsec {
            let bind_err = |source| StartError::Bind {
                name: l.name.clone(),
                addr: l.bind,
                source,
            };
            let tls = l
                .tls
                .as_ref()
                .ok_or_else(|| StartError::Worker(format!("listener {}: tls missing", l.name)))?;
            let tls = crate::tls::server_config(tls)
                .map_err(|e| StartError::Worker(format!("listener {}: {e}", l.name)))?;
            let tcp = tokio::net::TcpListener::bind(l.bind)
                .await
                .map_err(bind_err)?;
            let local = tcp.local_addr().map_err(bind_err)?;
            addrs.push((l.name.clone(), local));
            tracing::info!(listener = %l.name, addr = %local, "listening (RadSec)");
            listeners.push(tokio::spawn(crate::radsec::serve(
                tcp,
                tls,
                info,
                clients.clone(),
                senders.clone(),
                stats.clone(),
                shutdown_rx.clone(),
            )));
            continue;
        }
        let socket =
            bind_udp(l.bind, cfg.server.recv_buffer).map_err(|source| StartError::Bind {
                name: l.name.clone(),
                addr: l.bind,
                source,
            })?;
        let local = socket.local_addr().map_err(|source| StartError::Bind {
            name: l.name.clone(),
            addr: l.bind,
            source,
        })?;
        addrs.push((l.name.clone(), local));
        tracing::info!(listener = %l.name, addr = %local, kind = ?l.kind, "listening");
        listeners.push(tokio::spawn(listen(
            Arc::new(socket),
            info,
            clients.clone(),
            senders.clone(),
            stats.clone(),
            shutdown_rx.clone(),
        )));
    }

    Ok(ServerHandle {
        addrs,
        stats,
        shutdown,
        listeners,
        workers,
        control,
        reloading: tokio::sync::Mutex::new(()),
        clients,
    })
}

/// Binds a listener socket with a large receive buffer, so bursts and short stalls
/// (a descheduled listener under full load) do not overflow it.
fn bind_udp(addr: SocketAddr, recv_buffer: usize) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let Err(e) = socket.set_recv_buffer_size(recv_buffer) {
        tracing::warn!(%addr, error = %e, "cannot set the receive buffer size");
    }
    // Linux reports double the usable size and silently caps at net.core.rmem_max.
    if let Ok(got) = socket.recv_buffer_size()
        && got < recv_buffer
    {
        tracing::warn!(%addr, requested = recv_buffer, granted = got,
            "receive buffer capped by the kernel; raise net.core.rmem_max to avoid drops under bursts");
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

async fn listen(
    socket: Arc<UdpSocket>,
    info: Arc<ListenerInfo>,
    clients: Arc<LiveClients>,
    workers: Arc<[mpsc::Sender<Job>]>,
    stats: Arc<Stats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; MAX_PACKET_LEN];
    let mut buckets: HashMap<usize, Bucket> = HashMap::new();
    loop {
        let (len, src) = tokio::select! {
            _ = shutdown.changed() => break,
            r = socket.recv_from(&mut buf) => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(listener = %info.name, error = %e, "receive failed");
                    continue;
                }
            },
        };
        inc(&stats.received);
        let datagram = &buf[..len];
        if len < HEADER_LEN {
            inc(&stats.dropped_malformed);
            continue;
        }
        if !code_allowed(info.kind, Code(datagram[0])) {
            inc(&stats.dropped_wrong_code);
            continue;
        }
        let Some(client) = clients.load().lookup(src.ip()) else {
            inc(&stats.dropped_unknown_client);
            tracing::debug!(src = %src, "request from unknown client");
            continue;
        };
        if !allow(&mut buckets, &client) {
            inc(&stats.dropped_rate_limited);
            continue;
        }
        let job = Job {
            datagram: datagram.to_vec(),
            src,
            client,
            listener: info.clone(),
            received: Instant::now(),
            sink: Sink::Udp(socket.clone()),
        };
        let idx = worker_index(src, workers.len());
        if workers[idx].try_send(job).is_err() {
            inc(&stats.dropped_queue_full);
        }
    }
}

pub(crate) fn code_allowed(kind: ListenerKind, code: Code) -> bool {
    match kind {
        ListenerKind::Radsec => matches!(
            code,
            Code::ACCESS_REQUEST | Code::ACCOUNTING_REQUEST | Code::STATUS_SERVER
        ),
        ListenerKind::Auth => matches!(code, Code::ACCESS_REQUEST | Code::STATUS_SERVER),
        ListenerKind::Acct => matches!(code, Code::ACCOUNTING_REQUEST | Code::STATUS_SERVER),
    }
}

pub(crate) fn worker_index(src: SocketAddr, n: usize) -> usize {
    let mut h = DefaultHasher::new();
    src.hash(&mut h);
    (h.finish() % n as u64) as usize
}

fn allow(buckets: &mut HashMap<usize, Bucket>, client: &Arc<Client>) -> bool {
    let Some(pps) = client.rate_limit_pps else {
        return true;
    };
    let rate = f64::from(pps);
    let now = Instant::now();
    let b = buckets
        .entry(Arc::as_ptr(client) as usize)
        .or_insert(Bucket {
            tokens: rate,
            last: now,
        });
    b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rate).min(rate);
    b.last = now;
    if b.tokens >= 1.0 {
        b.tokens -= 1.0;
        true
    } else {
        false
    }
}
