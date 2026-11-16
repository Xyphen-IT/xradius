//! RadSec listener (RFC 6614): RADIUS over TLS on TCP, both ends with certificates.
//! Packets are framed by their own length field; replies go back on the same
//! connection. The shared secret of such clients is conventionally "radsec".

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use xradius_proto::Code;
use xradius_proto::packet::{HEADER_LEN, MAX_PACKET_LEN};

use crate::client::LiveClients;
use crate::server::{code_allowed, worker_index};
use crate::stats::{Stats, inc};
use crate::worker::{Job, ListenerInfo, Sink};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn serve(
    tcp: TcpListener,
    tls: Arc<ServerConfig>,
    info: Arc<ListenerInfo>,
    clients: Arc<LiveClients>,
    workers: Arc<[mpsc::Sender<Job>]>,
    stats: Arc<Stats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.changed() => break,
            r = tcp.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(listener = %info.name, error = %e, "accept failed");
                    continue;
                }
            },
        };
        tokio::spawn(connection(
            stream,
            peer,
            acceptor.clone(),
            info.clone(),
            clients.clone(),
            workers.clone(),
            stats.clone(),
            shutdown.clone(),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    info: Arc<ListenerInfo>,
    clients: Arc<LiveClients>,
    workers: Arc<[mpsc::Sender<Job>]>,
    stats: Arc<Stats>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Unknown peers do not get a TLS handshake.
    let Some(client) = clients.load().lookup(peer.ip()) else {
        inc(&stats.dropped_unknown_client);
        tracing::debug!(%peer, "RadSec connection from unknown client");
        return;
    };
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::info!(%peer, client = %client.name, error = %e, "RadSec handshake failed");
            return;
        }
        Err(_) => return,
    };
    tracing::debug!(%peer, client = %client.name, "RadSec connection");
    let (mut rd, mut wr) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if wr.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    let mut buf = vec![0u8; MAX_PACKET_LEN];
    loop {
        let r = tokio::select! {
            _ = shutdown.changed() => break,
            r = rd.read_exact(&mut buf[..4]) => r,
        };
        if r.is_err() {
            break;
        }
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&len) {
            inc(&stats.dropped_malformed);
            break;
        }
        if rd.read_exact(&mut buf[4..len]).await.is_err() {
            break;
        }
        inc(&stats.received);
        if !code_allowed(info.kind, Code(buf[0])) {
            inc(&stats.dropped_wrong_code);
            continue;
        }
        let job = Job {
            datagram: buf[..len].to_vec(),
            src: peer,
            client: client.clone(),
            listener: info.clone(),
            received: Instant::now(),
            sink: Sink::Stream(tx.clone()),
        };
        let idx = worker_index(peer, workers.len());
        if workers[idx].try_send(job).is_err() {
            inc(&stats.dropped_queue_full);
        }
    }
    drop(tx);
    let _ = writer.await;
}
