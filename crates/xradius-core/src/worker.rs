//! Worker threads: each runs a single-threaded runtime with its own policy instance,
//! so policies (Lua VMs) need not be `Send`. Requests run as local tasks.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use xradius_proto::crypto::MessageAuthenticator;
use xradius_proto::{
    Code, CryptoCtx, Dictionary, Packet, RawAttribute, decode_attributes, encode_attributes, sign,
};

use crate::client::Client;
use crate::config::ListenerKind;
use crate::dedup::{DedupKey, DedupTable, Seen};
use crate::request::{Outcome, Policy, PolicyFactory, Request};
use crate::stats::{Stats, inc};

const ATTR_PROXY_STATE: u8 = 33;
const ATTR_EAP_MESSAGE: u8 = 79;

#[derive(Debug)]
pub(crate) struct ListenerInfo {
    pub name: Arc<str>,
    pub kind: ListenerKind,
    pub policy: Arc<str>,
    pub eap_policy: Option<Arc<str>>,
}

/// Where the reply to a job goes.
#[derive(Debug, Clone)]
pub(crate) enum Sink {
    Udp(Arc<UdpSocket>),
    /// A RadSec connection's writer.
    Stream(mpsc::UnboundedSender<Vec<u8>>),
}

#[derive(Debug)]
pub(crate) struct Job {
    pub datagram: Vec<u8>,
    pub src: SocketAddr,
    pub client: Arc<Client>,
    pub listener: Arc<ListenerInfo>,
    pub received: Instant,
    pub sink: Sink,
}

#[derive(Debug)]
pub(crate) struct Shared {
    pub dict: Arc<Dictionary>,
    pub stats: Arc<Stats>,
    pub deadline: Duration,
    pub dedup_ttl: Duration,
}

/// Two-phase policy reload: every worker prepares a new generation, then all commit
/// or all abort.
pub(crate) enum Control {
    Prepare(
        Arc<dyn PolicyFactory>,
        tokio::sync::oneshot::Sender<Result<(), String>>,
    ),
    Commit,
    Abort,
}

/// Starts worker `index`. Returns once the policy instance was created (or failed).
pub(crate) fn spawn(
    index: usize,
    mut rx: mpsc::Receiver<Job>,
    mut control: mpsc::UnboundedReceiver<Control>,
    shared: Arc<Shared>,
    factory: Arc<dyn PolicyFactory>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let handle = std::thread::Builder::new()
        .name(format!("xradius-worker-{index}"))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("worker {index}: runtime: {e}")));
                    return;
                }
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                let mut policy: Rc<dyn Policy> = match factory.create(index) {
                    Ok(p) => Rc::from(p),
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("worker {index}: policy: {e}")));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                let dedup = Rc::new(RefCell::new(DedupTable::new(shared.dedup_ttl)));
                let mut pending: Option<Rc<dyn Policy>> = None;
                let mut control_open = true;
                loop {
                    tokio::select! {
                        job = rx.recv() => {
                            let Some(job) = job else { break };
                            // In-flight requests keep the generation they started with.
                            tokio::task::spawn_local(handle_job(
                                job,
                                policy.clone(),
                                dedup.clone(),
                                shared.clone(),
                            ));
                        }
                        ctl = control.recv(), if control_open => match ctl {
                            Some(Control::Prepare(f, done)) => {
                                let r = f.create(index).map(|p| pending = Some(Rc::from(p)));
                                let _ = done.send(r.map_err(|e| format!("worker {index}: {e}")));
                            }
                            Some(Control::Commit) => {
                                if let Some(p) = pending.take() {
                                    policy = p;
                                }
                            }
                            Some(Control::Abort) => pending = None,
                            None => control_open = false,
                        },
                    }
                }
            });
            // Let in-flight requests finish after the queue closed.
            rt.block_on(local);
        })
        .map_err(|e| format!("worker {index}: thread: {e}"))?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(handle),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(format!("worker {index} exited during startup")),
    }
}

async fn handle_job(
    job: Job,
    policy: Rc<dyn Policy>,
    dedup: Rc<RefCell<DedupTable>>,
    shared: Arc<Shared>,
) {
    let stats = &shared.stats;
    let Ok(packet) = Packet::decode(&job.datagram) else {
        inc(&stats.dropped_malformed);
        return;
    };
    let secret = job.client.secret.expose();

    let auth = sign::verify_request(&job.datagram, packet.code, secret);
    // Blast-RADIUS concerns Access-Request; accounting is covered by its Request Authenticator.
    let is_access = packet.code == Code::ACCESS_REQUEST;
    let require_ma = (is_access && job.client.requires_message_authenticator())
        || packet.code == Code::STATUS_SERVER
        || packet.find(ATTR_EAP_MESSAGE).is_some();
    if !auth.is_acceptable(require_ma) {
        let missing = auth.message_authenticator == MessageAuthenticator::Absent
            && auth.request_authenticator.unwrap_or(true);
        if missing {
            inc(&stats.dropped_missing_message_authenticator);
        } else {
            inc(&stats.dropped_bad_authenticator);
        }
        if job.client.should_warn_drop() {
            let why = if missing {
                "Message-Authenticator missing but required"
            } else {
                "authenticator does not verify: check the shared secret"
            };
            tracing::warn!(client = %job.client.name, src = %job.src, "dropping request: {why} (logged at most once a minute)");
        } else {
            tracing::debug!(client = %job.client.name, src = %job.src, "dropping request that failed authentication");
        }
        return;
    }
    if is_access && auth.message_authenticator == MessageAuthenticator::Valid {
        job.client.note_message_authenticator();
    }

    let key = DedupKey {
        src: job.src,
        identifier: packet.identifier,
        authenticator: packet.authenticator,
    };
    match dedup.borrow_mut().check(key, Instant::now()) {
        Seen::New => {}
        Seen::InProgress | Seen::Done(None) => {
            inc(&stats.duplicates_dropped);
            return;
        }
        Seen::Done(Some(reply)) => {
            inc(&stats.duplicates_resent);
            send(&job, &reply, stats);
            return;
        }
    }

    let reply = if packet.code == Code::STATUS_SERVER {
        inc(&stats.status_server);
        let code = match job.listener.kind {
            ListenerKind::Auth => Code::ACCESS_ACCEPT,
            ListenerKind::Acct => Code::ACCOUNTING_RESPONSE,
            ListenerKind::Radsec => Code::ACCESS_ACCEPT,
        };
        encode(&packet, code, Vec::new(), secret, stats)
    } else {
        run_policy(&job, &packet, policy.as_ref(), &shared).await
    };

    dedup
        .borrow_mut()
        .complete(key, reply.clone(), Instant::now());
    if let Some(r) = reply {
        send(&job, &r, stats);
    }
}

/// The client's policy over the listener's; an Access-Request with EAP-Message goes to
/// the eap_policy when one is set, so 802.1X and MAB can share a port.
fn select_policy(job: &Job, packet: &Packet) -> Arc<str> {
    let (client, listener) = (&job.client, &job.listener);
    if packet.code == Code::ACCESS_REQUEST && packet.find(ATTR_EAP_MESSAGE).is_some() {
        if let Some(p) = &client.eap_policy {
            return Arc::from(p.as_str());
        }
        if let Some(p) = &listener.eap_policy {
            return p.clone();
        }
    }
    client
        .policy
        .as_deref()
        .map_or_else(|| listener.policy.clone(), Arc::from)
}

async fn run_policy(
    job: &Job,
    packet: &Packet,
    policy: &dyn Policy,
    shared: &Shared,
) -> Option<Vec<u8>> {
    let stats = &shared.stats;
    let secret = job.client.secret.expose();
    let ctx = CryptoCtx {
        secret,
        authenticator: &packet.authenticator,
    };
    let req = Request {
        code: packet.code,
        identifier: packet.identifier,
        authenticator: packet.authenticator,
        src: job.src,
        listener: job.listener.name.clone(),
        policy: select_policy(job, packet),
        client: job.client.clone(),
        dict: shared.dict.clone(),
        attributes: decode_attributes(&shared.dict, &packet.attributes, Some(ctx)),
        received: job.received,
    };

    let outcome = match tokio::time::timeout(shared.deadline, policy.handle(&req)).await {
        Ok(o) => o,
        Err(_) => {
            inc(&stats.policy_timeouts);
            Outcome::Drop("deadline exceeded".into())
        }
    };

    let is_access = packet.code == Code::ACCESS_REQUEST;
    let sessions = crate::sessions::store();
    match &outcome {
        _ if is_access => sessions.record_auth(&req, outcome.label()),
        // Only what was acknowledged; otherwise the NAS resends it anyway.
        Outcome::AccountingResponse(_) => sessions.record_accounting(&req),
        _ => {}
    }
    let (code, avps) = match outcome.clone() {
        Outcome::Accept(a) if is_access => (Code::ACCESS_ACCEPT, a),
        Outcome::Reject(a) if is_access => (Code::ACCESS_REJECT, a),
        Outcome::Challenge(a) if is_access => (Code::ACCESS_CHALLENGE, a),
        Outcome::AccountingResponse(a) if packet.code == Code::ACCOUNTING_REQUEST => {
            (Code::ACCOUNTING_RESPONSE, a)
        }
        Outcome::Drop(reason) => {
            inc(&stats.policy_dropped);
            access_log(&req, "drop", Some(&reason));
            return None;
        }
        other => {
            inc(&stats.policy_dropped);
            tracing::error!(policy = %req.policy, outcome = other.label(), code = %packet.code, "policy returned an outcome that does not fit the request");
            return None;
        }
    };

    let raw = match encode_attributes(&shared.dict, &avps, Some(ctx), &mut rand::random::<[u8; 2]>)
    {
        Ok(r) => r,
        Err(e) => {
            inc(&stats.policy_dropped);
            tracing::error!(policy = %req.policy, error = %e, "cannot encode reply attributes");
            return None;
        }
    };
    match code {
        Code::ACCESS_ACCEPT => inc(&stats.accepted),
        Code::ACCESS_REJECT => inc(&stats.rejected),
        Code::ACCESS_CHALLENGE => inc(&stats.challenged),
        _ => inc(&stats.accounting),
    }
    access_log(&req, outcome.label(), None);
    encode(packet, code, raw, secret, stats)
}

fn encode(
    request: &Packet,
    code: Code,
    mut attributes: Vec<RawAttribute>,
    secret: &[u8],
    stats: &Stats,
) -> Option<Vec<u8>> {
    // RFC 2865 §5.33: Proxy-State is copied unmodified and in order into the reply.
    attributes.extend(request.find_all(ATTR_PROXY_STATE).cloned());
    let reply = Packet {
        code,
        identifier: request.identifier,
        authenticator: [0; 16],
        attributes,
    };
    let with_ma = matches!(
        code,
        Code::ACCESS_ACCEPT | Code::ACCESS_REJECT | Code::ACCESS_CHALLENGE
    );
    match sign::encode_response(&reply, &request.authenticator, secret, with_ma) {
        Ok(w) => Some(w),
        Err(e) => {
            inc(&stats.policy_dropped);
            tracing::error!(error = %e, "cannot encode reply");
            None
        }
    }
}

fn send(job: &Job, bytes: &[u8], stats: &Stats) {
    let r = match &job.sink {
        Sink::Udp(s) => s.try_send_to(bytes, job.src).map(|_| ()),
        Sink::Stream(tx) => tx
            .send(bytes.to_vec())
            .map_err(|_| std::io::Error::other("connection closed")),
    };
    if let Err(e) = r {
        inc(&stats.send_errors);
        tracing::warn!(src = %job.src, error = %e, "cannot send reply");
    }
}

fn access_log(req: &Request, outcome: &str, reason: Option<&str>) {
    tracing::info!(
        target: "xradius::access",
        client = %req.client.name,
        src = %req.src,
        code = %req.code,
        policy = %req.policy,
        user = req.get_string("User-Name").as_deref().unwrap_or(""),
        calling_station = req.get_string("Calling-Station-Id").as_deref().unwrap_or(""),
        outcome,
        reason = reason.unwrap_or(""),
        elapsed_us = req.received.elapsed().as_micros() as u64,
    );
}
