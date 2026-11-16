//! Sessions and methods.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use thiserror::Error;
use xradius_proto::Avp;

use crate::packet::{self, Eap};
use crate::tls::{FLAG_START, Flow, Tunnel};

/// Sessions not continued within this time are dropped.
const SESSION_TTL: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 50_000;
const MSCHAP_SERVER_NAME: &[u8] = b"xradius";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Md5,
    Tls,
    Peap,
    Ttls,
}

impl Method {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "md5" => Self::Md5,
            "tls" => Self::Tls,
            "peap" => Self::Peap,
            "ttls" => Self::Ttls,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Tls => "tls",
            Self::Peap => "peap",
            Self::Ttls => "ttls",
        }
    }

    fn eap_type(self) -> u8 {
        match self {
            Self::Md5 => packet::MD5,
            Self::Tls => packet::TLS,
            Self::Peap => packet::PEAP,
            Self::Ttls => packet::TTLS,
        }
    }

    fn from_type(t: u8) -> Option<Self> {
        Some(match t {
            packet::MD5 => Self::Md5,
            packet::TLS => Self::Tls,
            packet::PEAP => Self::Peap,
            packet::TTLS => Self::Ttls,
            _ => return None,
        })
    }
}

/// `[eap]` settings.
#[derive(Debug, Clone)]
pub struct EapConfig {
    /// Offered in this order; the first is proposed after Identity.
    pub methods: Vec<Method>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// CA for client certificates (EAP-TLS).
    pub ca_file: Option<PathBuf>,
    pub crl_files: Vec<PathBuf>,
    /// TLS payload per EAP message.
    pub fragment_size: usize,
}

#[derive(Debug, Error)]
pub enum EapError {
    #[error("{0}")]
    Config(String),
}

/// What to do with an inner (phase 2) identity: answered by running a policy.
#[derive(Debug, Clone)]
pub enum InnerRequest {
    Pap {
        identity: String,
        password: Vec<u8>,
    },
    Mschapv2 {
        identity: String,
        auth_challenge: [u8; 16],
        peer_challenge: [u8; 16],
        nt_response: [u8; 24],
        ident: u8,
    },
}

#[derive(Debug, Clone)]
pub enum InnerResult {
    /// `mschap_success` is the `S=...` authenticator response for MSCHAPv2.
    Accept {
        reply: Vec<Avp>,
        mschap_success: Option<String>,
    },
    Reject,
}

/// A session waiting for an inner result.
pub struct Pending {
    session: Box<Session>,
    request_id: u8,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum Step {
    /// Send an Access-Challenge with this EAP-Message and State.
    Challenge {
        eap: Vec<u8>,
        state: [u8; 16],
    },
    /// Authenticated. `msk` (64 bytes) yields MS-MPPE-Recv-Key (first 32) and
    /// MS-MPPE-Send-Key (last 32); `inner_reply` comes from the inner policy.
    Accept {
        eap: Vec<u8>,
        method: Method,
        identity: String,
        msk: Option<Vec<u8>>,
        inner_reply: Vec<Avp>,
    },
    Reject {
        eap: Vec<u8>,
        reason: String,
    },
    /// Authenticate this inner identity, then call [`EapServer::resume`].
    Inner(Pending, InnerRequest),
}

enum Phase2 {
    Handshake,
    PeapIdentity,
    PeapMschap {
        identity: String,
        auth_challenge: [u8; 16],
        ms_id: u8,
    },
    PeapSuccessSent,
    PeapTlvSent,
    TtlsSuccessSent,
}

enum Stage {
    Md5 {
        challenge: [u8; 16],
    },
    Tls {
        method: Method,
        tunnel: Box<Tunnel>,
        phase2: Phase2,
        inner_reply: Vec<Avp>,
        inner_identity: Option<String>,
    },
}

struct Session {
    identity: String,
    stage: Stage,
}

type SessionMap = HashMap<[u8; 16], (Instant, Box<Session>)>;

pub struct EapServer {
    methods: Vec<Method>,
    fragment: usize,
    tls_plain: Option<Arc<ServerConfig>>,
    tls_mutual: Option<Arc<ServerConfig>>,
    sessions: Mutex<SessionMap>,
}

impl std::fmt::Debug for EapServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EapServer")
            .field("methods", &self.methods)
            .finish_non_exhaustive()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn load_certs(p: &PathBuf) -> Result<Vec<CertificateDer<'static>>, EapError> {
    CertificateDer::pem_file_iter(p)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| EapError::Config(format!("{}: {e}", p.display())))
}

impl EapServer {
    pub fn new(cfg: &EapConfig) -> Result<Self, EapError> {
        let needs_tls = cfg
            .methods
            .iter()
            .any(|m| matches!(m, Method::Tls | Method::Peap | Method::Ttls));
        let (mut tls_plain, mut tls_mutual) = (None, None);
        if needs_tls {
            let cert = cfg
                .cert_file
                .as_ref()
                .ok_or_else(|| EapError::Config("TLS methods need cert_file".into()))?;
            let key = cfg
                .key_file
                .as_ref()
                .ok_or_else(|| EapError::Config("TLS methods need key_file".into()))?;
            let chain = load_certs(cert)?;
            let key = PrivateKeyDer::from_pem_file(key)
                .map_err(|e| EapError::Config(format!("{}: {e}", key.display())))?;
            let builder = || {
                ServerConfig::builder_with_provider(provider())
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .map_err(|e| EapError::Config(e.to_string()))
            };
            let plain = builder()?
                .with_no_client_auth()
                .with_single_cert(chain.clone(), key.clone_key())
                .map_err(|e| EapError::Config(format!("certificate: {e}")))?;
            tls_plain = Some(Arc::new(plain));
            if cfg.methods.contains(&Method::Tls) {
                let ca = cfg
                    .ca_file
                    .as_ref()
                    .ok_or_else(|| EapError::Config("EAP-TLS needs ca_file".into()))?;
                let mut roots = rustls::RootCertStore::empty();
                for c in load_certs(ca)? {
                    roots
                        .add(c)
                        .map_err(|e| EapError::Config(format!("ca_file: {e}")))?;
                }
                let mut crls = Vec::new();
                for f in &cfg.crl_files {
                    let it = CertificateRevocationListDer::pem_file_iter(f)
                        .map_err(|e| EapError::Config(format!("{}: {e}", f.display())))?;
                    for c in it {
                        crls.push(
                            c.map_err(|e| EapError::Config(format!("{}: {e}", f.display())))?,
                        );
                    }
                }
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
                        .with_crls(crls)
                        .build()
                        .map_err(|e| EapError::Config(format!("client verifier: {e}")))?;
                let mutual = builder()?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(chain, key)
                    .map_err(|e| EapError::Config(format!("certificate: {e}")))?;
                tls_mutual = Some(Arc::new(mutual));
            }
        }
        if cfg.methods.is_empty() {
            return Err(EapError::Config("no EAP methods".into()));
        }
        Ok(Self {
            methods: cfg.methods.clone(),
            fragment: cfg.fragment_size,
            tls_plain,
            tls_mutual,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, SessionMap> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn store(&self, session: Box<Session>) -> [u8; 16] {
        let state: [u8; 16] = rand::random();
        let mut s = self.sessions();
        let now = Instant::now();
        if s.len() >= MAX_SESSIONS {
            s.retain(|_, (t, _)| now.duration_since(*t) < SESSION_TTL);
        }
        s.insert(state, (now, session));
        state
    }

    fn take(&self, state: &[u8]) -> Option<Box<Session>> {
        let key: [u8; 16] = state.try_into().ok()?;
        let (t, s) = self.sessions().remove(&key)?;
        (t.elapsed() < SESSION_TTL).then_some(s)
    }

    /// Handles one Access-Request. `password` is the outer cleartext password (for
    /// EAP-MD5), when the policy knows it.
    pub fn process(&self, state: Option<&[u8]>, eap: &[u8], password: Option<&[u8]>) -> Step {
        let Some(p) = packet::parse(eap) else {
            return reject(0, "malformed EAP-Message");
        };
        if p.code != packet::RESPONSE {
            return reject(p.id, "not an EAP-Response");
        }
        let session = state.and_then(|s| self.take(s));
        match (session, p.typ) {
            (Some(s), _) => self.continue_session(s, &p, password),
            (None, Some(packet::IDENTITY)) => {
                let identity = String::from_utf8_lossy(p.data).into_owned();
                self.start(identity, self.methods[0], p.id)
            }
            (None, _) => reject(p.id, "unknown or expired EAP session"),
        }
    }

    /// Continues after an inner authentication.
    pub fn resume(&self, pending: Pending, result: InnerResult) -> Step {
        let Pending {
            mut session,
            request_id,
        } = pending;
        let id = request_id.wrapping_add(1);
        let Stage::Tls {
            method,
            tunnel,
            phase2,
            inner_reply,
            ..
        } = &mut session.stage
        else {
            return reject(id, "no tunnel");
        };
        let accepted = matches!(result, InnerResult::Accept { .. });
        if let InnerResult::Accept { reply, .. } = &result {
            *inner_reply = reply.clone();
        }
        match (*method, &*phase2) {
            (
                Method::Peap,
                Phase2::PeapMschap {
                    ms_id,
                    auth_challenge,
                    ..
                },
            ) => {
                let ms_id = *ms_id;
                let msg = match &result {
                    InnerResult::Accept {
                        mschap_success: Some(s),
                        ..
                    } => format!("{s} M=OK"),
                    _ => {
                        let c: String = auth_challenge.iter().map(|b| format!("{b:02X}")).collect();
                        format!("E=691 R=0 C={c} V=3 M=Authentication failed")
                    }
                };
                let op = if accepted && msg.starts_with("S=") {
                    3
                } else {
                    4
                };
                let inner = mschap_packet(op, ms_id, msg.as_bytes());
                if op == 4 {
                    // The peer acknowledges a failure; we do not wait for that.
                    return reject(id, "inner authentication failed");
                }
                if let Err(e) = tunnel.write_plain(&inner) {
                    return reject(id, &e);
                }
                *phase2 = Phase2::PeapSuccessSent;
                let frag = tunnel.next_fragment(0);
                self.challenge(session, id, packet::PEAP, &frag)
            }
            (Method::Ttls, _) => match result {
                InnerResult::Accept {
                    mschap_success: Some(s),
                    ..
                } => {
                    // TTLS-MSCHAPv2: return MS-CHAP2-Success inside the tunnel first.
                    let mut data = vec![0u8];
                    data.extend_from_slice(s.as_bytes());
                    if let Phase2::PeapMschap { ms_id, .. } = phase2 {
                        data[0] = *ms_id;
                    }
                    let avp = diameter_avp(26, Some(311), &data);
                    if let Err(e) = tunnel.write_plain(&avp) {
                        return reject(id, &e);
                    }
                    *phase2 = Phase2::TtlsSuccessSent;
                    let frag = tunnel.next_fragment(0);
                    self.challenge(session, id, packet::TTLS, &frag)
                }
                InnerResult::Accept { .. } => self.accept_tls(*session, id),
                InnerResult::Reject => reject(id, "inner authentication failed"),
            },
            _ => reject(id, "unexpected inner result"),
        }
    }

    fn challenge(&self, session: Box<Session>, id: u8, typ: u8, data: &[u8]) -> Step {
        let eap = packet::build(packet::REQUEST, id, Some(typ), data);
        let state = self.store(session);
        Step::Challenge { eap, state }
    }

    fn start(&self, identity: String, method: Method, last_id: u8) -> Step {
        let id = last_id.wrapping_add(1);
        match method {
            Method::Md5 => {
                let challenge: [u8; 16] = rand::random();
                let mut data = vec![16u8];
                data.extend_from_slice(&challenge);
                data.extend_from_slice(MSCHAP_SERVER_NAME);
                let s = Box::new(Session {
                    identity,
                    stage: Stage::Md5 { challenge },
                });
                self.challenge(s, id, packet::MD5, &data)
            }
            Method::Tls | Method::Peap | Method::Ttls => {
                let cfg = if method == Method::Tls {
                    self.tls_mutual.clone()
                } else {
                    self.tls_plain.clone()
                };
                let Some(cfg) = cfg else {
                    return reject(id, "TLS is not configured");
                };
                let tunnel = match Tunnel::new(cfg, self.fragment) {
                    Ok(t) => Box::new(t),
                    Err(e) => return reject(id, &e),
                };
                let s = Box::new(Session {
                    identity,
                    stage: Stage::Tls {
                        method,
                        tunnel,
                        phase2: Phase2::Handshake,
                        inner_reply: Vec::new(),
                        inner_identity: None,
                    },
                });
                self.challenge(s, id, method.eap_type(), &[FLAG_START])
            }
        }
    }

    fn continue_session(&self, mut s: Box<Session>, p: &Eap<'_>, password: Option<&[u8]>) -> Step {
        let id = p.id.wrapping_add(1);
        if p.typ == Some(packet::NAK) {
            let wanted = p
                .data
                .iter()
                .filter_map(|t| Method::from_type(*t))
                .find(|m| self.methods.contains(m));
            return match wanted {
                Some(m) => self.start(std::mem::take(&mut s.identity), m, p.id),
                None => reject(p.id, "no common EAP method"),
            };
        }
        match &mut s.stage {
            Stage::Md5 { challenge } => {
                if p.typ != Some(packet::MD5) || p.data.len() < 17 || p.data[0] != 16 {
                    return reject(p.id, "malformed EAP-MD5 response");
                }
                let Some(pw) = password else {
                    return reject(p.id, "no password known for EAP-MD5");
                };
                // The challenge went out with id p.id; the response echoes it.
                let mut input = vec![p.id];
                input.extend_from_slice(pw);
                input.extend_from_slice(challenge);
                let expected = xradius_proto::crypto::md5(&[&input]);
                if subtle::ConstantTimeEq::ct_eq(&expected[..], &p.data[1..17]).into() {
                    Step::Accept {
                        eap: packet::build(packet::SUCCESS, p.id, None, &[]),
                        method: Method::Md5,
                        identity: s.identity.clone(),
                        msk: None,
                        inner_reply: Vec::new(),
                    }
                } else {
                    reject(p.id, "EAP-MD5 password mismatch")
                }
            }
            Stage::Tls { method, .. } => {
                let method = *method;
                if p.typ != Some(method.eap_type()) {
                    return reject(p.id, "EAP type changed during the session");
                }
                self.tls_response(s, p, id, method)
            }
        }
    }

    fn tls_response(&self, mut s: Box<Session>, p: &Eap<'_>, id: u8, method: Method) -> Step {
        let typ = method.eap_type();
        let Stage::Tls { tunnel, phase2, .. } = &mut s.stage else {
            return reject(p.id, "no tunnel");
        };
        let flow = match tunnel.on_response(p.data, 0) {
            Ok(f) => f,
            Err(e) => return reject(p.id, &e),
        };
        match flow {
            Flow::Send(data) => self.challenge(s, id, typ, &data),
            Flow::Received
                if tunnel.conn.is_handshaking()
                    || matches!(phase2, Phase2::Handshake) && tunnel.has_output() =>
            {
                // Mid-handshake: send our next flight.
                if !tunnel.has_output() {
                    return reject(p.id, "TLS handshake stalled");
                }
                let frag = tunnel.next_fragment(0);
                self.challenge(s, id, typ, &frag)
            }
            Flow::Idle | Flow::Received => self.after_handshake(s, p.id, id, method),
        }
    }

    /// The handshake is complete and our output was acknowledged (or the peer sent
    /// tunnel data).
    fn after_handshake(&self, mut s: Box<Session>, peer_id: u8, id: u8, method: Method) -> Step {
        let typ = method.eap_type();
        let Stage::Tls {
            tunnel,
            phase2,
            inner_identity,
            ..
        } = &mut s.stage
        else {
            return reject(peer_id, "no tunnel");
        };
        if tunnel.conn.is_handshaking() {
            return reject(peer_id, "TLS handshake incomplete");
        }
        let plain = tunnel.read_plain();
        // PEAPv0 omits the EAP header inside the tunnel, but peers (wpa_supplicant)
        // also send it with a full header; accept both. The Result TLV keeps it.
        let plain = if method == Method::Peap
            && !matches!(phase2, Phase2::PeapTlvSent)
            && plain.len() >= 5
            && plain[0] == packet::RESPONSE
            && usize::from(u16::from_be_bytes([plain[2], plain[3]])) == plain.len()
        {
            plain[4..].to_vec()
        } else {
            plain
        };
        match (method, &*phase2) {
            (Method::Tls, _) => self.accept_tls(*s, peer_id),
            (Method::Peap, Phase2::Handshake) => {
                // Phase 2 starts with an inner Identity request (header omitted).
                if let Err(e) = tunnel.write_plain(&[packet::IDENTITY]) {
                    return reject(peer_id, &e);
                }
                *phase2 = Phase2::PeapIdentity;
                let frag = tunnel.next_fragment(0);
                self.challenge(s, id, typ, &frag)
            }
            (Method::Peap, Phase2::PeapIdentity) => {
                if plain.first() != Some(&packet::IDENTITY) {
                    return reject(peer_id, "expected an inner Identity");
                }
                let identity = String::from_utf8_lossy(&plain[1..]).into_owned();
                let auth_challenge: [u8; 16] = rand::random();
                let ms_id: u8 = rand::random();
                let mut v = vec![16u8];
                v.extend_from_slice(&auth_challenge);
                v.extend_from_slice(MSCHAP_SERVER_NAME);
                let inner = mschap_packet(1, ms_id, &v);
                if let Err(e) = tunnel.write_plain(&inner) {
                    return reject(peer_id, &e);
                }
                *inner_identity = Some(identity.clone());
                *phase2 = Phase2::PeapMschap {
                    identity,
                    auth_challenge,
                    ms_id,
                };
                let frag = tunnel.next_fragment(0);
                self.challenge(s, id, typ, &frag)
            }
            (
                Method::Peap,
                Phase2::PeapMschap {
                    identity,
                    auth_challenge,
                    ms_id,
                },
            ) => {
                // [26, op=2, id, MS-Length(2), 49, peer(16), reserved(8), nt(24), flags, name]
                if plain.len() < 6 + 49
                    || plain[0] != packet::MSCHAPV2
                    || plain[1] != 2
                    || plain[5] != 49
                {
                    return reject(peer_id, "expected an MSCHAPv2 response");
                }
                if plain[2] != *ms_id {
                    return reject(peer_id, "MSCHAPv2 identifier mismatch");
                }
                let mut peer_challenge = [0u8; 16];
                peer_challenge.copy_from_slice(&plain[6..22]);
                let mut nt_response = [0u8; 24];
                nt_response.copy_from_slice(&plain[30..54]);
                let req = InnerRequest::Mschapv2 {
                    identity: identity.clone(),
                    auth_challenge: *auth_challenge,
                    peer_challenge,
                    nt_response,
                    ident: *ms_id,
                };
                Step::Inner(
                    Pending {
                        session: s,
                        request_id: peer_id,
                    },
                    req,
                )
            }
            (Method::Peap, Phase2::PeapSuccessSent) => {
                if plain.first() != Some(&packet::MSCHAPV2) || plain.get(1) != Some(&3) {
                    return reject(peer_id, "expected an MSCHAPv2 success acknowledgement");
                }
                // Result TLV: success (full EAP header inside the tunnel).
                let tlv = packet::build(
                    packet::REQUEST,
                    id,
                    Some(packet::TLV),
                    &[0x80, 0x03, 0x00, 0x02, 0x00, 0x01],
                );
                if let Err(e) = tunnel.write_plain(&tlv) {
                    return reject(peer_id, &e);
                }
                *phase2 = Phase2::PeapTlvSent;
                let frag = tunnel.next_fragment(0);
                self.challenge(s, id, typ, &frag)
            }
            (Method::Peap, Phase2::PeapTlvSent) => {
                // Response TLV: [2, id, len, 33, 0x80, 0x03, 0x00, 0x02, result(2)]
                let ok = packet::parse(&plain).is_some_and(|t| {
                    t.typ == Some(packet::TLV) && t.data.len() >= 6 && t.data[4..6] == [0x00, 0x01]
                });
                if ok {
                    self.accept_tls(*s, peer_id)
                } else {
                    reject(peer_id, "PEAP result TLV was not success")
                }
            }
            (Method::Ttls, Phase2::TtlsSuccessSent) => self.accept_tls(*s, peer_id),
            (Method::Peap, Phase2::TtlsSuccessSent) => reject(peer_id, "unexpected PEAP state"),
            (Method::Ttls, _) => {
                if plain.is_empty() {
                    return reject(peer_id, "no TTLS phase 2 data");
                }
                let avps = parse_diameter(&plain);
                let get = |code: u32, vendor: Option<u32>| {
                    avps.iter()
                        .find(|a| a.0 == code && a.1 == vendor)
                        .map(|a| a.2.clone())
                };
                let Some(user) = get(1, None) else {
                    return reject(peer_id, "TTLS: no User-Name");
                };
                let identity = String::from_utf8_lossy(&user).into_owned();
                *inner_identity = Some(identity.clone());
                if let Some(mut pw) = get(2, None) {
                    while pw.last() == Some(&0) {
                        pw.pop();
                    }
                    return Step::Inner(
                        Pending {
                            session: s,
                            request_id: peer_id,
                        },
                        InnerRequest::Pap {
                            identity,
                            password: pw,
                        },
                    );
                }
                if let (Some(chal), Some(resp)) = (get(11, Some(311)), get(25, Some(311))) {
                    // The challenge must be the one both sides derive from the tunnel.
                    let expected = match tunnel.export(b"ttls challenge", 17) {
                        Ok(e) => e,
                        Err(e) => return reject(peer_id, &e),
                    };
                    if chal.len() != 16
                        || resp.len() != 50
                        || chal[..] != expected[..16]
                        || resp[0] != expected[16]
                    {
                        return reject(peer_id, "TTLS: MSCHAPv2 challenge mismatch");
                    }
                    let mut auth_challenge = [0u8; 16];
                    auth_challenge.copy_from_slice(&chal);
                    let mut peer_challenge = [0u8; 16];
                    peer_challenge.copy_from_slice(&resp[2..18]);
                    let mut nt_response = [0u8; 24];
                    nt_response.copy_from_slice(&resp[26..50]);
                    *phase2 = Phase2::PeapMschap {
                        identity: identity.clone(),
                        auth_challenge,
                        ms_id: resp[0],
                    };
                    return Step::Inner(
                        Pending {
                            session: s,
                            request_id: peer_id,
                        },
                        InnerRequest::Mschapv2 {
                            identity,
                            auth_challenge,
                            peer_challenge,
                            nt_response,
                            ident: resp[0],
                        },
                    );
                }
                reject(
                    peer_id,
                    "TTLS: unsupported inner method (PAP and MSCHAPv2 are supported)",
                )
            }
            (Method::Md5, _) => reject(peer_id, "not a TLS method"),
        }
    }

    fn accept_tls(&self, s: Session, peer_id: u8) -> Step {
        let Stage::Tls {
            method,
            tunnel,
            inner_reply,
            inner_identity,
            ..
        } = s.stage
        else {
            return reject(peer_id, "no tunnel");
        };
        let label: &[u8] = if method == Method::Ttls {
            b"ttls keying material"
        } else {
            b"client EAP encryption"
        };
        let msk = match tunnel.export(label, 64) {
            Ok(m) => m,
            Err(e) => return reject(peer_id, &e),
        };
        Step::Accept {
            eap: packet::build(packet::SUCCESS, peer_id, None, &[]),
            method,
            identity: inner_identity.unwrap_or(s.identity),
            msk: Some(msk),
            inner_reply,
        }
    }
}

fn reject(peer_id: u8, reason: &str) -> Step {
    Step::Reject {
        eap: packet::build(packet::FAILURE, peer_id, None, &[]),
        reason: reason.to_string(),
    }
}

/// An EAP-MSCHAPv2 packet without EAP header: type, op-code, id, MS-Length, data.
fn mschap_packet(op: u8, ms_id: u8, data: &[u8]) -> Vec<u8> {
    let ms_len = (4 + data.len()) as u16;
    let mut v = vec![packet::MSCHAPV2, op, ms_id];
    v.extend_from_slice(&ms_len.to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// One Diameter AVP (RFC 6733 format, as TTLS uses it), padded to 4 bytes.
fn diameter_avp(code: u32, vendor: Option<u32>, data: &[u8]) -> Vec<u8> {
    let hdr = if vendor.is_some() { 12 } else { 8 };
    let len = hdr + data.len();
    let mut v = Vec::with_capacity(len + 3);
    v.extend_from_slice(&code.to_be_bytes());
    v.push(if vendor.is_some() { 0xC0 } else { 0x40 });
    v.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    if let Some(vid) = vendor {
        v.extend_from_slice(&vid.to_be_bytes());
    }
    v.extend_from_slice(data);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// (code, vendor, data) of every AVP.
fn parse_diameter(mut b: &[u8]) -> Vec<(u32, Option<u32>, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 8 {
        let code = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let flags = b[4];
        let len = u32::from_be_bytes([0, b[5], b[6], b[7]]) as usize;
        let hdr = if flags & 0x80 != 0 { 12 } else { 8 };
        if len < hdr || len > b.len() {
            break;
        }
        let vendor = (flags & 0x80 != 0).then(|| u32::from_be_bytes([b[8], b[9], b[10], b[11]]));
        out.push((code, vendor, b[hdr..len].to_vec()));
        let padded = len.div_ceil(4) * 4;
        b = &b[padded.min(b.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(methods: &[Method]) -> EapServer {
        EapServer::new(&EapConfig {
            methods: methods.to_vec(),
            cert_file: None,
            key_file: None,
            ca_file: None,
            crl_files: Vec::new(),
            fragment_size: 1024,
        })
        .unwrap()
    }

    #[test]
    fn md5_round_trip() {
        let s = server(&[Method::Md5]);
        let identity = packet::build(packet::RESPONSE, 1, Some(packet::IDENTITY), b"alice");
        let Step::Challenge { eap, state } = s.process(None, &identity, None) else {
            panic!()
        };
        let req = packet::parse(&eap).unwrap();
        assert_eq!((req.typ, req.id), (Some(packet::MD5), 2));
        let challenge = &req.data[1..17];
        let answer = |pw: &[u8]| {
            let mut input = vec![req.id];
            input.extend_from_slice(pw);
            input.extend_from_slice(challenge);
            let mut d = vec![16u8];
            d.extend_from_slice(&xradius_proto::crypto::md5(&[&input]));
            packet::build(packet::RESPONSE, req.id, Some(packet::MD5), &d)
        };
        let good = s.process(Some(&state), &answer(b"secret"), Some(b"secret"));
        assert!(
            matches!(
                good,
                Step::Accept {
                    method: Method::Md5,
                    ..
                }
            ),
            "{good:?}"
        );
        // A used State is gone.
        assert!(matches!(
            s.process(Some(&state), &answer(b"secret"), Some(b"secret")),
            Step::Reject { .. }
        ));
    }

    #[test]
    fn md5_wrong_password_and_nak() {
        let s = server(&[Method::Md5]);
        let identity = packet::build(packet::RESPONSE, 1, Some(packet::IDENTITY), b"alice");
        let Step::Challenge { eap, state } = s.process(None, &identity, None) else {
            panic!()
        };
        let req = packet::parse(&eap).unwrap();
        let mut d = vec![16u8];
        d.extend_from_slice(&[0u8; 16]);
        let resp = packet::build(packet::RESPONSE, req.id, Some(packet::MD5), &d);
        assert!(matches!(
            s.process(Some(&state), &resp, Some(b"x")),
            Step::Reject { .. }
        ));
        let Step::Challenge { state, .. } = s.process(None, &identity, None) else {
            panic!()
        };
        let nak = packet::build(packet::RESPONSE, 2, Some(packet::NAK), &[packet::PEAP]);
        assert!(
            matches!(s.process(Some(&state), &nak, None), Step::Reject { .. }),
            "PEAP not offered"
        );
    }

    #[test]
    fn diameter_roundtrip() {
        let mut b = diameter_avp(1, None, b"bob");
        b.extend(diameter_avp(25, Some(311), &[7; 50]));
        let a = parse_diameter(&b);
        assert_eq!(a[0], (1, None, b"bob".to_vec()));
        assert_eq!(a[1], (25, Some(311), vec![7; 50]));
    }
}
