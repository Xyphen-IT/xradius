//! radbench: closed-loop RADIUS load generator. Keeps a fixed number of requests in
//! flight over several UDP sockets and reports throughput and latency percentiles.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Parser, ValueEnum};
use tokio::net::UdpSocket;
use xradius_proto::{Avp, Code, CryptoCtx, Dictionary, Packet, Value, encode_attributes, sign};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Kind {
    /// MAC authentication bypass: User-Name = User-Password = MAC.
    Mab,
    /// PAP with --user / --password.
    Pap,
    /// Accounting Start with a unique Acct-Session-Id per request.
    Acct,
}

#[derive(Debug, Parser)]
#[command(about = "RADIUS load generator")]
struct Args {
    /// Server address, e.g. 127.0.0.1:1812.
    #[arg(long)]
    server: SocketAddr,
    #[arg(long)]
    secret: String,
    #[arg(long, value_enum, default_value = "mab")]
    kind: Kind,
    /// Requests in flight in total.
    #[arg(long, default_value_t = 256)]
    concurrency: usize,
    /// UDP sockets (source ports); each carries at most 255 requests in flight.
    #[arg(long, default_value_t = 8)]
    sockets: usize,
    /// Measured seconds, after the warm-up.
    #[arg(long, default_value_t = 10)]
    duration: u64,
    #[arg(long, default_value_t = 2)]
    warmup: u64,
    /// Distinct MACs (or users with --kind pap: user-0 .. user-N-1 when > 1).
    #[arg(long, default_value_t = 1)]
    keys: u64,
    #[arg(long, default_value = "aa:bb:cc:00:00:00")]
    mac_base: String,
    #[arg(long, default_value = "user")]
    user: String,
    #[arg(long, default_value = "password")]
    password: String,
    /// Leave out Message-Authenticator in Access-Requests.
    #[arg(long)]
    no_message_authenticator: bool,
    /// Seconds before a request counts as lost.
    #[arg(long, default_value_t = 2)]
    timeout: u64,
}

struct Builder {
    dict: Dictionary,
    args: Args,
    base: u64,
}

impl Builder {
    fn avp(&self, name: &str, v: &str) -> anyhow::Result<Avp> {
        let d = self
            .dict
            .attr(name)
            .with_context(|| format!("no attribute {name}"))?;
        Ok(Avp::new(d.id, Value::parse(&self.dict, d, v)?))
    }

    fn build(&self, id: u8, seq: u64) -> anyhow::Result<(Vec<u8>, Code)> {
        let a = &self.args;
        let key = seq % a.keys.max(1);
        let (code, avps) = match a.kind {
            Kind::Mab => {
                let m = (self.base + key).to_be_bytes();
                let bare: String = m[2..].iter().map(|b| format!("{b:02x}")).collect();
                let dash: Vec<String> = m[2..].iter().map(|b| format!("{b:02X}")).collect();
                (
                    Code::ACCESS_REQUEST,
                    vec![
                        self.avp("User-Name", &bare)?,
                        self.avp("User-Password", &bare)?,
                        self.avp("Calling-Station-Id", &dash.join("-"))?,
                        self.avp("Service-Type", "Call-Check")?,
                        self.avp("NAS-Port-Id", &format!("ge-0/0/{}", key % 48))?,
                    ],
                )
            }
            Kind::Pap => {
                let user = if a.keys > 1 {
                    format!("{}-{key}", a.user)
                } else {
                    a.user.clone()
                };
                (
                    Code::ACCESS_REQUEST,
                    vec![
                        self.avp("User-Name", &user)?,
                        self.avp("User-Password", &a.password)?,
                    ],
                )
            }
            Kind::Acct => (
                Code::ACCOUNTING_REQUEST,
                vec![
                    self.avp("Acct-Status-Type", "Start")?,
                    self.avp("User-Name", &format!("{}-{key}", a.user))?,
                    self.avp("Acct-Session-Id", &format!("bench-{seq}"))?,
                    self.avp("NAS-IP-Address", "192.0.2.1")?,
                    self.avp("NAS-Port-Id", &format!("ge-0/0/{}", key % 48))?,
                ],
            ),
        };
        let auth: [u8; 16] = rand::random();
        let ctx = CryptoCtx {
            secret: a.secret.as_bytes(),
            authenticator: &auth,
        };
        let mut p = Packet::new(code, id, auth);
        p.attributes =
            encode_attributes(&self.dict, &avps, Some(ctx), &mut rand::random::<[u8; 2]>)?;
        let ma = code == Code::ACCESS_REQUEST && !a.no_message_authenticator;
        Ok((sign::encode_request(&p, a.secret.as_bytes(), ma)?, code))
    }
}

#[derive(Default)]
struct Tally {
    sent: u64,
    accept: u64,
    reject: u64,
    acct: u64,
    other: u64,
    lost: u64,
    latencies_us: Vec<u32>,
}

impl Tally {
    fn merge(&mut self, o: Tally) {
        self.sent += o.sent;
        self.accept += o.accept;
        self.reject += o.reject;
        self.acct += o.acct;
        self.other += o.other;
        self.lost += o.lost;
        self.latencies_us.extend(o.latencies_us);
    }
}

async fn run_socket(
    b: Arc<Builder>,
    window: usize,
    start_seq: u64,
    stride: u64,
    measure_from: Instant,
    stop: Arc<AtomicBool>,
) -> anyhow::Result<Tally> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(b.args.server).await?;
    let timeout = Duration::from_secs(b.args.timeout);
    let mut slots: Vec<Option<Instant>> = vec![None; 256];
    let mut free: Vec<u8> = (0..=254u8).rev().collect();
    let mut seq = start_seq;
    let mut t = Tally::default();
    let mut buf = vec![0u8; 4096];
    let mut inflight = 0usize;
    loop {
        let running = !stop.load(Ordering::Relaxed);
        while running && inflight < window {
            let Some(id) = free.pop() else { break };
            let (wire, _) = b.build(id, seq)?;
            seq += stride;
            sock.send(&wire).await?;
            slots[usize::from(id)] = Some(Instant::now());
            inflight += 1;
            if Instant::now() >= measure_from {
                t.sent += 1;
            }
        }
        if inflight == 0 {
            return Ok(t);
        }
        match tokio::time::timeout(Duration::from_millis(100), sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n >= 20 => {
                let id = usize::from(buf[1]);
                if let Some(sent) = slots[id].take() {
                    inflight -= 1;
                    free.push(buf[1]);
                    if sent >= measure_from {
                        t.latencies_us
                            .push(sent.elapsed().as_micros().min(u128::from(u32::MAX)) as u32);
                        match Code(buf[0]) {
                            Code::ACCESS_ACCEPT => t.accept += 1,
                            Code::ACCESS_REJECT => t.reject += 1,
                            Code::ACCOUNTING_RESPONSE => t.acct += 1,
                            _ => t.other += 1,
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(_) => {}
        }
        let now = Instant::now();
        for (id, s) in slots.iter_mut().enumerate() {
            if let Some(sent) = *s
                && now.duration_since(sent) > timeout
            {
                *s = None;
                inflight -= 1;
                free.push(id as u8);
                if sent >= measure_from {
                    t.lost += 1;
                }
            }
        }
    }
}

fn pct(sorted: &[u32], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    f64::from(sorted[i.min(sorted.len() - 1)]) / 1000.0
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let base = {
        let m = xradius_proto::attr::parse_mac(&args.mac_base).context("--mac-base")?;
        let mut b = [0u8; 8];
        b[2..].copy_from_slice(&m);
        u64::from_be_bytes(b)
    };
    let sockets = args.sockets.max(1);
    let window = args.concurrency.div_ceil(sockets).clamp(1, 255);
    let (duration, warmup) = (args.duration, args.warmup);
    let b = Arc::new(Builder {
        dict: Dictionary::embedded()?,
        args,
        base,
    });
    let measure_from = Instant::now() + Duration::from_secs(warmup);
    let stop = Arc::new(AtomicBool::new(false));
    let tasks: Vec<_> = (0..sockets)
        .map(|i| {
            tokio::spawn(run_socket(
                b.clone(),
                window,
                i as u64,
                sockets as u64,
                measure_from,
                stop.clone(),
            ))
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(warmup + duration)).await;
    stop.store(true, Ordering::Relaxed);
    let mut t = Tally::default();
    for task in tasks {
        t.merge(task.await??);
    }
    t.latencies_us.sort_unstable();
    let answered = t.latencies_us.len() as f64;
    println!(
        "kind={:?} concurrency={} sockets={} keys={} duration={}s",
        b.args.kind,
        window * sockets,
        sockets,
        b.args.keys,
        duration
    );
    println!(
        "answered={} ({:.0}/s) accept={} reject={} acct={} other={} lost={}",
        answered as u64,
        answered / duration as f64,
        t.accept,
        t.reject,
        t.acct,
        t.other,
        t.lost
    );
    println!(
        "latency ms: p50={:.2} p90={:.2} p99={:.2} p99.9={:.2} max={:.2}",
        pct(&t.latencies_us, 0.50),
        pct(&t.latencies_us, 0.90),
        pct(&t.latencies_us, 0.99),
        pct(&t.latencies_us, 0.999),
        pct(&t.latencies_us, 1.0)
    );
    Ok(())
}
