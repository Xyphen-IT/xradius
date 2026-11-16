//! Process-wide metrics registry (Prometheus text format) and the `/metrics` endpoint.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::stats::Stats;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
            Kind::Histogram => "histogram",
        }
    }
}

#[derive(Debug, Clone)]
enum Series {
    Value(f64),
    Histogram {
        buckets: Vec<u64>,
        sum: f64,
        count: u64,
    },
}

/// One metric family with its labelled series.
#[derive(Debug)]
pub struct Metric {
    pub name: String,
    pub help: String,
    pub kind: Kind,
    pub labels: Vec<String>,
    pub buckets: Vec<f64>,
    series: Mutex<BTreeMap<Vec<String>, Series>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Metric {
    fn check(&self, values: &[String]) -> Result<(), String> {
        if values.len() == self.labels.len() {
            Ok(())
        } else {
            Err(format!("{}: expected labels {:?}", self.name, self.labels))
        }
    }

    /// Adds `v` (counters and gauges).
    pub fn add(&self, values: Vec<String>, v: f64) -> Result<(), String> {
        self.check(&values)?;
        if self.kind == Kind::Counter && v < 0.0 {
            return Err(format!("{}: counters cannot decrease", self.name));
        }
        let mut s = lock(&self.series);
        if let Series::Value(x) = s.entry(values).or_insert(Series::Value(0.0)) {
            *x += v;
        }
        Ok(())
    }

    /// Sets a gauge.
    pub fn set(&self, values: Vec<String>, v: f64) -> Result<(), String> {
        self.check(&values)?;
        lock(&self.series).insert(values, Series::Value(v));
        Ok(())
    }

    pub fn observe(&self, values: Vec<String>, v: f64) -> Result<(), String> {
        self.check(&values)?;
        let n = self.buckets.len();
        let mut s = lock(&self.series);
        let entry = s.entry(values).or_insert_with(|| Series::Histogram {
            buckets: vec![0; n],
            sum: 0.0,
            count: 0,
        });
        if let Series::Histogram {
            buckets,
            sum,
            count,
        } = entry
        {
            for (b, le) in buckets.iter_mut().zip(&self.buckets) {
                if v <= *le {
                    *b += 1;
                }
            }
            *sum += v;
            *count += 1;
        }
        Ok(())
    }
}

pub const DEFAULT_BUCKETS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

/// The process-wide registry.
#[derive(Debug, Default)]
pub struct Registry {
    metrics: Mutex<BTreeMap<String, Arc<Metric>>>,
}

pub fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::default)
}

fn valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Registry {
    /// Registers a metric, or returns the existing one if it has the same shape
    /// (every worker registers the same metrics).
    pub fn register(
        &self,
        name: &str,
        help: &str,
        kind: Kind,
        labels: Vec<String>,
        buckets: Option<Vec<f64>>,
    ) -> Result<Arc<Metric>, String> {
        if !valid_name(name) {
            return Err(format!("invalid metric name {name:?}"));
        }
        if name.starts_with("xradius_") {
            return Err(format!(
                "{name}: the xradius_ prefix is reserved for server metrics"
            ));
        }
        if let Some(l) = labels.iter().find(|l| !valid_name(l)) {
            return Err(format!("{name}: invalid label name {l:?}"));
        }
        let buckets = match kind {
            Kind::Histogram => {
                let mut b = buckets.unwrap_or_else(|| DEFAULT_BUCKETS.to_vec());
                b.sort_by(f64::total_cmp);
                b.dedup();
                b
            }
            _ => Vec::new(),
        };
        let mut m = lock(&self.metrics);
        if let Some(existing) = m.get(name) {
            if existing.kind == kind && existing.labels == labels && existing.buckets == buckets {
                return Ok(existing.clone());
            }
            return Err(format!(
                "metric {name} is already registered with another type or labels"
            ));
        }
        let metric = Arc::new(Metric {
            name: name.to_string(),
            help: help.to_string(),
            kind,
            labels,
            buckets,
            series: Mutex::new(BTreeMap::new()),
        });
        m.insert(name.to_string(), metric.clone());
        Ok(metric)
    }

    /// Prometheus text exposition of all registered metrics.
    pub fn render(&self, out: &mut String) {
        for m in lock(&self.metrics).values() {
            let _ = writeln!(out, "# HELP {} {}", m.name, escape_help(&m.help));
            let _ = writeln!(out, "# TYPE {} {}", m.name, m.kind.name());
            for (values, series) in lock(&m.series).iter() {
                let labels = label_text(&m.labels, values, None);
                match series {
                    Series::Value(v) => {
                        let _ = writeln!(out, "{}{} {}", m.name, labels, num(*v));
                    }
                    Series::Histogram {
                        buckets,
                        sum,
                        count,
                    } => {
                        for (le, n) in m.buckets.iter().zip(buckets) {
                            let l = label_text(&m.labels, values, Some(&num(*le)));
                            let _ = writeln!(out, "{}_bucket{} {}", m.name, l, n);
                        }
                        let l = label_text(&m.labels, values, Some("+Inf"));
                        let _ = writeln!(out, "{}_bucket{} {}", m.name, l, count);
                        let _ = writeln!(out, "{}_sum{} {}", m.name, labels, num(*sum));
                        let _ = writeln!(out, "{}_count{} {}", m.name, labels, count);
                    }
                }
            }
        }
    }
}

fn num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        v.to_string()
    }
}

fn escape_help(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n")
}

fn label_text(names: &[String], values: &[String], le: Option<&str>) -> String {
    let mut parts: Vec<String> = names
        .iter()
        .zip(values)
        .map(|(n, v)| {
            format!(
                "{n}=\"{}\"",
                v.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        })
        .collect();
    if let Some(le) = le {
        parts.push(format!("le=\"{le}\""));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", parts.join(","))
    }
}

/// Full exposition: server counters followed by registered metrics.
pub fn render(stats: &Stats) -> String {
    let mut out = String::new();
    for (name, v) in stats.snapshot().fields() {
        let _ = writeln!(out, "# TYPE xradius_{name}_total counter");
        let _ = writeln!(out, "xradius_{name}_total {v}");
    }
    registry().render(&mut out);
    out
}

/// Serves `GET /metrics` until the task is dropped.
pub async fn serve(addr: SocketAddr, stats: Arc<Stats>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "metrics endpoint listening");
    loop {
        let (mut sock, _) = listener.accept().await?;
        let stats = stats.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n =
                match tokio::time::timeout(std::time::Duration::from_secs(5), sock.read(&mut buf))
                    .await
                {
                    Ok(Ok(n)) => n,
                    _ => return,
                };
            let req = String::from_utf8_lossy(&buf[..n]);
            let ok = req.starts_with("GET /metrics ") || req.starts_with("GET / ");
            let (status, body) = if ok {
                ("200 OK", render(&stats))
            } else {
                ("404 Not Found", "not found\n".to_string())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}
