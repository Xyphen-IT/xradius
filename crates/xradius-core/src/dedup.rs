//! Per-worker duplicate detection (RFC 5080 §2.2.2). Workers are chosen by source
//! address, so retransmits of a request always reach the same table.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DedupKey {
    pub src: SocketAddr,
    pub identifier: u8,
    pub authenticator: [u8; 16],
}

#[derive(Debug)]
enum Entry {
    InProgress(Instant),
    Done { reply: Option<Vec<u8>>, at: Instant },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    New,
    InProgress,
    /// Completed earlier; resend this reply (`None` if the request was dropped).
    Done(Option<Vec<u8>>),
}

#[derive(Debug)]
pub struct DedupTable {
    entries: HashMap<DedupKey, Entry>,
    ttl: Duration,
    last_purge: Instant,
}

impl DedupTable {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            last_purge: Instant::now(),
        }
    }

    /// Looks up `key`; a new key is marked in progress.
    pub fn check(&mut self, key: DedupKey, now: Instant) -> Seen {
        self.purge(now);
        match self.entries.get(&key) {
            Some(Entry::InProgress(_)) => Seen::InProgress,
            Some(Entry::Done { reply, .. }) => Seen::Done(reply.clone()),
            None => {
                self.entries.insert(key, Entry::InProgress(now));
                Seen::New
            }
        }
    }

    pub fn complete(&mut self, key: DedupKey, reply: Option<Vec<u8>>, now: Instant) {
        self.entries.insert(key, Entry::Done { reply, at: now });
    }

    fn purge(&mut self, now: Instant) {
        if now.duration_since(self.last_purge) < Duration::from_secs(1) {
            return;
        }
        self.last_purge = now;
        let ttl = self.ttl;
        self.entries.retain(|_, e| {
            let at = match e {
                Entry::InProgress(at) | Entry::Done { at, .. } => *at,
            };
            now.duration_since(at) < ttl
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let mut t = DedupTable::new(Duration::from_secs(30));
        let k = DedupKey {
            src: "10.0.0.1:1000".parse().unwrap(),
            identifier: 1,
            authenticator: [0; 16],
        };
        let now = Instant::now();
        assert_eq!(t.check(k, now), Seen::New);
        assert_eq!(t.check(k, now), Seen::InProgress);
        t.complete(k, Some(vec![1, 2]), now);
        assert_eq!(t.check(k, now), Seen::Done(Some(vec![1, 2])));
        let later = now + Duration::from_secs(31);
        assert_eq!(t.check(k, later), Seen::New);
    }
}
