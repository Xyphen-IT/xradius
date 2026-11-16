//! TLS inside EAP (RFC 5216 framing, shared by EAP-TLS, PEAP and TTLS): reassembly of
//! the peer's fragments, fragmentation of ours, and the rustls connection.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::{ServerConfig, ServerConnection};

const FLAG_LENGTH: u8 = 0x80;
const FLAG_MORE: u8 = 0x40;
pub const FLAG_START: u8 = 0x20;
/// Low bits carry the PEAP/TTLS version.
const VERSION_MASK: u8 = 0x07;

/// Refuse a peer that announces or sends more than this in one TLS message.
const MAX_MESSAGE: usize = 64 * 1024;

pub(crate) struct Tunnel {
    pub conn: ServerConnection,
    out: Vec<u8>,
    out_pos: usize,
    inbuf: Vec<u8>,
    fragment: usize,
}

pub(crate) enum Flow {
    /// Send this type-data (flags, optional length, payload).
    Send(Vec<u8>),
    /// The peer acknowledged our last fragment and nothing is pending.
    Idle,
    /// A complete peer message went into TLS; inspect the connection.
    Received,
}

impl Tunnel {
    pub fn new(cfg: Arc<ServerConfig>, fragment: usize) -> Result<Self, String> {
        Ok(Self {
            conn: ServerConnection::new(cfg).map_err(|e| e.to_string())?,
            out: Vec::new(),
            out_pos: 0,
            inbuf: Vec::new(),
            fragment: fragment.max(64),
        })
    }

    /// Handles the type-data of one EAP-Response of a TLS-based method.
    pub fn on_response(&mut self, data: &[u8], version: u8) -> Result<Flow, String> {
        let (&flags, mut rest) = data.split_first().ok_or("empty TLS response")?;
        if flags & FLAG_LENGTH != 0 {
            if rest.len() < 4 {
                return Err("truncated TLS length".into());
            }
            let total = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if total > MAX_MESSAGE {
                return Err(format!("TLS message of {total} bytes refused"));
            }
            rest = &rest[4..];
        }
        if rest.is_empty() && flags & FLAG_MORE == 0 {
            // An acknowledgement of one of our fragments.
            return Ok(if self.out_pos < self.out.len() {
                Flow::Send(self.next_fragment(version))
            } else {
                Flow::Idle
            });
        }
        if self.inbuf.len() + rest.len() > MAX_MESSAGE {
            return Err("TLS message too large".into());
        }
        self.inbuf.extend_from_slice(rest);
        if flags & FLAG_MORE != 0 {
            return Ok(Flow::Send(vec![version & VERSION_MASK]));
        }
        let mut input = &self.inbuf[..];
        while !input.is_empty() {
            let n = self.conn.read_tls(&mut input).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            self.conn
                .process_new_packets()
                .map_err(|e| format!("TLS: {e}"))?;
        }
        self.inbuf.clear();
        self.flush()?;
        Ok(Flow::Received)
    }

    /// Moves everything rustls wants to send into the outgoing buffer.
    pub fn flush(&mut self) -> Result<(), String> {
        if self.out_pos >= self.out.len() {
            self.out.clear();
            self.out_pos = 0;
        }
        while self.conn.wants_write() {
            self.conn
                .write_tls(&mut self.out)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn has_output(&self) -> bool {
        self.out_pos < self.out.len()
    }

    /// The next fragment of our pending output as type-data.
    pub fn next_fragment(&mut self, version: u8) -> Vec<u8> {
        let total = self.out.len();
        let chunk = (total - self.out_pos).min(self.fragment);
        let first = self.out_pos == 0;
        let more = self.out_pos + chunk < total;
        let mut flags = version & VERSION_MASK;
        if first && more {
            flags |= FLAG_LENGTH;
        }
        if more {
            flags |= FLAG_MORE;
        }
        let mut v = Vec::with_capacity(chunk + 5);
        v.push(flags);
        if flags & FLAG_LENGTH != 0 {
            v.extend_from_slice(&(total as u32).to_be_bytes());
        }
        v.extend_from_slice(&self.out[self.out_pos..self.out_pos + chunk]);
        self.out_pos += chunk;
        v
    }

    /// Plaintext the peer sent inside the tunnel.
    pub fn read_plain(&mut self) -> Vec<u8> {
        let mut v = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => v.extend_from_slice(&buf[..n]),
            }
        }
        v
    }

    /// Sends plaintext inside the tunnel.
    pub fn write_plain(&mut self, data: &[u8]) -> Result<(), String> {
        self.conn
            .writer()
            .write_all(data)
            .map_err(|e| e.to_string())?;
        self.flush()
    }

    pub fn export(&self, label: &[u8], len: usize) -> Result<Vec<u8>, String> {
        self.conn
            .export_keying_material(vec![0u8; len], label, None)
            .map_err(|e| e.to_string())
    }
}
