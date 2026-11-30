use crate::code::Code;
use crate::error::{DecodeError, EncodeError};

pub const HEADER_LEN: usize = 20;
pub const MAX_PACKET_LEN: usize = 4096;
pub const MAX_ATTR_VALUE_LEN: usize = 253;

/// Top-level attribute as it appears on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAttribute {
    pub typ: u8,
    pub value: Vec<u8>,
}

impl RawAttribute {
    pub fn new(typ: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            typ,
            value: value.into(),
        }
    }
}

/// A RADIUS packet with undecoded attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: Code,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<RawAttribute>,
}

impl Packet {
    pub fn new(code: Code, identifier: u8, authenticator: [u8; 16]) -> Self {
        Self {
            code,
            identifier,
            authenticator,
            attributes: Vec::new(),
        }
    }

    /// Parses a datagram. Bytes beyond the header length are ignored (RFC 2865 §3).
    pub fn decode(datagram: &[u8]) -> Result<Self, DecodeError> {
        let (header, _) = split_header(datagram)?;
        let len = header_len(datagram)?;
        let (code, identifier) = (header[0], header[1]);
        let mut authenticator = [0u8; 16];
        authenticator.copy_from_slice(&header[4..HEADER_LEN]);

        let body = datagram
            .get(HEADER_LEN..len)
            .ok_or(DecodeError::BadLength {
                header: len,
                datagram: datagram.len(),
            })?;
        let mut attributes = Vec::new();
        let mut off = 0usize;
        while off < body.len() {
            let typ = *body.get(off).ok_or(DecodeError::BadAttribute(off))?;
            let alen = *body
                .get(off + 1)
                .ok_or(DecodeError::BadAttribute(HEADER_LEN + off))?
                as usize;
            if alen < 2 {
                return Err(DecodeError::BadAttribute(HEADER_LEN + off));
            }
            let value = body
                .get(off + 2..off + alen)
                .ok_or(DecodeError::BadAttribute(HEADER_LEN + off))?;
            attributes.push(RawAttribute::new(typ, value));
            off += alen;
        }

        Ok(Self {
            code: Code(code),
            identifier,
            authenticator,
            attributes,
        })
    }

    /// Serialises the packet as-is, with the current authenticator.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut buf = Vec::with_capacity(HEADER_LEN + self.attributes.len() * 8);
        buf.push(self.code.0);
        buf.push(self.identifier);
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&self.authenticator);
        for a in &self.attributes {
            if a.value.len() > MAX_ATTR_VALUE_LEN {
                return Err(EncodeError::ValueTooLong {
                    name: format!("Attr-{}", a.typ),
                    len: a.value.len(),
                });
            }
            buf.push(a.typ);
            buf.push((a.value.len() + 2) as u8);
            buf.extend_from_slice(&a.value);
        }
        if buf.len() > MAX_PACKET_LEN {
            return Err(EncodeError::PacketTooLarge(buf.len()));
        }
        let len = (buf.len() as u16).to_be_bytes();
        buf[2] = len[0];
        buf[3] = len[1];
        Ok(buf)
    }

    pub fn find(&self, typ: u8) -> Option<&RawAttribute> {
        self.attributes.iter().find(|a| a.typ == typ)
    }

    pub fn find_all(&self, typ: u8) -> impl Iterator<Item = &RawAttribute> {
        self.attributes.iter().filter(move |a| a.typ == typ)
    }
}

fn split_header(datagram: &[u8]) -> Result<(&[u8], &[u8]), DecodeError> {
    if datagram.len() < HEADER_LEN {
        return Err(DecodeError::TooShort(datagram.len()));
    }
    Ok(datagram.split_at(HEADER_LEN))
}

/// Validated length from the header: 20..=4096 and not beyond the datagram.
pub fn header_len(datagram: &[u8]) -> Result<usize, DecodeError> {
    let (header, _) = split_header(datagram)?;
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if !(HEADER_LEN..=MAX_PACKET_LEN).contains(&len) || len > datagram.len() {
        return Err(DecodeError::BadLength {
            header: len,
            datagram: datagram.len(),
        });
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut p = Packet::new(Code::ACCESS_REQUEST, 7, [1; 16]);
        p.attributes.push(RawAttribute::new(1, b"bob".to_vec()));
        p.attributes.push(RawAttribute::new(80, vec![0; 16]));
        let wire = p.encode().unwrap();
        assert_eq!(wire.len(), 20 + 5 + 18);
        assert_eq!(Packet::decode(&wire).unwrap(), p);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Packet::decode(&[1; 19]), Err(DecodeError::TooShort(19)));
        let mut wire = Packet::new(Code::ACCESS_REQUEST, 1, [0; 16])
            .encode()
            .unwrap();
        wire[3] = 21;
        assert!(Packet::decode(&wire).is_err());
        wire.extend_from_slice(&[1, 1]);
        wire[3] = 22;
        assert_eq!(Packet::decode(&wire), Err(DecodeError::BadAttribute(20)));
    }

    #[test]
    fn ignores_trailing_bytes() {
        let mut wire = Packet::new(Code::ACCESS_REQUEST, 1, [0; 16])
            .encode()
            .unwrap();
        wire.extend_from_slice(&[9, 9, 9]);
        assert!(Packet::decode(&wire).unwrap().attributes.is_empty());
    }

    #[test]
    fn never_panics_on_random_input() {
        use rand::{RngExt, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        for _ in 0..20_000 {
            let n = rng.random_range(0..64);
            let mut buf: Vec<u8> = (0..n).map(|_| rng.random()).collect();
            if buf.len() >= 4 {
                buf[2] = 0;
                buf[3] = (n as u8).max(20);
            }
            let _ = Packet::decode(&buf);
        }
    }
}
