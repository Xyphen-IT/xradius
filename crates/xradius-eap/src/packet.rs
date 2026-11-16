//! EAP packets (RFC 3748).

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

pub const IDENTITY: u8 = 1;
pub const NAK: u8 = 3;
pub const MD5: u8 = 4;
pub const TLS: u8 = 13;
pub const TTLS: u8 = 21;
pub const PEAP: u8 = 25;
pub const MSCHAPV2: u8 = 26;
pub const TLV: u8 = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eap<'a> {
    pub code: u8,
    pub id: u8,
    /// Absent for Success and Failure.
    pub typ: Option<u8>,
    pub data: &'a [u8],
}

pub fn parse(b: &[u8]) -> Option<Eap<'_>> {
    if b.len() < 4 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([b[2], b[3]]));
    if len < 4 || len > b.len() {
        return None;
    }
    let b = &b[..len];
    let (typ, data) = match (b[0], len) {
        (SUCCESS | FAILURE, _) => (None, &b[4..]),
        (_, 4) => return None,
        _ => (Some(b[4]), &b[5..]),
    };
    Some(Eap {
        code: b[0],
        id: b[1],
        typ,
        data,
    })
}

pub fn build(code: u8, id: u8, typ: Option<u8>, data: &[u8]) -> Vec<u8> {
    let len = 4 + usize::from(typ.is_some()) + data.len();
    let mut v = Vec::with_capacity(len);
    v.push(code);
    v.push(id);
    v.extend_from_slice(&(len as u16).to_be_bytes());
    if let Some(t) = typ {
        v.push(t);
    }
    v.extend_from_slice(data);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let b = build(REQUEST, 7, Some(MD5), &[1, 2, 3]);
        assert_eq!(b, [1, 7, 0, 8, 4, 1, 2, 3]);
        let p = parse(&b).unwrap();
        assert_eq!(
            (p.code, p.id, p.typ, p.data),
            (REQUEST, 7, Some(MD5), &[1u8, 2, 3][..])
        );
        assert_eq!(parse(&build(SUCCESS, 3, None, &[])).unwrap().typ, None);
        assert!(parse(&[1, 1, 0, 9, 1]).is_none(), "length beyond buffer");
    }
}
