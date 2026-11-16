//! Typed attributes: dictionary-driven decoding and encoding of values, tags, VSAs,
//! concatenation and attribute encryption.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::crypto::{salted, user_password};
use crate::dict::{AttrDef, AttrId, DataType, Dictionary, Encrypt, VendorDef};
use crate::error::EncodeError;
use crate::packet::{MAX_ATTR_VALUE_LEN, RawAttribute};

pub const ATTR_VENDOR_SPECIFIC: u8 = 26;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `string` and `octets`. RADIUS strings are not guaranteed to be UTF-8.
    Bytes(Vec<u8>),
    Integer(u32),
    Integer64(u64),
    Signed(i32),
    Byte(u8),
    Short(u16),
    Date(u32),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Ipv4Prefix(Ipv4Addr, u8),
    Ipv6Prefix(Ipv6Addr, u8),
    IfId([u8; 8]),
    Ether([u8; 6]),
}

impl Value {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_u64(&self) -> Option<u64> {
        Some(match *self {
            Value::Integer(v) | Value::Date(v) => v.into(),
            Value::Integer64(v) => v,
            Value::Byte(v) => v.into(),
            Value::Short(v) => v.into(),
            Value::Signed(v) => u64::try_from(v).ok()?,
            _ => return None,
        })
    }

    /// Parses text into a value of `def`'s type, accepting enumerated names.
    pub fn parse(dict: &Dictionary, def: &AttrDef, s: &str) -> Result<Value, EncodeError> {
        let bad = |reason: &str| EncodeError::InvalidValue {
            name: def.name.clone(),
            reason: format!("{reason}: {s:?}"),
        };
        let num = || -> Result<u64, EncodeError> {
            if let Some(n) = dict.value_num(def.id, s) {
                return Ok(n);
            }
            s.parse::<u64>()
                .map_err(|_| bad("not a number or known value"))
        };
        Ok(match def.typ {
            DataType::String => Value::Bytes(s.as_bytes().to_vec()),
            DataType::Octets => match s.strip_prefix("0x") {
                Some(h) => Value::Bytes(parse_hex(h).ok_or_else(|| bad("bad hex"))?),
                None => Value::Bytes(s.as_bytes().to_vec()),
            },
            DataType::Integer => {
                Value::Integer(u32::try_from(num()?).map_err(|_| bad("out of range"))?)
            }
            DataType::Integer64 => Value::Integer64(num()?),
            DataType::Byte => Value::Byte(u8::try_from(num()?).map_err(|_| bad("out of range"))?),
            DataType::Short => {
                Value::Short(u16::try_from(num()?).map_err(|_| bad("out of range"))?)
            }
            DataType::Signed => Value::Signed(s.parse().map_err(|_| bad("not a signed number"))?),
            DataType::Date => Value::Date(s.parse().map_err(|_| bad("not a unix timestamp"))?),
            DataType::IpAddr => Value::Ipv4(s.parse().map_err(|_| bad("not an IPv4 address"))?),
            DataType::Ipv6Addr => Value::Ipv6(s.parse().map_err(|_| bad("not an IPv6 address"))?),
            DataType::Ipv4Prefix => {
                let (a, l) = split_prefix(s).ok_or_else(|| bad("not a prefix"))?;
                Value::Ipv4Prefix(a.parse().map_err(|_| bad("bad address"))?, l)
            }
            DataType::Ipv6Prefix => {
                let (a, l) = split_prefix(s).ok_or_else(|| bad("not a prefix"))?;
                Value::Ipv6Prefix(a.parse().map_err(|_| bad("bad address"))?, l)
            }
            DataType::Ether => Value::Ether(parse_mac(s).ok_or_else(|| bad("not a MAC address"))?),
            DataType::IfId => {
                let b = parse_hex(&s.replace(':', "")).ok_or_else(|| bad("bad interface id"))?;
                Value::IfId(
                    b.try_into()
                        .map_err(|_| bad("interface id must be 8 bytes"))?,
                )
            }
        })
    }

    /// Text form; enumerated integers render as their name when `dict` knows it.
    pub fn display(&self, dict: &Dictionary, id: AttrId) -> String {
        if let Some(n) = self.as_u64() {
            if let Some(name) = dict.value_name(id, n) {
                return name.to_string();
            }
        }
        self.to_string()
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bytes(b) => match std::str::from_utf8(b) {
                Ok(s) if !s.chars().any(char::is_control) => f.write_str(s),
                _ => {
                    f.write_str("0x")?;
                    b.iter().try_for_each(|x| write!(f, "{x:02x}"))
                }
            },
            Value::Integer(v) | Value::Date(v) => write!(f, "{v}"),
            Value::Integer64(v) => write!(f, "{v}"),
            Value::Signed(v) => write!(f, "{v}"),
            Value::Byte(v) => write!(f, "{v}"),
            Value::Short(v) => write!(f, "{v}"),
            Value::Ipv4(a) => write!(f, "{a}"),
            Value::Ipv6(a) => write!(f, "{a}"),
            Value::Ipv4Prefix(a, l) => write!(f, "{a}/{l}"),
            Value::Ipv6Prefix(a, l) => write!(f, "{a}/{l}"),
            Value::IfId(b) => write!(
                f,
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
            ),
            Value::Ether(m) => write!(
                f,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ),
        }
    }
}

/// An attribute-value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avp {
    pub id: AttrId,
    /// RFC 2868 tag, 1..=31. `None` means untagged (tag 0).
    pub tag: Option<u8>,
    pub value: Value,
}

impl Avp {
    pub fn new(id: AttrId, value: Value) -> Self {
        Self {
            id,
            tag: None,
            value,
        }
    }

    pub fn tagged(id: AttrId, tag: u8, value: Value) -> Self {
        Self {
            id,
            tag: (tag != 0).then_some(tag),
            value,
        }
    }
}

/// Secret and authenticator used to hide or reveal encrypted attributes.
#[derive(Clone, Copy)]
pub struct CryptoCtx<'a> {
    pub secret: &'a [u8],
    /// The Request Authenticator of the request (also for its response).
    pub authenticator: &'a [u8; 16],
}

impl fmt::Debug for CryptoCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptoCtx { .. }")
    }
}

/// Decodes raw attributes. Values that do not match their dictionary type, and
/// unknown attributes, are kept as `Value::Bytes` so nothing is lost. Encrypted
/// attributes are revealed when `crypto` is given; otherwise they stay as ciphertext.
pub fn decode_attributes(
    dict: &Dictionary,
    raw: &[RawAttribute],
    crypto: Option<CryptoCtx<'_>>,
) -> Vec<Avp> {
    let mut flat: Vec<(AttrId, &[u8])> = Vec::with_capacity(raw.len());
    for a in raw {
        if a.typ == ATTR_VENDOR_SPECIFIC {
            if let Some(subs) = split_vsa(dict, &a.value) {
                flat.extend(subs);
                continue;
            }
        }
        flat.push((AttrId::std(a.typ.into()), &a.value));
    }

    let mut out: Vec<Avp> = Vec::with_capacity(flat.len());
    let mut i = 0;
    while i < flat.len() {
        let (id, bytes) = flat[i];
        let def = dict.attr_by_id(id);
        if def.is_some_and(|d| d.concat) {
            let mut joined = bytes.to_vec();
            while let Some((nid, nb)) = flat.get(i + 1).filter(|(nid, _)| *nid == id) {
                let _ = nid;
                joined.extend_from_slice(nb);
                i += 1;
            }
            out.push(Avp::new(id, Value::Bytes(joined)));
        } else {
            out.push(match def {
                Some(d) => decode_value(d, bytes, crypto),
                None => Avp::new(id, Value::Bytes(bytes.to_vec())),
            });
        }
        i += 1;
    }
    out
}

fn split_vsa<'a>(dict: &Dictionary, value: &'a [u8]) -> Option<Vec<(AttrId, &'a [u8])>> {
    let vid = u32::from_be_bytes(value.get(..4)?.try_into().ok()?);
    let vendor = dict.vendor_by_id(vid)?;
    let (tl, ll) = (vendor.type_len as usize, vendor.len_len as usize);
    let mut rest = value.get(4..)?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let code = read_be(rest.get(..tl)?)?;
        let (sub_len, hdr) = if ll == 0 {
            (rest.len(), tl)
        } else {
            (read_be(rest.get(tl..tl + ll)?)? as usize, tl + ll)
        };
        if sub_len < hdr {
            return None;
        }
        out.push((AttrId::vsa(vid, code), rest.get(hdr..sub_len)?));
        rest = rest.get(sub_len..)?;
    }
    Some(out)
}

fn read_be(b: &[u8]) -> Option<u32> {
    Some(match b.len() {
        1 => b[0].into(),
        2 => u16::from_be_bytes([b[0], b[1]]).into(),
        4 => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        _ => return None,
    })
}

fn decode_value(def: &AttrDef, bytes: &[u8], crypto: Option<CryptoCtx<'_>>) -> Avp {
    let raw = || Avp::new(def.id, Value::Bytes(bytes.to_vec()));
    let mut tag = None;
    let mut b = bytes;

    if def.has_tag {
        match def.typ {
            DataType::Integer => {
                // The first octet of the 4-octet value is the tag.
                let Ok([t, x, y, z]) = <[u8; 4]>::try_from(b) else {
                    return raw();
                };
                return Avp {
                    id: def.id,
                    tag: (t != 0).then_some(t),
                    value: Value::Integer(u32::from_be_bytes([0, x, y, z])),
                };
            }
            _ => {
                let always = def.encrypt == Encrypt::Salted;
                if let Some(&t) = b.first() {
                    if always || t <= 0x1f {
                        tag = (t != 0).then_some(t);
                        b = &b[1..];
                    }
                }
            }
        }
    }

    let plain: Vec<u8>;
    match (def.encrypt, crypto) {
        (Encrypt::UserPassword, Some(c)) => {
            match user_password::decrypt(b, c.secret, c.authenticator) {
                Some(p) => {
                    plain = p;
                    b = &plain;
                }
                None => return raw(),
            }
        }
        (Encrypt::Salted, Some(c)) => match salted::decrypt(b, c.secret, c.authenticator) {
            Some(p) => {
                plain = p;
                b = &plain;
            }
            None => return raw(),
        },
        _ => {}
    }

    let value = match def.typ {
        DataType::String | DataType::Octets => Some(Value::Bytes(b.to_vec())),
        DataType::Integer => b
            .try_into()
            .ok()
            .map(|a| Value::Integer(u32::from_be_bytes(a))),
        DataType::Date => b
            .try_into()
            .ok()
            .map(|a| Value::Date(u32::from_be_bytes(a))),
        DataType::Signed => b
            .try_into()
            .ok()
            .map(|a| Value::Signed(i32::from_be_bytes(a))),
        DataType::Integer64 => b
            .try_into()
            .ok()
            .map(|a| Value::Integer64(u64::from_be_bytes(a))),
        DataType::Byte => (b.len() == 1).then(|| Value::Byte(b[0])),
        DataType::Short => b
            .try_into()
            .ok()
            .map(|a| Value::Short(u16::from_be_bytes(a))),
        DataType::IpAddr => <[u8; 4]>::try_from(b).ok().map(|a| Value::Ipv4(a.into())),
        DataType::Ipv6Addr => <[u8; 16]>::try_from(b).ok().map(|a| Value::Ipv6(a.into())),
        DataType::Ether => b.try_into().ok().map(Value::Ether),
        DataType::IfId => b.try_into().ok().map(Value::IfId),
        DataType::Ipv6Prefix => decode_v6_prefix(b),
        DataType::Ipv4Prefix => decode_v4_prefix(b),
    };
    match value {
        Some(v) => Avp {
            id: def.id,
            tag,
            value: v,
        },
        None => raw(),
    }
}

/// RFC 3162 §2.3: reserved(1) prefix-len(1) prefix(0..16).
fn decode_v6_prefix(b: &[u8]) -> Option<Value> {
    let len = *b.get(1)?;
    let p = b.get(2..)?;
    if len > 128 || p.len() > 16 || p.len() < usize::from(len).div_ceil(8) {
        return None;
    }
    let mut a = [0u8; 16];
    a[..p.len()].copy_from_slice(p);
    Some(Value::Ipv6Prefix(a.into(), len))
}

/// RFC 6572 §3.4: reserved(1) prefix-len(1) prefix(4).
fn decode_v4_prefix(b: &[u8]) -> Option<Value> {
    let len = *b.get(1)?;
    let a: [u8; 4] = b.get(2..6)?.try_into().ok()?;
    (b.len() == 6 && len <= 32).then(|| Value::Ipv4Prefix(a.into(), len))
}

/// Encodes AVPs into raw attributes. VSAs get one Vendor-Specific attribute each.
/// `salt` supplies the two random salt octets for salted encryption.
pub fn encode_attributes(
    dict: &Dictionary,
    avps: &[Avp],
    crypto: Option<CryptoCtx<'_>>,
    salt: &mut dyn FnMut() -> [u8; 2],
) -> Result<Vec<RawAttribute>, EncodeError> {
    let mut out = Vec::with_capacity(avps.len());
    for avp in avps {
        let def = dict.attr_by_id(avp.id);
        let name = def.map_or_else(|| format!("{:?}", avp.id), |d| d.name.clone());
        let bytes = match def {
            Some(d) => encode_value(d, avp, crypto, salt)?,
            None => match &avp.value {
                Value::Bytes(b) => b.clone(),
                _ => return Err(EncodeError::UnknownAttribute(name)),
            },
        };
        let concat = def.is_some_and(|d| d.concat);

        if avp.id.vendor == 0 {
            let typ = u8::try_from(avp.id.code)
                .map_err(|_| EncodeError::UnknownAttribute(name.clone()))?;
            if concat {
                for chunk in bytes.chunks(MAX_ATTR_VALUE_LEN) {
                    out.push(RawAttribute::new(typ, chunk));
                }
                if bytes.is_empty() {
                    out.push(RawAttribute::new(typ, Vec::new()));
                }
            } else {
                check_len(&name, bytes.len(), MAX_ATTR_VALUE_LEN)?;
                out.push(RawAttribute::new(typ, bytes));
            }
        } else {
            let vendor = dict
                .vendor_by_id(avp.id.vendor)
                .ok_or_else(|| EncodeError::UnknownAttribute(name.clone()))?;
            out.push(RawAttribute::new(
                ATTR_VENDOR_SPECIFIC,
                encode_vsa(vendor, avp.id.code, &bytes, &name)?,
            ));
        }
    }
    Ok(out)
}

fn check_len(name: &str, len: usize, max: usize) -> Result<(), EncodeError> {
    if len > max {
        return Err(EncodeError::ValueTooLong {
            name: name.to_string(),
            len,
        });
    }
    Ok(())
}

fn encode_vsa(v: &VendorDef, code: u32, data: &[u8], name: &str) -> Result<Vec<u8>, EncodeError> {
    let (tl, ll) = (v.type_len as usize, v.len_len as usize);
    check_len(name, data.len(), MAX_ATTR_VALUE_LEN - 4 - tl - ll)?;
    let mut out = v.id.to_be_bytes().to_vec();
    let code_bytes = code.to_be_bytes();
    out.extend_from_slice(&code_bytes[4 - tl..]);
    let sub_len = (tl + ll + data.len()) as u32;
    out.extend_from_slice(&sub_len.to_be_bytes()[4 - ll..]);
    out.extend_from_slice(data);
    Ok(out)
}

fn encode_value(
    def: &AttrDef,
    avp: &Avp,
    crypto: Option<CryptoCtx<'_>>,
    salt: &mut dyn FnMut() -> [u8; 2],
) -> Result<Vec<u8>, EncodeError> {
    let bad = |reason: &str| EncodeError::InvalidValue {
        name: def.name.clone(),
        reason: reason.to_string(),
    };
    if avp.tag.is_some() && !def.has_tag {
        return Err(EncodeError::TagNotAllowed(def.name.clone()));
    }
    if avp.tag.is_some_and(|t| t > 0x1f) {
        return Err(bad("tag must be 1..=31"));
    }

    let mut b = match (&avp.value, def.typ) {
        (Value::Bytes(v), DataType::String | DataType::Octets) => v.clone(),
        (Value::Integer(v), DataType::Integer) => v.to_be_bytes().to_vec(),
        (Value::Date(v), DataType::Date) | (Value::Integer(v), DataType::Date) => {
            v.to_be_bytes().to_vec()
        }
        (Value::Integer64(v), DataType::Integer64) => v.to_be_bytes().to_vec(),
        (Value::Signed(v), DataType::Signed) => v.to_be_bytes().to_vec(),
        (Value::Byte(v), DataType::Byte) => vec![*v],
        (Value::Short(v), DataType::Short) => v.to_be_bytes().to_vec(),
        (Value::Ipv4(a), DataType::IpAddr) => a.octets().to_vec(),
        (Value::Ipv6(a), DataType::Ipv6Addr) => a.octets().to_vec(),
        (Value::Ether(m), DataType::Ether) => m.to_vec(),
        (Value::IfId(i), DataType::IfId) => i.to_vec(),
        (Value::Ipv6Prefix(a, l), DataType::Ipv6Prefix) => {
            if *l > 128 {
                return Err(bad("prefix length above 128"));
            }
            let n = usize::from(*l).div_ceil(8);
            let mut v = vec![0, *l];
            v.extend_from_slice(&a.octets()[..n]);
            v
        }
        (Value::Ipv4Prefix(a, l), DataType::Ipv4Prefix) => {
            if *l > 32 {
                return Err(bad("prefix length above 32"));
            }
            let mut v = vec![0, *l];
            v.extend_from_slice(&a.octets());
            v
        }
        // Raw bytes are accepted for any type as an escape hatch.
        (Value::Bytes(v), _) => v.clone(),
        _ => return Err(bad("value does not match the attribute type")),
    };

    match def.encrypt {
        Encrypt::None => {}
        Encrypt::UserPassword => {
            let c = crypto.ok_or_else(|| EncodeError::MissingCryptoContext(def.name.clone()))?;
            b = user_password::encrypt(&b, c.secret, c.authenticator)?;
        }
        Encrypt::Salted => {
            let c = crypto.ok_or_else(|| EncodeError::MissingCryptoContext(def.name.clone()))?;
            b = salted::encrypt(&b, c.secret, c.authenticator, salt())?;
        }
    }

    if def.has_tag {
        let t = avp.tag.unwrap_or(0);
        match def.typ {
            DataType::Integer if b.len() == 4 => b[0] = t,
            _ if def.encrypt == Encrypt::Salted || t != 0 => b.insert(0, t),
            _ => {}
        }
    }
    Ok(b)
}

fn split_prefix(s: &str) -> Option<(&str, u8)> {
    let (a, l) = s.split_once('/')?;
    Some((a, l.parse().ok()?))
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Parses a MAC in any common notation (`aa:bb:..`, `AA-BB-..`, `aabb.ccdd.eeff`, bare hex).
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 12 {
        return None;
    }
    parse_hex(&hex)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict() -> Dictionary {
        Dictionary::embedded().unwrap()
    }

    fn roundtrip(d: &Dictionary, avps: &[Avp], ctx: Option<CryptoCtx<'_>>) -> Vec<Avp> {
        let raw = encode_attributes(d, avps, ctx, &mut || [0x42, 0x24]).unwrap();
        decode_attributes(d, &raw, ctx)
    }

    #[test]
    fn vlan_assignment_wire_format() {
        let d = dict();
        let a = |n: &str| d.attr(n).unwrap().id;
        let avps = vec![
            Avp::new(a("Tunnel-Type"), Value::Integer(13)),
            Avp::new(a("Tunnel-Medium-Type"), Value::Integer(6)),
            Avp::new(a("Tunnel-Private-Group-Id"), Value::Bytes(b"120".to_vec())),
        ];
        let raw = encode_attributes(&d, &avps, None, &mut || [0, 0]).unwrap();
        assert_eq!(raw[0], RawAttribute::new(64, vec![0, 0, 0, 13]));
        assert_eq!(raw[1], RawAttribute::new(65, vec![0, 0, 0, 6]));
        assert_eq!(raw[2], RawAttribute::new(81, b"120".to_vec()));
        assert_eq!(decode_attributes(&d, &raw, None), avps);
    }

    #[test]
    fn tagged_roundtrip() {
        let d = dict();
        let a = |n: &str| d.attr(n).unwrap().id;
        let avps = vec![
            Avp::tagged(a("Tunnel-Type"), 1, Value::Integer(13)),
            Avp::tagged(
                a("Tunnel-Private-Group-Id"),
                1,
                Value::Bytes(b"120".to_vec()),
            ),
        ];
        let raw = encode_attributes(&d, &avps, None, &mut || [0, 0]).unwrap();
        assert_eq!(raw[0].value, vec![1, 0, 0, 13]);
        assert_eq!(raw[1].value, vec![1, b'1', b'2', b'0']);
        assert_eq!(roundtrip(&d, &avps, None), avps);
    }

    #[test]
    fn encrypted_roundtrip() {
        let d = dict();
        let ra = [9u8; 16];
        let ctx = Some(CryptoCtx {
            secret: b"secret",
            authenticator: &ra,
        });
        let avps = vec![
            Avp::new(
                d.attr("User-Password").unwrap().id,
                Value::Bytes(b"hunter2".to_vec()),
            ),
            Avp::tagged(
                d.attr("Tunnel-Password").unwrap().id,
                2,
                Value::Bytes(b"psk".to_vec()),
            ),
            Avp::new(
                d.attr("MS-MPPE-Send-Key").unwrap().id,
                Value::Bytes(vec![7; 32]),
            ),
        ];
        assert_eq!(roundtrip(&d, &avps, ctx), avps);
        let raw = encode_attributes(&d, &avps, ctx, &mut || [1, 2]).unwrap();
        assert_ne!(raw[0].value, b"hunter2");
        assert!(encode_attributes(&d, &avps, None, &mut || [0, 0]).is_err());
    }

    #[test]
    fn vsa_and_types_roundtrip() {
        let d = dict();
        let a = |n: &str| d.attr(n).unwrap().id;
        let avps = vec![
            Avp::new(a("Mikrotik-Rate-Limit"), Value::Bytes(b"10M/10M".to_vec())),
            Avp::new(
                a("Cisco-AVPair"),
                Value::Bytes(b"shell:priv-lvl=15".to_vec()),
            ),
            Avp::new(
                a("Framed-IP-Address"),
                Value::Ipv4("192.0.2.1".parse().unwrap()),
            ),
            Avp::new(
                a("Delegated-IPv6-Prefix"),
                Value::Ipv6Prefix("2001:db8:1::".parse().unwrap(), 48),
            ),
            Avp::new(a("Event-Timestamp"), Value::Date(1_700_000_000)),
            Avp::new(AttrId::std(250), Value::Bytes(vec![1, 2])),
        ];
        assert_eq!(roundtrip(&d, &avps, None), avps);
    }

    #[test]
    fn eap_message_is_split_and_joined() {
        let d = dict();
        let id = d.attr("EAP-Message").unwrap().id;
        let big = vec![0xabu8; 600];
        let avps = vec![Avp::new(id, Value::Bytes(big))];
        let raw = encode_attributes(&d, &avps, None, &mut || [0, 0]).unwrap();
        assert_eq!(raw.len(), 3);
        assert_eq!(decode_attributes(&d, &raw, None), avps);
    }

    #[test]
    fn oversize_values_are_errors() {
        let d = dict();
        let id = d.attr("Reply-Message").unwrap().id;
        let r = encode_attributes(
            &d,
            &[Avp::new(id, Value::Bytes(vec![b'x'; 254]))],
            None,
            &mut || [0, 0],
        );
        assert!(matches!(r, Err(EncodeError::ValueTooLong { .. })));
    }

    #[test]
    fn malformed_values_fall_back_to_bytes() {
        let d = dict();
        let raw = vec![RawAttribute::new(5, vec![1, 2, 3])];
        assert_eq!(
            decode_attributes(&d, &raw, None)[0].value,
            Value::Bytes(vec![1, 2, 3])
        );
    }

    #[test]
    fn parse_and_display() {
        let d = dict();
        let st = d.attr("Service-Type").unwrap();
        let v = Value::parse(&d, st, "Call-Check").unwrap();
        assert_eq!(v, Value::Integer(10));
        assert_eq!(v.display(&d, st.id), "Call-Check");
        assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF"), parse_mac("aabb.ccdd.eeff"));
        assert_eq!(
            Value::Ether(parse_mac("aabbccddeeff").unwrap()).to_string(),
            "aa:bb:cc:dd:ee:ff"
        );
    }
}
