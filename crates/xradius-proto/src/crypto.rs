//! Authenticators, Message-Authenticator and attribute hiding (RFC 2865, 2866, 2868, 2869, 5176).

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

use crate::error::EncodeError;
use crate::packet::{HEADER_LEN, header_len};

pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    // HMAC accepts keys of any length, so new_from_slice cannot fail.
    let mut mac = match Hmac::<Md5>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return [0; 16],
    };
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Response Authenticator: MD5(Code+ID+Length+RequestAuth+Attributes+Secret).
/// `wire` is the encoded response with the request authenticator in place.
pub fn response_authenticator(wire: &[u8], secret: &[u8]) -> [u8; 16] {
    md5(&[wire, secret])
}

/// Request Authenticator for Accounting/CoA/Disconnect requests:
/// MD5(Code+ID+Length+16 zero octets+Attributes+Secret).
pub fn computed_request_authenticator(wire: &[u8], secret: &[u8]) -> [u8; 16] {
    let mut copy = wire.to_vec();
    if let Some(a) = copy.get_mut(4..HEADER_LEN) {
        a.fill(0);
    }
    md5(&[&copy, secret])
}

/// Verifies the Request Authenticator of an Accounting/CoA/Disconnect request in constant time.
pub fn verify_computed_request_authenticator(datagram: &[u8], secret: &[u8]) -> bool {
    let Ok(len) = header_len(datagram) else {
        return false;
    };
    let wire = &datagram[..len];
    let expected = computed_request_authenticator(wire, secret);
    expected.ct_eq(&wire[4..HEADER_LEN]).into()
}

/// Outcome of a Message-Authenticator check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageAuthenticator {
    Absent,
    Valid,
    Invalid,
}

/// Finds the value offset of the first Message-Authenticator in an encoded packet.
pub fn find_message_authenticator(wire: &[u8]) -> Option<usize> {
    let mut off = HEADER_LEN;
    while off + 2 <= wire.len() {
        let typ = wire[off];
        let len = wire[off + 1] as usize;
        if len < 2 || off + len > wire.len() {
            return None;
        }
        if typ == ATTR_MESSAGE_AUTHENTICATOR {
            return (len == 18).then_some(off + 2);
        }
        off += len;
    }
    None
}

/// HMAC-MD5 over the packet with the Message-Authenticator value zeroed and the
/// authenticator field replaced by `authenticator` (RFC 3579 §3.2, RFC 5176 §3.5).
pub fn compute_message_authenticator(
    wire: &[u8],
    value_offset: usize,
    authenticator: &[u8; 16],
    secret: &[u8],
) -> [u8; 16] {
    let mut copy = wire.to_vec();
    if let Some(a) = copy.get_mut(4..HEADER_LEN) {
        a.copy_from_slice(authenticator);
    }
    if let Some(v) = copy.get_mut(value_offset..value_offset + 16) {
        v.fill(0);
    }
    hmac_md5(secret, &copy)
}

/// Verifies Message-Authenticator in a received packet.
///
/// `authenticator` is what goes into the authenticator field for the computation:
/// the packet's own for Access-Request and Status-Server, 16 zero octets for
/// Accounting/CoA/Disconnect requests, the request authenticator for responses.
pub fn verify_message_authenticator(
    datagram: &[u8],
    authenticator: &[u8; 16],
    secret: &[u8],
) -> MessageAuthenticator {
    let Ok(len) = header_len(datagram) else {
        return MessageAuthenticator::Invalid;
    };
    let wire = &datagram[..len];
    let Some(off) = find_message_authenticator(wire) else {
        return if contains_attr(wire, ATTR_MESSAGE_AUTHENTICATOR) {
            MessageAuthenticator::Invalid
        } else {
            MessageAuthenticator::Absent
        };
    };
    let expected = compute_message_authenticator(wire, off, authenticator, secret);
    if bool::from(expected.ct_eq(&wire[off..off + 16])) {
        MessageAuthenticator::Valid
    } else {
        MessageAuthenticator::Invalid
    }
}

fn contains_attr(wire: &[u8], typ: u8) -> bool {
    let mut off = HEADER_LEN;
    while off + 2 <= wire.len() {
        if wire[off] == typ {
            return true;
        }
        let len = wire[off + 1] as usize;
        if len < 2 {
            return false;
        }
        off += len;
    }
    false
}

/// User-Password hiding (RFC 2865 §5.2).
pub mod user_password {
    use super::*;

    pub fn encrypt(
        password: &[u8],
        secret: &[u8],
        authenticator: &[u8; 16],
    ) -> Result<Vec<u8>, EncodeError> {
        if password.len() > 128 {
            return Err(EncodeError::PasswordTooLong);
        }
        let padded_len = password.len().div_ceil(16).max(1) * 16;
        let mut out = password.to_vec();
        out.resize(padded_len, 0);
        let mut prev: [u8; 16] = *authenticator;
        for chunk in out.chunks_mut(16) {
            let b = md5(&[secret, &prev]);
            for (c, k) in chunk.iter_mut().zip(b.iter()) {
                *c ^= k;
            }
            prev.copy_from_slice(chunk);
        }
        Ok(out)
    }

    /// Returns `None` if the ciphertext length is not a multiple of 16 in 16..=128.
    pub fn decrypt(cipher: &[u8], secret: &[u8], authenticator: &[u8; 16]) -> Option<Vec<u8>> {
        if cipher.is_empty() || !cipher.len().is_multiple_of(16) || cipher.len() > 128 {
            return None;
        }
        let mut out = Vec::with_capacity(cipher.len());
        let mut prev: &[u8] = authenticator;
        for chunk in cipher.chunks(16) {
            let b = md5(&[secret, prev]);
            out.extend(chunk.iter().zip(b.iter()).map(|(c, k)| c ^ k));
            prev = chunk;
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        Some(out)
    }
}

/// Tunnel-Password and MS-MPPE key salt encryption (RFC 2868 §3.5, RFC 2548 §2.4.2).
/// The encrypted value is `salt(2) || ciphertext`; the tag byte is handled by the caller.
pub mod salted {
    use super::*;

    pub fn encrypt(
        plain: &[u8],
        secret: &[u8],
        request_authenticator: &[u8; 16],
        salt: [u8; 2],
    ) -> Result<Vec<u8>, EncodeError> {
        if plain.len() > 249 {
            return Err(EncodeError::PasswordTooLong);
        }
        let salt = [salt[0] | 0x80, salt[1]];
        let mut data = Vec::with_capacity(plain.len() + 1);
        data.push(plain.len() as u8);
        data.extend_from_slice(plain);
        let padded = data.len().div_ceil(16) * 16;
        data.resize(padded, 0);

        let mut out = salt.to_vec();
        let mut b = md5(&[secret, request_authenticator, &salt]);
        for chunk in data.chunks(16) {
            let c: Vec<u8> = chunk.iter().zip(b.iter()).map(|(p, k)| p ^ k).collect();
            b = md5(&[secret, &c]);
            out.extend_from_slice(&c);
        }
        Ok(out)
    }

    pub fn decrypt(
        value: &[u8],
        secret: &[u8],
        request_authenticator: &[u8; 16],
    ) -> Option<Vec<u8>> {
        let (salt, cipher) = (value.get(..2)?, value.get(2..)?);
        if cipher.is_empty() || cipher.len() % 16 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(cipher.len());
        let mut b = md5(&[secret, request_authenticator, salt]);
        for chunk in cipher.chunks(16) {
            out.extend(chunk.iter().zip(b.iter()).map(|(c, k)| c ^ k));
            b = md5(&[secret, chunk]);
        }
        let len = *out.first()? as usize;
        out.get(1..1 + len).map(<[u8]>::to_vec)
    }
}

/// CHAP verification (RFC 1994, RFC 2865 §5.3).
pub mod chap {
    use super::*;

    /// `chap_password` is the CHAP-Password value (ident + 16-byte response);
    /// `challenge` is CHAP-Challenge or, if absent, the request authenticator.
    pub fn verify(chap_password: &[u8], challenge: &[u8], cleartext: &[u8]) -> bool {
        let (Some(ident), Some(response)) = (chap_password.first(), chap_password.get(1..)) else {
            return false;
        };
        if response.len() != 16 {
            return false;
        }
        md5(&[&[*ident], cleartext, challenge])
            .ct_eq(response)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 2865 §7.1: Access-Request from nemo, password "arctangent", secret "xyzzy5461".
    const RFC_REQUEST: &str = "010000380f403f9473978057bd83d5cb98f4227a01066e656d6f02120dbe708d93d413ce3196e43f782a0aee0404c0a8011005060000000";

    #[test]
    fn rfc2865_user_password() {
        let wire = hex(&format!("{RFC_REQUEST}3"));
        let mut auth = [0u8; 16];
        auth.copy_from_slice(&wire[4..20]);
        let cipher = &wire[28..44];
        let plain = user_password::decrypt(cipher, b"xyzzy5461", &auth).unwrap();
        assert_eq!(plain, b"arctangent");
        assert_eq!(
            user_password::encrypt(b"arctangent", b"xyzzy5461", &auth).unwrap(),
            cipher
        );
    }

    #[test]
    fn rfc2865_response_authenticator() {
        // RFC 2865 §7.1 Access-Accept for the request above.
        let request = hex(&format!("{RFC_REQUEST}3"));
        let accept =
            hex("0200002686fe220e7624ba2a1005f6bf9b55e0b20606000000010f06000000000e06c0a80103");
        let mut wire = accept.clone();
        wire[4..20].copy_from_slice(&request[4..20]);
        assert_eq!(response_authenticator(&wire, b"xyzzy5461"), accept[4..20]);
    }

    #[test]
    fn salted_roundtrip() {
        let ra = [7u8; 16];
        for pw in [&b""[..], b"vlan-secret", &[0x41; 200]] {
            let enc = salted::encrypt(pw, b"s3cret", &ra, [0x12, 0x34]).unwrap();
            assert_eq!(enc[0] & 0x80, 0x80);
            assert_eq!(salted::decrypt(&enc, b"s3cret", &ra).unwrap(), pw);
        }
    }

    #[test]
    fn chap_roundtrip() {
        let challenge = [3u8; 16];
        let resp = md5(&[&[9], b"pw", &challenge]);
        let mut cp = vec![9];
        cp.extend_from_slice(&resp);
        assert!(chap::verify(&cp, &challenge, b"pw"));
        assert!(!chap::verify(&cp, &challenge, b"px"));
    }

    #[test]
    fn computed_request_authenticator_verifies() {
        let mut wire = vec![4, 1, 0, 26];
        wire.extend_from_slice(&[0; 16]);
        wire.extend_from_slice(&[40, 6, 0, 0, 0, 1]);
        let a = computed_request_authenticator(&wire, b"k");
        wire[4..20].copy_from_slice(&a);
        assert!(verify_computed_request_authenticator(&wire, b"k"));
        assert!(!verify_computed_request_authenticator(&wire, b"x"));
    }
}
