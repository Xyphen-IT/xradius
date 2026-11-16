//! Packet-level authentication: verifying requests and signing responses.

use crate::code::Code;
use crate::crypto::{
    ATTR_MESSAGE_AUTHENTICATOR, MessageAuthenticator, compute_message_authenticator,
    computed_request_authenticator, find_message_authenticator, response_authenticator,
    verify_computed_request_authenticator, verify_message_authenticator,
};
use crate::error::EncodeError;
use crate::packet::{Packet, RawAttribute};

/// Result of authenticating a received request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestAuth {
    pub message_authenticator: MessageAuthenticator,
    /// For Accounting/CoA/Disconnect requests: whether the computed Request
    /// Authenticator matches. `None` for Access-Request and Status-Server.
    pub request_authenticator: Option<bool>,
}

impl RequestAuth {
    /// True when nothing that is present failed, and Message-Authenticator is present
    /// if `require_message_authenticator` is set.
    pub fn is_acceptable(&self, require_message_authenticator: bool) -> bool {
        let ma_ok = match self.message_authenticator {
            MessageAuthenticator::Valid => true,
            MessageAuthenticator::Absent => !require_message_authenticator,
            MessageAuthenticator::Invalid => false,
        };
        ma_ok && self.request_authenticator.unwrap_or(true)
    }
}

/// Authenticates a received request datagram with the client's shared secret.
pub fn verify_request(datagram: &[u8], code: Code, secret: &[u8]) -> RequestAuth {
    if code.has_computed_request_authenticator() {
        RequestAuth {
            message_authenticator: verify_message_authenticator(datagram, &[0; 16], secret),
            request_authenticator: Some(verify_computed_request_authenticator(datagram, secret)),
        }
    } else {
        let mut own = [0u8; 16];
        if let Some(a) = datagram.get(4..20) {
            own.copy_from_slice(a);
        }
        RequestAuth {
            message_authenticator: verify_message_authenticator(datagram, &own, secret),
            request_authenticator: None,
        }
    }
}

/// Encodes a response to a request with `request_authenticator`. With
/// `message_authenticator`, a Message-Authenticator is inserted as the first
/// attribute (BlastRADIUS mitigation) and any existing one is replaced.
pub fn encode_response(
    response: &Packet,
    request_authenticator: &[u8; 16],
    secret: &[u8],
    message_authenticator: bool,
) -> Result<Vec<u8>, EncodeError> {
    let mut p = response.clone();
    p.authenticator = *request_authenticator;
    p.attributes.retain(|a| a.typ != ATTR_MESSAGE_AUTHENTICATOR);
    if message_authenticator {
        p.attributes.insert(
            0,
            RawAttribute::new(ATTR_MESSAGE_AUTHENTICATOR, vec![0; 16]),
        );
    }
    let mut wire = p.encode()?;
    if let Some(off) = find_message_authenticator(&wire) {
        let ma = compute_message_authenticator(&wire, off, request_authenticator, secret);
        wire[off..off + 16].copy_from_slice(&ma);
    }
    let auth = response_authenticator(&wire, secret);
    wire[4..20].copy_from_slice(&auth);
    Ok(wire)
}

/// Encodes a request. Access-Request and Status-Server keep `packet.authenticator`
/// (which must be random); Accounting/CoA/Disconnect get a computed authenticator.
pub fn encode_request(
    request: &Packet,
    secret: &[u8],
    message_authenticator: bool,
) -> Result<Vec<u8>, EncodeError> {
    let mut p = request.clone();
    let computed = p.code.has_computed_request_authenticator();
    if computed {
        p.authenticator = [0; 16];
    }
    p.attributes.retain(|a| a.typ != ATTR_MESSAGE_AUTHENTICATOR);
    if message_authenticator || p.code == Code::STATUS_SERVER {
        p.attributes.insert(
            0,
            RawAttribute::new(ATTR_MESSAGE_AUTHENTICATOR, vec![0; 16]),
        );
    }
    let mut wire = p.encode()?;
    if let Some(off) = find_message_authenticator(&wire) {
        let ma = compute_message_authenticator(&wire, off, &p.authenticator, secret);
        wire[off..off + 16].copy_from_slice(&ma);
    }
    if computed {
        let auth = computed_request_authenticator(&wire, secret);
        wire[4..20].copy_from_slice(&auth);
    }
    Ok(wire)
}

/// Verifies a received response against the request authenticator we sent.
pub fn verify_response(
    datagram: &[u8],
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> RequestAuth {
    let Ok(len) = crate::packet::header_len(datagram) else {
        return RequestAuth {
            message_authenticator: MessageAuthenticator::Invalid,
            request_authenticator: Some(false),
        };
    };
    let mut wire = datagram[..len].to_vec();
    let received: [u8; 16] = {
        let mut a = [0u8; 16];
        a.copy_from_slice(&wire[4..20]);
        a
    };
    wire[4..20].copy_from_slice(request_authenticator);
    let expected = response_authenticator(&wire, secret);
    use subtle::ConstantTimeEq;
    RequestAuth {
        message_authenticator: verify_message_authenticator(&wire, request_authenticator, secret),
        request_authenticator: Some(expected.ct_eq(&received).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access_request(ma: bool) -> Vec<u8> {
        let mut p = Packet::new(Code::ACCESS_REQUEST, 42, [5; 16]);
        p.attributes
            .push(RawAttribute::new(1, b"aabbccddeeff".to_vec()));
        encode_request(&p, b"secret", ma).unwrap()
    }

    #[test]
    fn access_request_message_authenticator() {
        let wire = access_request(true);
        let a = verify_request(&wire, Code::ACCESS_REQUEST, b"secret");
        assert_eq!(a.message_authenticator, MessageAuthenticator::Valid);
        assert!(a.is_acceptable(true));
        let bad = verify_request(&wire, Code::ACCESS_REQUEST, b"wrong");
        assert!(!bad.is_acceptable(false));

        let plain = access_request(false);
        let a = verify_request(&plain, Code::ACCESS_REQUEST, b"secret");
        assert_eq!(a.message_authenticator, MessageAuthenticator::Absent);
        assert!(!a.is_acceptable(true));
        assert!(a.is_acceptable(false));
    }

    #[test]
    fn tampering_is_detected() {
        let mut wire = access_request(true);
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let a = verify_request(&wire, Code::ACCESS_REQUEST, b"secret");
        assert_eq!(a.message_authenticator, MessageAuthenticator::Invalid);
    }

    #[test]
    fn response_roundtrip() {
        let req = access_request(true);
        let mut ra = [0u8; 16];
        ra.copy_from_slice(&req[4..20]);
        let mut accept = Packet::new(Code::ACCESS_ACCEPT, 42, [0; 16]);
        accept
            .attributes
            .push(RawAttribute::new(81, b"120".to_vec()));
        let wire = encode_response(&accept, &ra, b"secret", true).unwrap();
        assert_eq!(wire[20], 80, "Message-Authenticator must be first");
        let v = verify_response(&wire, &ra, b"secret");
        assert_eq!(v.message_authenticator, MessageAuthenticator::Valid);
        assert_eq!(v.request_authenticator, Some(true));
        assert_eq!(
            verify_response(&wire, &[1; 16], b"secret").request_authenticator,
            Some(false)
        );
    }

    #[test]
    fn accounting_request_roundtrip() {
        let mut p = Packet::new(Code::ACCOUNTING_REQUEST, 3, [0; 16]);
        p.attributes.push(RawAttribute::new(40, vec![0, 0, 0, 1]));
        for ma in [false, true] {
            let wire = encode_request(&p, b"k", ma).unwrap();
            let a = verify_request(&wire, Code::ACCOUNTING_REQUEST, b"k");
            assert!(a.is_acceptable(ma));
            assert!(!verify_request(&wire, Code::ACCOUNTING_REQUEST, b"x").is_acceptable(false));
        }
    }
}
