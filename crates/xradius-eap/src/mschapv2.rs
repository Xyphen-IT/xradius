//! MS-CHAPv2 (RFC 2759): verifying an NT-Response and building the authenticator
//! response, from a cleartext password or from an NT hash.

use des::Des;
use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use md4::{Digest, Md4};
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// NtPasswordHash: MD4 of the UTF-16LE password.
pub fn nt_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Md4::digest(&utf16).into()
}

/// HashNtPasswordHash: MD4 of the NT hash.
pub fn nt_hash_hash(nt_hash: &[u8; 16]) -> [u8; 16] {
    Md4::digest(nt_hash).into()
}

/// The user name as hashed: without a `DOMAIN\` prefix.
fn bare_user(user: &str) -> &str {
    user.rsplit_once('\\').map_or(user, |(_, u)| u)
}

pub fn challenge_hash(peer: &[u8; 16], auth: &[u8; 16], user: &str) -> [u8; 8] {
    let mut h = Sha1::new();
    h.update(peer);
    h.update(auth);
    h.update(bare_user(user).as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// Expands a 7-byte key into the 8-byte DES key (parity bits ignored).
fn des_key(k: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = k[0];
    out[1] = (k[0] << 7) | (k[1] >> 1);
    out[2] = (k[1] << 6) | (k[2] >> 2);
    out[3] = (k[2] << 5) | (k[3] >> 3);
    out[4] = (k[3] << 4) | (k[4] >> 4);
    out[5] = (k[4] << 3) | (k[5] >> 5);
    out[6] = (k[5] << 2) | (k[6] >> 6);
    out[7] = k[6] << 1;
    out
}

fn des_encrypt(key7: &[u8], block: &[u8; 8]) -> [u8; 8] {
    let cipher = Des::new(GenericArray::from_slice(&des_key(key7)));
    let mut b = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

/// ChallengeResponse: the 24-byte NT-Response for an 8-byte challenge.
fn challenge_response(challenge: &[u8; 8], nt_hash: &[u8; 16]) -> [u8; 24] {
    let mut z = [0u8; 21];
    z[..16].copy_from_slice(nt_hash);
    let mut out = [0u8; 24];
    for i in 0..3 {
        out[i * 8..i * 8 + 8].copy_from_slice(&des_encrypt(&z[i * 7..i * 7 + 7], challenge));
    }
    out
}

/// GenerateNTResponse.
pub fn nt_response(auth: &[u8; 16], peer: &[u8; 16], user: &str, nt_hash: &[u8; 16]) -> [u8; 24] {
    challenge_response(&challenge_hash(peer, auth, user), nt_hash)
}

const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";

/// GenerateAuthenticatorResponse: the `S=<40 hex>` string, from HashNtPasswordHash.
pub fn authenticator_response(
    nt_hash_hash: &[u8; 16],
    nt_resp: &[u8; 24],
    peer: &[u8; 16],
    auth: &[u8; 16],
    user: &str,
) -> String {
    let mut h = Sha1::new();
    h.update(nt_hash_hash);
    h.update(nt_resp);
    h.update(MAGIC1);
    let digest = h.finalize();
    let mut h = Sha1::new();
    h.update(digest);
    h.update(challenge_hash(peer, auth, user));
    h.update(MAGIC2);
    let d = h.finalize();
    let hex: String = d.iter().map(|b| format!("{b:02X}")).collect();
    format!("S={hex}")
}

/// Verifies an NT-Response against an NT hash; on success returns the
/// authenticator response (`S=...`).
pub fn verify(
    nt_hash: &[u8; 16],
    auth: &[u8; 16],
    peer: &[u8; 16],
    user: &str,
    received: &[u8; 24],
) -> Option<String> {
    let expected = nt_response(auth, peer, user, nt_hash);
    if !bool::from(expected.ct_eq(received)) {
        return None;
    }
    Some(authenticator_response(
        &nt_hash_hash(nt_hash),
        received,
        peer,
        auth,
        user,
    ))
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

    /// RFC 2759 section 9.2.
    #[test]
    fn rfc2759_vector() {
        let auth: [u8; 16] = hex("5B5D7C7D7B3F2F3E3C2C602132262628").try_into().unwrap();
        let peer: [u8; 16] = hex("21402324255E262A28295F2B3A337C7E").try_into().unwrap();
        let user = "User";
        let h = nt_hash("clientPass");
        assert_eq!(h.to_vec(), hex("44EBBA8D5312B8D611474411F56989AE"));
        let r = nt_response(&auth, &peer, user, &h);
        assert_eq!(
            r.to_vec(),
            hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        );
        assert_eq!(
            nt_hash_hash(&h).to_vec(),
            hex("41C00C584BD2D91C4017A2A12FA59F3F")
        );
        assert_eq!(
            verify(&h, &auth, &peer, user, &r).unwrap(),
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        assert!(verify(&nt_hash("wrong"), &auth, &peer, user, &r).is_none());
        assert_eq!(bare_user("DOMAIN\\User"), "User");
    }
}
