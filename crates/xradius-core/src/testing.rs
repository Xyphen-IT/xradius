//! Test helpers: a minimal RADIUS client for end-to-end tests over UDP.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use xradius_proto::crypto::MessageAuthenticator;
use xradius_proto::{
    Avp, Code, CryptoCtx, Dictionary, Packet, Value, decode_attributes, encode_attributes, sign,
};

/// Shared secret used by [`TestClient`].
pub const SECRET: &[u8] = b"testing123-long-secret";

/// Sends signed requests and verifies replies.
#[derive(Debug)]
pub struct TestClient {
    pub sock: UdpSocket,
    pub dict: Arc<Dictionary>,
}

impl TestClient {
    pub async fn new(dict: Arc<Dictionary>) -> Self {
        Self {
            sock: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            dict,
        }
    }

    pub fn build(
        &self,
        code: Code,
        id: u8,
        attrs: &[(&str, &str)],
        ma: bool,
    ) -> (Vec<u8>, [u8; 16]) {
        let auth: [u8; 16] = rand::random();
        let avps: Vec<Avp> = attrs
            .iter()
            .map(|(n, v)| {
                let def = self.dict.attr(n).unwrap();
                Avp::new(def.id, Value::parse(&self.dict, def, v).unwrap())
            })
            .collect();
        let ctx = CryptoCtx {
            secret: SECRET,
            authenticator: &auth,
        };
        let mut p = Packet::new(code, id, auth);
        p.attributes = encode_attributes(&self.dict, &avps, Some(ctx), &mut || [1, 2]).unwrap();
        let wire = sign::encode_request(&p, SECRET, ma).unwrap();
        let mut sent_auth = [0u8; 16];
        sent_auth.copy_from_slice(&wire[4..20]);
        (wire, sent_auth)
    }

    pub async fn exchange(&self, to: std::net::SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        self.sock.send_to(wire, to).await.unwrap();
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(Duration::from_millis(800), self.sock.recv_from(&mut buf)).await
        {
            Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    pub fn check_reply(&self, reply: &[u8], auth: &[u8; 16]) -> (Packet, Vec<Avp>) {
        let v = sign::verify_response(reply, auth, SECRET);
        assert_eq!(
            v.request_authenticator,
            Some(true),
            "response authenticator"
        );
        let p = Packet::decode(reply).unwrap();
        if p.code != Code::ACCOUNTING_RESPONSE {
            assert_eq!(v.message_authenticator, MessageAuthenticator::Valid);
            assert_eq!(p.attributes[0].typ, 80, "Message-Authenticator first");
        }
        let avps = decode_attributes(&self.dict, &p.attributes, None);
        (p, avps)
    }
}
