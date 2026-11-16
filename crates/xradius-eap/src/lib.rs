//! EAP server for xradius, as a state machine without I/O.
//!
//! The caller hands in each Access-Request's EAP-Message and State and gets back what to
//! answer: a challenge (with a new State), an accept (with MSK for MS-MPPE keys), a
//! reject, or a request to authenticate an inner identity (PEAP/TTLS phase 2). The
//! inner request is answered by running an ordinary RADIUS policy and then resumed.
//!
//! Methods: EAP-MD5, EAP-TLS, PEAPv0 with EAP-MSCHAPv2, EAP-TTLS with PAP or MSCHAPv2.
//! TLS 1.2 only (TLS 1.3 for EAP needs RFC 9190 handling not implemented here).

pub mod mschapv2;
pub mod packet;
mod server;
mod tls;

pub use server::{
    EapConfig, EapError, EapServer, InnerRequest, InnerResult, Method, Pending, Step,
};
