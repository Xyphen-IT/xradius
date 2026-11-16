//! rustls configurations for RadSec: both ends present certificates (RFC 6614).

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::config::TlsFiles;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn certs(p: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_file_iter(p)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn roots(t: &TlsFiles) -> Result<RootCertStore, String> {
    let mut r = RootCertStore::empty();
    for c in certs(&t.ca_file)? {
        r.add(c)
            .map_err(|e| format!("{}: {e}", t.ca_file.display()))?;
    }
    Ok(r)
}

fn identity(
    t: &TlsFiles,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let chain = certs(&t.cert_file)?;
    let key = PrivateKeyDer::from_pem_file(&t.key_file)
        .map_err(|e| format!("{}: {e}", t.key_file.display()))?;
    Ok((chain, key))
}

/// Server side: clients must present a certificate signed by `ca_file`.
pub fn server_config(t: &TlsFiles) -> Result<Arc<ServerConfig>, String> {
    let mut crls = Vec::new();
    for f in &t.crl_files {
        for c in CertificateRevocationListDer::pem_file_iter(f)
            .map_err(|e| format!("{}: {e}", f.display()))?
        {
            crls.push(c.map_err(|e| format!("{}: {e}", f.display()))?);
        }
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots(t)?), provider())
        .with_crls(crls)
        .build()
        .map_err(|e| e.to_string())?;
    let (chain, key) = identity(t)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

/// Client side: verify the server against `ca_file` and present our certificate.
pub fn client_config(t: &TlsFiles) -> Result<Arc<ClientConfig>, String> {
    let (chain, key) = identity(t)?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(t)?)
        .with_client_auth_cert(chain, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

pub fn server_name(
    t: &TlsFiles,
    addr: std::net::SocketAddr,
) -> Result<ServerName<'static>, String> {
    match &t.server_name {
        Some(n) => ServerName::try_from(n.clone()).map_err(|e| format!("server_name {n}: {e}")),
        None => Ok(ServerName::from(addr.ip())),
    }
}
