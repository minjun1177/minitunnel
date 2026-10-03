//! TLS setup. The certificate exists to make the tunnel look like ordinary
//! HTTPS on the wire; access control is the shared token, not PKI trust.

use crate::identity;
use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig, SignatureScheme};
use std::sync::{Arc, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Installs the `ring` crypto provider. Safe to call more than once.
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds the server-side TLS acceptor and returns the instance id, which is
/// the SHA-256 of the certificate.
///
/// With no cert/key supplied a self-signed one is used. Pass `identity_file` to
/// persist it, so the id survives a restart and clients can keep pinning it;
/// otherwise a fresh certificate — and a new id — is generated each start.
pub fn acceptor(
    cert_file: Option<&str>,
    key_file: Option<&str>,
    identity_file: Option<&str>,
) -> Result<(TlsAcceptor, String)> {
    let (certs, key) = match (cert_file, key_file) {
        (Some(c), Some(k)) => load_pem(c, k)?,
        _ => match identity_file {
            Some(path) => persistent_self_signed(path)?,
            None => self_signed()?,
        },
    };
    let id = identity::fingerprint(certs.first().context("no certificate to identify")?);
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building server TLS config")?;
    Ok((TlsAcceptor::from(Arc::new(cfg)), id))
}

/// Loads the stored identity certificate, creating it on first use.
fn persistent_self_signed(
    path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    if std::path::Path::new(path).exists() {
        let pem = std::fs::read(path).with_context(|| format!("reading identity {path}"))?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_slice()).collect::<Result<_, _>>()?;
        let key = rustls_pemfile::private_key(&mut pem.as_slice())?
            .ok_or_else(|| anyhow!("no private key in identity file {path}"))?;
        if certs.is_empty() {
            return Err(anyhow!("no certificate in identity file {path}"));
        }
        return Ok((certs, key));
    }

    let cert = rcgen::generate_simple_self_signed(vec!["minitunnel".to_string()])
        .context("generating identity certificate")?;
    let mut pem = cert.cert.pem();
    pem.push_str(&cert.key_pair.serialize_pem());
    write_private(path, pem.as_bytes())
        .with_context(|| format!("writing identity {path}"))?;

    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(|e| anyhow!("serializing generated key: {e}"))?;
    Ok((vec![der], key))
}

/// Writes a file containing a private key, readable only by this user.
fn write_private(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        return f.write_all(bytes);
    }
    #[cfg(not(unix))]
    std::fs::write(path, bytes)
}

/// Builds the client-side TLS connector.
///
/// `pin_id` is a server id (certificate fingerprint, possibly abbreviated) that
/// the server must match — the copy-paste-friendly alternative to shipping a
/// certificate file. `observed` receives the id actually presented, so the
/// caller can display it.
pub fn connector_with_id(
    pin: Option<&str>,
    pin_id: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
) -> Result<TlsConnector> {
    if pin.is_some() && pin_id.is_some() {
        return Err(anyhow!("use either --server-cert or --server-id, not both"));
    }
    if let Some(id) = &pin_id {
        if id.len() < 8 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!(
                "--server-id must be at least 8 hex characters (got {id:?})"
            ));
        }
        let provider = CryptoProvider::get_default()
            .ok_or_else(|| anyhow!("no crypto provider installed"))?
            .clone();
        let cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinId {
                provider,
                expected: id.to_ascii_lowercase(),
                observed,
            }))
            .with_no_client_auth();
        return Ok(TlsConnector::from(Arc::new(cfg)));
    }
    if pin.is_some() {
        return connector(pin);
    }
    // No pinning: still record the id the server presents so it can be shown.
    let provider = CryptoProvider::get_default()
        .ok_or_else(|| anyhow!("no crypto provider installed"))?
        .clone();
    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify { provider, observed }))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Builds the client-side TLS connector. When `pin` is given the server
/// certificate must match it; otherwise verification is skipped (fine for a
/// token-authed private tunnel, but pinning defeats MITM).
pub fn connector(pin: Option<&str>) -> Result<TlsConnector> {
    let cfg = match pin {
        Some(path) => {
            let pem = std::fs::read(path).with_context(|| format!("reading pinned cert {path}"))?;
            let mut store = RootCertStore::empty();
            let mut added = 0usize;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                store.add(cert?)?;
                added += 1;
            }
            if added == 0 {
                return Err(anyhow!("no certificates found in {path}"));
            }
            ClientConfig::builder().with_root_certificates(store).with_no_client_auth()
        }
        None => {
            let provider = CryptoProvider::get_default()
                .ok_or_else(|| anyhow!("no crypto provider installed"))?
                .clone();
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify {
                    provider,
                    observed: Arc::new(Mutex::new(None)),
                }))
                .with_no_client_auth()
        }
    };
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Parses an SNI hostname into the owned form rustls wants.
pub fn server_name(sni: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(sni.to_string()).with_context(|| format!("invalid SNI {sni:?}"))
}

fn load_pem(cert_file: &str, key_file: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = std::fs::read(cert_file).with_context(|| format!("reading {cert_file}"))?;
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_slice()).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates in {cert_file}"));
    }
    let key_pem = std::fs::read(key_file).with_context(|| format!("reading {key_file}"))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())?
        .ok_or_else(|| anyhow!("no private key in {key_file}"))?;
    Ok((certs, key))
}

/// Generates a throwaway P-256 certificate. P-256 keeps handshakes cheap.
fn self_signed() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["minitunnel".to_string()])
        .context("generating self-signed certificate")?;
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(|e| anyhow!("serializing generated key: {e}"))?;
    Ok((vec![der], key))
}

/// A verifier that accepts any server certificate but still checks that the
/// handshake signatures are well-formed for the negotiated suite.
#[derive(Debug)]
struct NoVerify {
    provider: Arc<CryptoProvider>,
    observed: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        *self.observed.lock().unwrap() = Some(crate::identity::fingerprint(end_entity));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Accepts exactly one server: the one whose certificate hashes to `expected`.
/// A prefix match is allowed so short ids can be typed by hand.
#[derive(Debug)]
struct PinId {
    provider: Arc<CryptoProvider>,
    expected: String,
    observed: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for PinId {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = crate::identity::fingerprint(end_entity);
        *self.observed.lock().unwrap() = Some(got.clone());
        if got.starts_with(&self.expected) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "server id mismatch: expected {}…, got {}…",
                self.expected,
                &got[..16.min(got.len())]
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
