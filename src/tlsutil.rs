//! TLS setup. It encrypts the tunnel; access control is the shared token, not
//! PKI trust, so the server is only authenticated when the client pins it.

use crate::identity;
use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, ServerConfig, SignatureScheme};
use std::sync::{Arc, Mutex};

/// Installs the `ring` crypto provider. Safe to call more than once.
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Builds the server-side TLS config and returns the instance id, which is
/// the SHA-256 of the certificate. The TCP listener and the QUIC endpoint
/// each wrap their own copy.
///
/// With no cert/key supplied a self-signed one is used. Pass `identity_file` to
/// persist it, so the id survives a restart and clients can keep pinning it;
/// otherwise a fresh certificate — and a new id — is generated each start.
pub fn server_config(
    cert_file: Option<&str>,
    key_file: Option<&str>,
    identity_file: Option<&str>,
) -> Result<(ServerConfig, String)> {
    let (certs, key) = match (cert_file, key_file) {
        (Some(c), Some(k)) => load_pem(c, k)?,
        _ => match identity_file {
            Some(path) => persistent_self_signed(path)?,
            None => self_signed()?.0,
        },
    };
    let id = identity::fingerprint(certs.first().context("no certificate to identify")?);
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building server TLS config")?;
    Ok((cfg, id))
}

/// Loads the stored identity certificate, creating it on first use.
fn persistent_self_signed(path: &str) -> Result<Identity> {
    if std::path::Path::new(path).exists() {
        // One file holds both the certificate and its key.
        return load_pem(path, path).with_context(|| format!("reading identity {path}"));
    }
    let (identity, pem) = self_signed()?;
    write_private(path, pem.as_bytes()).with_context(|| format!("writing identity {path}"))?;
    Ok(identity)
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
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    std::fs::write(path, bytes)
}

/// Builds the client-side TLS config, for a TCP connector or a QUIC endpoint.
///
/// `pin_cert` is a PEM file the server's chain must verify against. `pin_id`
/// is a server id (certificate fingerprint, possibly abbreviated) that the
/// server must match — the copy-paste-friendly alternative to shipping a
/// certificate file. With neither, any certificate is accepted (fine for a
/// token-authed private tunnel, but pinning defeats MITM). `observed`
/// receives the id actually presented, so the caller can display it.
pub fn client_config(
    pin_cert: Option<&str>,
    pin_id: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
) -> Result<ClientConfig> {
    if pin_cert.is_some() && pin_id.is_some() {
        return Err(anyhow!("use either --server-cert or --server-id, not both"));
    }
    if let Some(id) = &pin_id {
        if id.len() < 8 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!(
                "--server-id must be at least 8 hex characters (got {id:?})"
            ));
        }
    }
    let cfg = match pin_cert {
        Some(path) => {
            let mut store = RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("reading pinned cert {path}"))?
            {
                store.add(cert?)?;
            }
            if store.is_empty() {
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
                .with_custom_certificate_verifier(Arc::new(IdVerifier {
                    provider,
                    expected: pin_id.map(|id| id.to_ascii_lowercase()),
                    observed,
                }))
                .with_no_client_auth()
        }
    };
    Ok(cfg)
}

/// Parses an SNI hostname into the owned form rustls wants.
pub fn server_name(sni: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(sni.to_string()).with_context(|| format!("invalid SNI {sni:?}"))
}

fn load_pem(cert_file: &str, key_file: &str) -> Result<Identity> {
    let certs: Vec<_> = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("reading {cert_file}"))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("reading {cert_file}"))?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates in {cert_file}"));
    }
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading private key from {key_file}"))?;
    Ok((certs, key))
}

/// Generates a P-256 certificate (which keeps handshakes cheap), returned
/// both ready to serve and as the PEM that persists it.
fn self_signed() -> Result<(Identity, String)> {
    let cert = rcgen::generate_simple_self_signed(vec!["minitunnel".to_string()])
        .context("generating self-signed certificate")?;
    let pem = cert.cert.pem() + &cert.key_pair.serialize_pem();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(|e| anyhow!("serializing generated key: {e}"))?;
    Ok(((vec![der], key), pem))
}

/// Records the id of whatever certificate the server presents and, when
/// `expected` is set, accepts only the one that hashes to it. A prefix match
/// is allowed so short ids can be typed by hand. Handshake signatures are
/// still checked for the negotiated suite either way.
#[derive(Debug)]
struct IdVerifier {
    provider: Arc<CryptoProvider>,
    expected: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for IdVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = identity::fingerprint(end_entity);
        *self.observed.lock().unwrap() = Some(got.clone());
        match &self.expected {
            Some(expected) if !got.starts_with(expected) => Err(TlsError::General(format!(
                "server id mismatch: expected {expected}…, got {}…",
                identity::short(&got)
            ))),
            _ => Ok(ServerCertVerified::assertion()),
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
