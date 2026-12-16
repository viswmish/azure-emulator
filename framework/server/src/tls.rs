// SPDX-License-Identifier: CC0-1.0

//! The emulator's TLS: a local certificate authority and per-host leaf
//! certificates minted on demand from the TLS SNI.
//!
//! Because the leaf is minted for whatever host the client asked for, the same
//! listener serves `https://127.0.0.1:9298`, `https://myvault.vault.azure.net`
//! reached through the proxy mode, and `https://acct.blob.localhost:9298` alike.
//! Trust the CA once (`<home>/ca.pem`; `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`,
//! `NODE_EXTRA_CA_CERTS`, ...) and every one of them verifies.
//!
//! The CA persists in the emulator home so it is trusted across runs; embedded
//! mode keeps a fresh one in memory.

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// The local certificate authority.
pub struct CertificateAuthority {
    params: CertificateParams,
    key: KeyPair,
    cert_pem: String,
    cert_der: Vec<u8>,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority").finish_non_exhaustive()
    }
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Azure Emulator Local CA");
    dn.push(DnType::OrganizationName, "Azure Emulator");
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    params
}

impl CertificateAuthority {
    /// A fresh in-memory authority.
    pub fn generate() -> Self {
        let key = KeyPair::generate().expect("generate CA key");
        let params = ca_params();
        let cert = params.clone().self_signed(&key).expect("self-sign CA");
        CertificateAuthority { cert_pem: cert.pem(), cert_der: cert.der().to_vec(), params, key }
    }

    /// Load the authority from `dir/ca.pem` + `dir/ca-key.pem`, creating both when
    /// absent (or unreadable).
    pub fn load_or_create(dir: &Path) -> Self {
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");
        if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path)) {
            if let Ok(key) = KeyPair::from_pem(&key_pem) {
                if let Ok(params) = CertificateParams::from_ca_cert_pem(&cert_pem) {
                    // Re-sign the parsed parameters so we hold an rcgen Certificate for
                    // issuing; the DER clients trust stays the one on disk.
                    let der = pem_to_der(&cert_pem).unwrap_or_default();
                    return CertificateAuthority { params, key, cert_pem, cert_der: der };
                }
            }
        }
        let ca = Self::generate();
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(&cert_path, &ca.cert_pem);
        let _ = write_private(&key_path, &ca.key.serialize_pem());
        ca
    }

    pub fn pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Issue a leaf certificate for `names` (DNS names or IP literals).
    pub fn issue(&self, names: &[String]) -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::default();
        params.subject_alt_names = names
            .iter()
            .filter_map(|n| match n.parse::<std::net::IpAddr>() {
                Ok(ip) => Some(SanType::IpAddress(ip)),
                Err(_) => n.clone().try_into().ok().map(SanType::DnsName),
            })
            .collect();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, names.first().cloned().unwrap_or_else(|| "localhost".into()));
        params.distinguished_name = dn;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let key = KeyPair::generate().expect("generate leaf key");
        let issuer = self.params.clone().self_signed(&self.key).expect("rebuild CA certificate");
        let cert = params.signed_by(&key, &issuer, &self.key).expect("sign leaf certificate");
        (cert.der().to_vec(), key.serialize_der())
    }
}

fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    crate::util::b64_decode(&body)
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// How many leaf certificates the SNI resolver keeps before starting over.
const MAX_CACHED_CERTIFICATES: usize = 1024;

/// Serves a leaf certificate for whatever SNI name the client sent.
#[derive(Debug)]
pub struct SniResolver {
    ca: Arc<CertificateAuthority>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl SniResolver {
    pub fn new(ca: Arc<CertificateAuthority>) -> Self {
        SniResolver { ca, cache: Mutex::new(HashMap::new()) }
    }

    fn certified(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(found) = self.cache.lock().get(name) {
            return Some(found.clone());
        }
        let mut names = vec![name.to_string()];
        if name == "localhost" {
            names.extend(["127.0.0.1".to_string(), "::1".to_string(), "*.localhost".to_string()]);
        } else if let Some((_, parent)) = name.split_once('.') {
            if parent.contains('.') {
                names.push(format!("*.{parent}"));
            }
        }
        let (cert, key) = self.ca.issue(&names);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let signer = rustls::crypto::ring::sign::any_supported_type(&key).ok()?;
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert), CertificateDer::from(self.ca.der().to_vec())],
            signer,
        ));
        let mut cache = self.cache.lock();
        // Every TLS client can name a new host: keep the cache bounded.
        if cache.len() >= MAX_CACHED_CERTIFICATES {
            cache.clear();
        }
        cache.insert(name.to_string(), certified.clone());
        Some(certified)
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or("localhost").to_ascii_lowercase();
        self.certified(&name)
    }
}

/// A rustls server config that answers any SNI (or none: `localhost` + loopback IPs).
#[allow(deprecated)]
pub fn server_config(ca: Arc<CertificateAuthority>) -> Arc<rustls::ServerConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver::new(ca)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}
