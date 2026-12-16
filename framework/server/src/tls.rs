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
//!
//! The CA carries X.509 name constraints: it can only vouch for Azure's domains,
//! `localhost`, `host.docker.internal`, loopback and private IP addresses. Whoever
//! gets hold of `ca-key.pem` therefore cannot use it to impersonate any other web
//! site to a machine that trusts the CA. A CA made by an older version, without
//! the constraints, is replaced on start.

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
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

/// How long a new CA is valid. It is replaced once fewer than [`CA_RENEW_DAYS`] remain.
const CA_DAYS: i64 = 5 * 365;
const CA_RENEW_DAYS: i64 = 400;
/// How long a leaf certificate is valid: within the 398 days browsers and Apple
/// platforms accept for a server certificate.
const LEAF_DAYS: i64 = 397;

/// The CA's validity: from yesterday (clock skew) until `days` from today, at midnight UTC.
fn set_validity(params: &mut CertificateParams, days: i64) {
    use chrono::Datelike;
    let day = |offset: i64| {
        let d = chrono::Utc::now().date_naive() + chrono::Duration::days(offset);
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    };
    params.not_before = day(-1);
    params.not_after = day(days);
}

/// The names the CA may vouch for. DNS constraints cover every subdomain.
fn name_constraints() -> NameConstraints {
    let mut permitted: Vec<GeneralSubtree> = crate::routing::AZURE_HOST_SUFFIXES
        .iter()
        .chain(&["host.docker.internal"])
        .map(|s| GeneralSubtree::DnsName((*s).to_string()))
        .collect();
    for (addr, prefix) in [
        ([127, 0, 0, 0], 8),     // loopback
        ([10, 0, 0, 0], 8),      // private networks (Docker, --bind on a LAN address)
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
        ([169, 254, 169, 254], 32), // the instance metadata endpoint
    ] {
        permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix(addr, prefix)));
    }
    permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(std::net::Ipv6Addr::LOCALHOST.octets(), 128)));
    NameConstraints { permitted_subtrees: permitted, excluded_subtrees: vec![] }
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Azure Emulator Local CA");
    dn.push(DnType::OrganizationName, "Azure Emulator");
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.name_constraints = Some(name_constraints());
    set_validity(&mut params, CA_DAYS);
    params
}

/// Why a CA found on disk is not used.
fn unusable(params: &CertificateParams) -> Option<&'static str> {
    if params.name_constraints.is_none() {
        return Some("it was made by an older version without name constraints, so it could vouch for any web site");
    }
    if params.not_after.unix_timestamp() < chrono::Utc::now().timestamp() + CA_RENEW_DAYS * 86_400 {
        return Some("it expires soon");
    }
    None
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
    /// absent, unreadable, without name constraints, or close to expiry.
    pub fn load_or_create(dir: &Path) -> Self {
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca-key.pem");
        let mut replaced = None;
        if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path)) {
            if let Ok(key) = KeyPair::from_pem(&key_pem) {
                if let Ok(params) = CertificateParams::from_ca_cert_pem(&cert_pem) {
                    match unusable(&params) {
                        // Re-sign the parsed parameters so we hold an rcgen Certificate for
                        // issuing; the DER clients trust stays the one on disk.
                        None => {
                            let der = pem_to_der(&cert_pem).unwrap_or_default();
                            return CertificateAuthority { params, key, cert_pem, cert_der: der };
                        }
                        Some(reason) => replaced = Some(reason),
                    }
                }
            }
        }
        let ca = Self::generate();
        if !dir.exists() && std::fs::create_dir_all(dir).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        // The key first: a new ca.pem must never sit beside the old key.
        let _ = std::fs::remove_file(&key_path);
        let _ = write_private(&key_path, &ca.key.serialize_pem());
        let _ = std::fs::write(&cert_path, &ca.cert_pem);
        if let Some(reason) = replaced {
            eprintln!(
                "warning: the emulator replaced its certificate authority ({}) because {reason}.\n\
                 \x20        Trust the new one again, and remove the old \"Azure Emulator Local CA\" from every trust store you added it to\n\
                 \x20        (on Windows, the Start menu's \"Trust the emulator certificate\" does both).",
                cert_path.display()
            );
        }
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
        set_validity(&mut params, LEAF_DAYS);
        if params.not_after.unix_timestamp() > self.params.not_after.unix_timestamp() {
            params.not_after = self.params.not_after;
        }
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

/// Write a file only its owner can read. On Unix the file is created with mode
/// 0600, so its contents are never readable by others, even for a moment.
pub(crate) fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        // A file that already exists keeps its mode: tighten it before writing.
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    options.open(path)?.write_all(contents.as_bytes())
}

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
        self.cache.lock().insert(name.to_string(), certified.clone());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("emulator-ca-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn new_authority_is_name_constrained_and_short_lived() {
        let ca = CertificateAuthority::generate();
        let parsed = CertificateParams::from_ca_cert_pem(ca.pem()).unwrap();
        let nc = parsed.name_constraints.expect("name constraints");
        assert!(nc.permitted_subtrees.contains(&GeneralSubtree::DnsName("windows.net".into())));
        assert!(nc.permitted_subtrees.contains(&GeneralSubtree::DnsName("localhost".into())));
        assert!(!nc.permitted_subtrees.iter().any(|s| matches!(s, GeneralSubtree::DnsName(n) if n.is_empty())));
        let years = (parsed.not_after.unix_timestamp() - chrono::Utc::now().timestamp()) / (365 * 86_400);
        assert!((4..=5).contains(&years), "{years}");
    }

    #[test]
    fn legacy_unconstrained_authority_is_replaced() {
        let dir = temp_dir();
        let mut old = CertificateParams::default();
        old.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        old.not_before = rcgen::date_time_ymd(2024, 1, 1);
        old.not_after = rcgen::date_time_ymd(2036, 1, 1);
        let old_key = KeyPair::generate().unwrap();
        let old_cert = old.self_signed(&old_key).unwrap();
        std::fs::write(dir.join("ca.pem"), old_cert.pem()).unwrap();
        std::fs::write(dir.join("ca-key.pem"), old_key.serialize_pem()).unwrap();

        let ca = CertificateAuthority::load_or_create(&dir);
        assert!(CertificateParams::from_ca_cert_pem(ca.pem()).unwrap().name_constraints.is_some());
        assert_ne!(std::fs::read_to_string(dir.join("ca-key.pem")).unwrap(), old_key.serialize_pem());
        assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), ca.pem());
        // The new authority is kept on the next start.
        assert_eq!(CertificateAuthority::load_or_create(&dir).pem(), ca.pem());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("ca-key.pem")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn leaves_stay_within_the_authority() {
        let ca = CertificateAuthority::generate();
        let (der, _) = ca.issue(&["myvault.vault.azure.net".into(), "*.vault.azure.net".into()]);
        let leaf = CertificateParams::from_ca_cert_der(&der.into()).unwrap();
        let days = (leaf.not_after.unix_timestamp() - chrono::Utc::now().timestamp()) / 86_400;
        assert!(days <= LEAF_DAYS, "{days}");
    }
}
