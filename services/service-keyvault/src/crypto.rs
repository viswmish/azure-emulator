// SPDX-License-Identifier: CC0-1.0

//! Key material and the Key Vault algorithms.

use crate::{KvError, KvResult};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use emulator_server::util::{b64url, b64url_decode};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::RngCore;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey, Pss};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P256K,
    P384,
    P521,
}

impl Curve {
    pub fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P256K => "P-256K",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    pub fn parse(s: &str) -> Option<Curve> {
        match s.to_ascii_uppercase().as_str() {
            "P-256" => Some(Curve::P256),
            "P-256K" | "SECP256K1" => Some(Curve::P256K),
            "P-384" => Some(Curve::P384),
            "P-521" => Some(Curve::P521),
            _ => None,
        }
    }

    fn coord_len(self) -> usize {
        match self {
            Curve::P256 | Curve::P256K => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }
}

/// Private key material.
#[derive(Clone)]
pub enum Material {
    Rsa(Box<RsaPrivateKey>),
    /// The private scalar, big-endian.
    Ec(Curve, Vec<u8>),
    Oct(Vec<u8>),
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Material::Rsa(k) => write!(f, "Rsa({} bits)", k.size() * 8),
            Material::Ec(c, _) => write!(f, "Ec({})", c.name()),
            Material::Oct(k) => write!(f, "Oct({} bits)", k.len() * 8),
        }
    }
}

/// The operating system's random number generator, as RustCrypto's key
/// generation, encryption and PSS signing take it.
fn os_rng() -> rsa::rand_core::UnwrapErr<getrandom::SysRng> {
    rsa::rand_core::UnwrapErr(getrandom::SysRng)
}

/// The minimal big-endian bytes of an integer, as JWKs carry them.
fn be(n: &BoxedUint) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].to_vec()
}

fn uint(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
}

fn bad(msg: impl Into<String>) -> KvError {
    KvError::bad(msg)
}

fn b64u(v: &Value, field: &str) -> KvResult<Vec<u8>> {
    let s = v.get(field).and_then(Value::as_str).ok_or_else(|| bad(format!("JSON Web Key: the '{field}' property is required.")))?;
    b64url_decode(s).ok_or_else(|| bad(format!("JSON Web Key: '{field}' is not base64url.")))
}

/// Left-pad a big-endian integer to `len` bytes.
fn pad(bytes: Vec<u8>, len: usize) -> Vec<u8> {
    if bytes.len() >= len {
        return bytes[bytes.len() - len..].to_vec();
    }
    let mut out = vec![0u8; len - bytes.len()];
    out.extend(bytes);
    out
}

macro_rules! ec_public {
    ($crate_:ident, $d:expr) => {{
        use $crate_::elliptic_curve::sec1::ToSec1Point;
        let sk = $crate_::SecretKey::from_slice($d).map_err(|_| bad("Invalid EC private key."))?;
        let pt = sk.public_key().to_sec1_point(false);
        (pt.x().map(|x| x.to_vec()).unwrap_or_default(), pt.y().map(|y| y.to_vec()).unwrap_or_default())
    }};
}

macro_rules! ec_pkcs8 {
    ($crate_:ident, $d:expr) => {{
        let sk = $crate_::SecretKey::from_slice($d).map_err(|_| bad("Invalid EC private key."))?;
        sk.to_pkcs8_der().map_err(|_| bad("Cannot encode the EC key."))?.as_bytes().to_vec()
    }};
}

impl Material {
    pub fn generate_rsa(bits: usize) -> KvResult<Material> {
        if ![2048, 3072, 4096].contains(&bits) {
            return Err(bad(format!("Invalid key size {bits}: RSA keys must be 2048, 3072 or 4096 bits.")));
        }
        let k = RsaPrivateKey::new(&mut os_rng(), bits).map_err(|e| bad(format!("RSA key generation failed: {e}")))?;
        Ok(Material::Rsa(Box::new(k)))
    }

    pub fn generate_ec(curve: Curve) -> KvResult<Material> {
        use rsa::Generate;
        let mut rng = os_rng();
        let d = match curve {
            Curve::P256 => p256::SecretKey::generate_from_rng(&mut rng).to_bytes().to_vec(),
            Curve::P256K => k256::SecretKey::generate_from_rng(&mut rng).to_bytes().to_vec(),
            Curve::P384 => p384::SecretKey::generate_from_rng(&mut rng).to_bytes().to_vec(),
            Curve::P521 => p521::SecretKey::generate_from_rng(&mut rng).to_bytes().to_vec(),
        };
        Ok(Material::Ec(curve, d))
    }

    pub fn generate_oct(bits: usize) -> KvResult<Material> {
        if ![128, 192, 256].contains(&bits) {
            return Err(bad(format!("Invalid key size {bits}: symmetric keys must be 128, 192 or 256 bits.")));
        }
        let mut k = vec![0u8; bits / 8];
        rand::thread_rng().fill_bytes(&mut k);
        Ok(Material::Oct(k))
    }

    pub fn kty(&self, hsm: bool) -> String {
        let base = match self {
            Material::Rsa(_) => "RSA",
            Material::Ec(..) => "EC",
            Material::Oct(_) => "oct",
        };
        if hsm { format!("{base}-HSM") } else { base.to_string() }
    }

    pub fn default_ops(&self) -> Vec<String> {
        let ops: &[&str] = match self {
            Material::Rsa(_) => &["encrypt", "decrypt", "sign", "verify", "wrapKey", "unwrapKey"],
            Material::Ec(..) => &["sign", "verify"],
            Material::Oct(_) => &["encrypt", "decrypt", "wrapKey", "unwrapKey"],
        };
        ops.iter().map(|s| s.to_string()).collect()
    }

    /// The public JWK (`private` adds the private parts, for backups and export).
    pub fn jwk(&self, private: bool) -> KvResult<Value> {
        Ok(match self {
            Material::Rsa(k) => {
                let mut o = json!({ "n": b64url(be(k.n())), "e": b64url(be(k.e())) });
                if private {
                    let primes = k.primes();
                    o["d"] = json!(b64url(be(k.d())));
                    if primes.len() >= 2 {
                        o["p"] = json!(b64url(be(&primes[0])));
                        o["q"] = json!(b64url(be(&primes[1])));
                    }
                    if let Some(dp) = k.dp() {
                        o["dp"] = json!(b64url(be(dp)));
                    }
                    if let Some(dq) = k.dq() {
                        o["dq"] = json!(b64url(be(dq)));
                    }
                    if let Some(qi) = k.crt_coefficient() {
                        o["qi"] = json!(b64url(be(&qi)));
                    }
                }
                o
            }
            Material::Ec(c, d) => {
                let (x, y) = match c {
                    Curve::P256 => ec_public!(p256, d),
                    Curve::P256K => ec_public!(k256, d),
                    Curve::P384 => ec_public!(p384, d),
                    Curve::P521 => ec_public!(p521, d),
                };
                let mut o = json!({ "crv": c.name(), "x": b64url(pad(x, c.coord_len())), "y": b64url(pad(y, c.coord_len())) });
                if private {
                    o["d"] = json!(b64url(pad(d.clone(), c.coord_len())));
                }
                o
            }
            Material::Oct(k) => {
                if private {
                    json!({ "k": b64url(k) })
                } else {
                    json!({})
                }
            }
        })
    }

    /// Import a private JWK (`kty`, plus `n`/`e`/`d`/`p`/`q`, `crv`/`d`, or `k`).
    pub fn from_jwk(jwk: &Value) -> KvResult<Material> {
        let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or("").to_ascii_uppercase();
        let kty = kty.trim_end_matches("-HSM");
        match kty {
            "RSA" => {
                let n = uint(&b64u(jwk, "n")?);
                let e = uint(&b64u(jwk, "e")?);
                let d = uint(&b64u(jwk, "d").map_err(|_| bad("Only private keys can be imported: 'd' is required."))?);
                let primes = match (b64u(jwk, "p"), b64u(jwk, "q")) {
                    (Ok(p), Ok(q)) => vec![uint(&p), uint(&q)],
                    _ => vec![],
                };
                if primes.is_empty() {
                    return Err(bad("RSA keys must be imported with their primes p and q."));
                }
                let k = RsaPrivateKey::from_components(n, e, d, primes).map_err(|e| bad(format!("Invalid RSA key: {e}")))?;
                Ok(Material::Rsa(Box::new(k)))
            }
            "EC" => {
                let crv = jwk.get("crv").and_then(Value::as_str).and_then(Curve::parse).ok_or_else(|| bad("Unsupported or missing curve."))?;
                let d = b64u(jwk, "d").map_err(|_| bad("Only private keys can be imported: 'd' is required."))?;
                let m = Material::Ec(crv, pad(d, crv.coord_len()));
                m.jwk(false)?; // validates the scalar
                Ok(m)
            }
            "OCT" => {
                let k = b64u(jwk, "k")?;
                if ![16, 24, 32].contains(&k.len()) {
                    return Err(bad("Symmetric keys must be 128, 192 or 256 bits."));
                }
                Ok(Material::Oct(k))
            }
            other => Err(bad(format!("Unsupported key type '{other}'."))),
        }
    }

    pub fn to_pkcs8(&self) -> KvResult<Vec<u8>> {
        Ok(match self {
            Material::Rsa(k) => k.to_pkcs8_der().map_err(|_| bad("Cannot encode the RSA key."))?.as_bytes().to_vec(),
            Material::Ec(c, d) => match c {
                Curve::P256 => ec_pkcs8!(p256, d),
                Curve::P256K => ec_pkcs8!(k256, d),
                Curve::P384 => ec_pkcs8!(p384, d),
                Curve::P521 => return Err(bad("P-521 keys cannot back certificates in the Azure emulator.")),
            },
            Material::Oct(_) => return Err(bad("Symmetric keys have no PKCS#8 form.")),
        })
    }

    pub fn from_pkcs8(der: &[u8]) -> KvResult<Material> {
        if let Ok(k) = RsaPrivateKey::from_pkcs8_der(der) {
            return Ok(Material::Rsa(Box::new(k)));
        }
        if let Ok(k) = p256::SecretKey::from_pkcs8_der(der) {
            return Ok(Material::Ec(Curve::P256, k.to_bytes().to_vec()));
        }
        if let Ok(k) = p384::SecretKey::from_pkcs8_der(der) {
            return Ok(Material::Ec(Curve::P384, k.to_bytes().to_vec()));
        }
        if let Ok(k) = k256::SecretKey::from_pkcs8_der(der) {
            return Ok(Material::Ec(Curve::P256K, k.to_bytes().to_vec()));
        }
        if let Ok(k) = p521::SecretKey::from_pkcs8_der(der) {
            return Ok(Material::Ec(Curve::P521, k.to_bytes().to_vec()));
        }
        Err(bad("The private key is not a supported PKCS#8 RSA or EC key."))
    }

    /// From PEM: PKCS#8, PKCS#1 RSA, or SEC1 EC.
    pub fn from_pem(pem: &str) -> KvResult<Material> {
        let block = |label: &str| -> Option<Vec<u8>> {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let start = pem.find(&begin)? + begin.len();
            let stop = pem[start..].find(&end)? + start;
            let b64: String = pem[start..stop].chars().filter(|c| !c.is_whitespace()).collect();
            emulator_server::util::b64_decode(&b64)
        };
        if let Some(der) = block("PRIVATE KEY") {
            return Self::from_pkcs8(&der);
        }
        if let Some(der) = block("RSA PRIVATE KEY") {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            return RsaPrivateKey::from_pkcs1_der(&der).map(|k| Material::Rsa(Box::new(k))).map_err(|_| bad("Invalid RSA private key."));
        }
        if let Some(der) = block("EC PRIVATE KEY") {
            if let Ok(k) = p256::SecretKey::from_sec1_der(&der) {
                return Ok(Material::Ec(Curve::P256, k.to_bytes().to_vec()));
            }
            if let Ok(k) = p384::SecretKey::from_sec1_der(&der) {
                return Ok(Material::Ec(Curve::P384, k.to_bytes().to_vec()));
            }
            return Err(bad("Unsupported EC private key."));
        }
        Err(bad("No private key found in the PEM."))
    }

    pub fn rsa_public(&self) -> Option<RsaPublicKey> {
        match self {
            Material::Rsa(k) => Some(k.to_public_key()),
            _ => None,
        }
    }

    pub fn key_size(&self) -> Option<usize> {
        match self {
            Material::Rsa(k) => Some(k.size() * 8),
            Material::Oct(k) => Some(k.len() * 8),
            _ => None,
        }
    }

    pub fn curve(&self) -> Option<Curve> {
        match self {
            Material::Ec(c, _) => Some(*c),
            _ => None,
        }
    }
}

fn unsupported(alg: &str) -> KvError {
    bad(format!("The algorithm '{alg}' is not supported for this key."))
}

/// Result of an encryption: ciphertext plus the AES-GCM parameters.
pub struct Encrypted {
    pub value: Vec<u8>,
    pub iv: Option<Vec<u8>>,
    pub tag: Option<Vec<u8>>,
}

fn aes_gcm_encrypt(key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8]) -> KvResult<(Vec<u8>, Vec<u8>)> {
    let nonce = aes_gcm::Nonce::from_slice(iv);
    let payload = Payload { msg: pt, aad };
    let out = match key.len() {
        16 => aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| bad("bad key"))?.encrypt(nonce, payload),
        24 => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(key).map_err(|_| bad("bad key"))?.encrypt(nonce, payload),
        32 => aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| bad("bad key"))?.encrypt(nonce, payload),
        _ => return Err(bad("bad key length")),
    }
    .map_err(|_| bad("Encryption failed."))?;
    let (ct, tag) = out.split_at(out.len() - 16);
    Ok((ct.to_vec(), tag.to_vec()))
}

fn aes_gcm_decrypt(key: &[u8], iv: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]) -> KvResult<Vec<u8>> {
    let nonce = aes_gcm::Nonce::from_slice(iv);
    let mut buf = ct.to_vec();
    buf.extend_from_slice(tag);
    let payload = Payload { msg: &buf, aad };
    match key.len() {
        16 => aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| bad("bad key"))?.decrypt(nonce, payload),
        24 => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(key).map_err(|_| bad("bad key"))?.decrypt(nonce, payload),
        32 => aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| bad("bad key"))?.decrypt(nonce, payload),
        _ => return Err(bad("bad key length")),
    }
    .map_err(|_| bad("Decryption failed: the ciphertext or authentication tag is invalid."))
}

fn gcm_bits(alg: &str) -> Option<usize> {
    match alg {
        "A128GCM" => Some(16),
        "A192GCM" => Some(24),
        "A256GCM" => Some(32),
        _ => None,
    }
}

impl Material {
    pub fn encrypt(&self, alg: &str, pt: &[u8], iv: Option<Vec<u8>>, aad: &[u8]) -> KvResult<Encrypted> {
        match (self, alg) {
            (Material::Rsa(k), _) => {
                let pk = k.to_public_key();
                let mut rng = os_rng();
                let ct = match alg {
                    "RSA-OAEP" => pk.encrypt(&mut rng, Oaep::<sha1::Sha1>::new(), pt),
                    "RSA-OAEP-256" => pk.encrypt(&mut rng, Oaep::<Sha256>::new(), pt),
                    "RSA1_5" => pk.encrypt(&mut rng, Pkcs1v15Encrypt, pt),
                    _ => return Err(unsupported(alg)),
                }
                .map_err(|e| bad(format!("Encryption failed: {e}")))?;
                Ok(Encrypted { value: ct, iv: None, tag: None })
            }
            (Material::Oct(key), a) if gcm_bits(a) == Some(key.len()) => {
                let iv = iv.unwrap_or_else(|| {
                    let mut v = vec![0u8; 12];
                    rand::thread_rng().fill_bytes(&mut v);
                    v
                });
                if iv.len() != 12 {
                    return Err(bad("AES-GCM needs a 12-byte iv."));
                }
                let (ct, tag) = aes_gcm_encrypt(key, &iv, aad, pt)?;
                Ok(Encrypted { value: ct, iv: Some(iv), tag: Some(tag) })
            }
            _ => Err(unsupported(alg)),
        }
    }

    pub fn decrypt(&self, alg: &str, ct: &[u8], iv: Option<&[u8]>, aad: &[u8], tag: Option<&[u8]>) -> KvResult<Vec<u8>> {
        match (self, alg) {
            (Material::Rsa(k), _) => match alg {
                "RSA-OAEP" => k.decrypt(Oaep::<sha1::Sha1>::new(), ct),
                "RSA-OAEP-256" => k.decrypt(Oaep::<Sha256>::new(), ct),
                "RSA1_5" => k.decrypt(Pkcs1v15Encrypt, ct),
                _ => return Err(unsupported(alg)),
            }
            .map_err(|_| bad("Decryption failed.")),
            (Material::Oct(key), a) if gcm_bits(a) == Some(key.len()) => {
                let iv = iv.ok_or_else(|| bad("AES-GCM decryption needs the iv."))?;
                let tag = tag.ok_or_else(|| bad("AES-GCM decryption needs the authentication tag."))?;
                aes_gcm_decrypt(key, iv, aad, ct, tag)
            }
            _ => Err(unsupported(alg)),
        }
    }

    pub fn wrap(&self, alg: &str, key: &[u8]) -> KvResult<Vec<u8>> {
        match (self, alg) {
            (Material::Rsa(_), _) => self.encrypt(alg, key, None, &[]).map(|e| e.value),
            (Material::Oct(k), "A128KW" | "A192KW" | "A256KW") => {
                let want = match alg {
                    "A128KW" => 16,
                    "A192KW" => 24,
                    _ => 32,
                };
                if k.len() != want {
                    return Err(unsupported(alg));
                }
                let out = match k.len() {
                    16 => aes_kw::KekAes128::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.wrap_vec(key),
                    24 => aes_kw::KekAes192::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.wrap_vec(key),
                    _ => aes_kw::KekAes256::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.wrap_vec(key),
                };
                out.map_err(|_| bad("Key wrap failed: the key to wrap must be a multiple of 8 bytes."))
            }
            _ => Err(unsupported(alg)),
        }
    }

    pub fn unwrap(&self, alg: &str, wrapped: &[u8]) -> KvResult<Vec<u8>> {
        match (self, alg) {
            (Material::Rsa(_), _) => self.decrypt(alg, wrapped, None, &[], None),
            (Material::Oct(k), "A128KW" | "A192KW" | "A256KW") => {
                let out = match k.len() {
                    16 => aes_kw::KekAes128::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.unwrap_vec(wrapped),
                    24 => aes_kw::KekAes192::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.unwrap_vec(wrapped),
                    _ => aes_kw::KekAes256::try_from(k.as_slice()).map_err(|_| bad("bad key"))?.unwrap_vec(wrapped),
                };
                out.map_err(|_| bad("Key unwrap failed."))
            }
            _ => Err(unsupported(alg)),
        }
    }

    /// Sign a digest.
    pub fn sign(&self, alg: &str, digest: &[u8]) -> KvResult<Vec<u8>> {
        let want = digest_len(alg).ok_or_else(|| unsupported(alg))?;
        if digest.len() != want {
            return Err(bad(format!("The digest for {alg} must be {want} bytes long.")));
        }
        let mut rng = os_rng();
        match (self, alg) {
            (Material::Rsa(k), "RS256") => k.sign(Pkcs1v15Sign::new::<Sha256>(), digest),
            (Material::Rsa(k), "RS384") => k.sign(Pkcs1v15Sign::new::<Sha384>(), digest),
            (Material::Rsa(k), "RS512") => k.sign(Pkcs1v15Sign::new::<Sha512>(), digest),
            (Material::Rsa(k), "PS256") => k.sign_with_rng(&mut rng, Pss::<Sha256>::new(), digest),
            (Material::Rsa(k), "PS384") => k.sign_with_rng(&mut rng, Pss::<Sha384>::new(), digest),
            (Material::Rsa(k), "PS512") => k.sign_with_rng(&mut rng, Pss::<Sha512>::new(), digest),
            (Material::Ec(c, d), _) => return ec_sign(*c, d, alg, digest),
            _ => return Err(unsupported(alg)),
        }
        .map_err(|e| bad(format!("Signing failed: {e}")))
    }

    pub fn verify(&self, alg: &str, digest: &[u8], sig: &[u8]) -> KvResult<bool> {
        match (self, alg) {
            (Material::Rsa(k), _) => {
                let pk = k.to_public_key();
                let r = match alg {
                    "RS256" => pk.verify(Pkcs1v15Sign::new::<Sha256>(), digest, sig),
                    "RS384" => pk.verify(Pkcs1v15Sign::new::<Sha384>(), digest, sig),
                    "RS512" => pk.verify(Pkcs1v15Sign::new::<Sha512>(), digest, sig),
                    "PS256" => pk.verify(Pss::<Sha256>::new(), digest, sig),
                    "PS384" => pk.verify(Pss::<Sha384>::new(), digest, sig),
                    "PS512" => pk.verify(Pss::<Sha512>::new(), digest, sig),
                    _ => return Err(unsupported(alg)),
                };
                Ok(r.is_ok())
            }
            (Material::Ec(c, d), _) => ec_verify(*c, d, alg, digest, sig),
            _ => Err(unsupported(alg)),
        }
    }
}

pub fn digest_len(alg: &str) -> Option<usize> {
    match alg {
        "RS256" | "PS256" | "ES256" | "ES256K" => Some(32),
        "RS384" | "PS384" | "ES384" => Some(48),
        "RS512" | "PS512" | "ES512" => Some(64),
        _ => None,
    }
}

/// Hash `data` for `alg` (for local verification in tests and the `digest` helpers).
pub fn hash_for(alg: &str, data: &[u8]) -> Vec<u8> {
    match digest_len(alg) {
        Some(48) => Sha384::digest(data).to_vec(),
        Some(64) => Sha512::digest(data).to_vec(),
        _ => Sha256::digest(data).to_vec(),
    }
}

fn curve_for_alg(alg: &str) -> Option<Curve> {
    match alg {
        "ES256" => Some(Curve::P256),
        "ES256K" => Some(Curve::P256K),
        "ES384" => Some(Curve::P384),
        "ES512" => Some(Curve::P521),
        _ => None,
    }
}

macro_rules! ec_sign_with {
    ($crate_:ident, $d:expr, $digest:expr) => {{
        use $crate_::ecdsa::signature::hazmat::PrehashSigner;
        let sk = $crate_::ecdsa::SigningKey::from_slice($d).map_err(|_| bad("Invalid EC key."))?;
        let sig: $crate_::ecdsa::Signature = sk.sign_prehash($digest).map_err(|e| bad(format!("Signing failed: {e}")))?;
        sig.to_bytes().to_vec()
    }};
}

macro_rules! ec_verify_with {
    ($crate_:ident, $d:expr, $digest:expr, $sig:expr) => {{
        use $crate_::ecdsa::signature::hazmat::PrehashVerifier;
        let sk = $crate_::ecdsa::SigningKey::from_slice($d).map_err(|_| bad("Invalid EC key."))?;
        let vk = $crate_::ecdsa::VerifyingKey::from(&sk);
        match $crate_::ecdsa::Signature::from_slice($sig) {
            Ok(s) => vk.verify_prehash($digest, &s).is_ok(),
            Err(_) => false,
        }
    }};
}

fn ec_sign(c: Curve, d: &[u8], alg: &str, digest: &[u8]) -> KvResult<Vec<u8>> {
    if curve_for_alg(alg) != Some(c) {
        return Err(unsupported(alg));
    }
    Ok(match c {
        Curve::P256 => ec_sign_with!(p256, d, digest),
        Curve::P256K => ec_sign_with!(k256, d, digest),
        Curve::P384 => ec_sign_with!(p384, d, digest),
        Curve::P521 => {
            use p521::ecdsa::signature::hazmat::PrehashSigner;
            let sk = p521::ecdsa::SigningKey::from_slice(d).map_err(|_| bad("Invalid EC key."))?;
            let sig: p521::ecdsa::Signature = sk.sign_prehash(digest).map_err(|e| bad(format!("Signing failed: {e}")))?;
            sig.to_bytes().to_vec()
        }
    })
}

fn ec_verify(c: Curve, d: &[u8], alg: &str, digest: &[u8], sig: &[u8]) -> KvResult<bool> {
    if curve_for_alg(alg) != Some(c) {
        return Err(unsupported(alg));
    }
    Ok(match c {
        Curve::P256 => ec_verify_with!(p256, d, digest, sig),
        Curve::P256K => ec_verify_with!(k256, d, digest, sig),
        Curve::P384 => ec_verify_with!(p384, d, digest, sig),
        Curve::P521 => {
            use p521::ecdsa::signature::hazmat::PrehashVerifier;
            let sk = p521::ecdsa::SigningKey::from_slice(d).map_err(|_| bad("Invalid EC key."))?;
            let vk = p521::ecdsa::VerifyingKey::from(&sk);
            match p521::ecdsa::Signature::from_slice(sig) {
                Ok(s) => vk.verify_prehash(digest, &s).is_ok(),
                Err(_) => false,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_roundtrip() {
        for (curve, alg) in [(Curve::P256, "ES256"), (Curve::P384, "ES384"), (Curve::P256K, "ES256K"), (Curve::P521, "ES512")] {
            let m = Material::generate_ec(curve).unwrap();
            let digest = hash_for(alg, b"hello");
            let sig = m.sign(alg, &digest).unwrap();
            assert!(m.verify(alg, &digest, &sig).unwrap());
            assert!(!m.verify(alg, &hash_for(alg, b"other"), &sig).unwrap());
            let jwk = m.jwk(true).unwrap();
            let mut jwk2 = jwk.clone();
            jwk2["kty"] = json!("EC");
            let back = Material::from_jwk(&jwk2).unwrap();
            assert_eq!(back.jwk(false).unwrap(), m.jwk(false).unwrap());
        }
    }

    #[test]
    fn aes() {
        let m = Material::generate_oct(256).unwrap();
        let e = m.encrypt("A256GCM", b"secret", None, b"aad").unwrap();
        assert_eq!(m.decrypt("A256GCM", &e.value, e.iv.as_deref(), b"aad", e.tag.as_deref()).unwrap(), b"secret");
        let w = m.wrap("A256KW", &[7u8; 32]).unwrap();
        assert_eq!(m.unwrap("A256KW", &w).unwrap(), vec![7u8; 32]);
    }

    #[test]
    fn rsa_roundtrip() {
        let m = Material::generate_rsa(2048).unwrap();
        assert_eq!(m.key_size(), Some(2048));
        for alg in ["RSA-OAEP", "RSA-OAEP-256", "RSA1_5"] {
            let e = m.encrypt(alg, b"secret", None, &[]).unwrap();
            assert_eq!(m.decrypt(alg, &e.value, None, &[], None).unwrap(), b"secret", "{alg}");
        }
        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            let digest = hash_for(alg, b"hello");
            let sig = m.sign(alg, &digest).unwrap();
            assert!(m.verify(alg, &digest, &sig).unwrap(), "{alg}");
            assert!(!m.verify(alg, &hash_for(alg, b"other"), &sig).unwrap(), "{alg}");
        }
        // Export and import the private JWK; the public parts survive, and the
        // imported key decrypts what the original encrypted.
        let mut jwk = m.jwk(true).unwrap();
        for f in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
            assert!(jwk[f].as_str().is_some_and(|v| !v.is_empty()), "{f}");
        }
        assert_eq!(b64url_decode(jwk["e"].as_str().unwrap()).unwrap(), vec![1, 0, 1]);
        jwk["kty"] = json!("RSA");
        let back = Material::from_jwk(&jwk).unwrap();
        assert_eq!(back.jwk(false).unwrap(), m.jwk(false).unwrap());
        let e = m.encrypt("RSA-OAEP-256", b"moved", None, &[]).unwrap();
        assert_eq!(back.decrypt("RSA-OAEP-256", &e.value, None, &[], None).unwrap(), b"moved");
        // PKCS#8 round trip.
        let der = m.to_pkcs8().unwrap();
        assert_eq!(Material::from_pkcs8(&der).unwrap().jwk(false).unwrap(), m.jwk(false).unwrap());
    }

}
