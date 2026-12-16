// SPDX-License-Identifier: CC0-1.0

//! Entra ID access tokens: RS256 JWTs the emulator's identity endpoint issues and
//! every service verifies.
//!
//! The signing key is generated per process (per emulator in embedded mode) and
//! published at the tenant's JWKS URI, so a client that validates tokens itself can.

use crate::util::{b64url, b64url_decode};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use serde_json::{json, Value};

/// The minimal big-endian bytes of a key component, as JWKs carry them.
fn be_bytes(n: &rsa::BoxedUint) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].to_vec()
}

pub struct TokenIssuer {
    signing: SigningKey<sha2::Sha256>,
    verifying: VerifyingKey<sha2::Sha256>,
    public: PublicKey,
    kid: String,
}

impl std::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenIssuer").field("kid", &self.kid).finish_non_exhaustive()
    }
}

/// Claims of a verified token.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    pub raw: Value,
}

impl Claims {
    pub fn str(&self, name: &str) -> Option<&str> {
        self.raw.get(name).and_then(Value::as_str)
    }
    pub fn audience(&self) -> &str {
        self.str("aud").unwrap_or("")
    }
    /// The principal's object id.
    pub fn oid(&self) -> &str {
        self.str("oid").unwrap_or("")
    }
    pub fn tenant(&self) -> &str {
        self.str("tid").unwrap_or(crate::EMULATOR_TENANT_ID)
    }
}

impl TokenIssuer {
    pub fn generate() -> Self {
        let private = PrivateKey::new(&mut getrandom::SysRng, 2048).expect("generate RSA signing key");
        let public = private.to_public_key();
        let kid = crate::util::b64url(&crate::util::sha256(&be_bytes(public.n()))[..12]);
        TokenIssuer {
            signing: SigningKey::<sha2::Sha256>::new(private),
            verifying: VerifyingKey::<sha2::Sha256>::new(public.clone()),
            public,
            kid,
        }
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The JWKS document published for the tenant.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "x5t": self.kid,
            "n": b64url(be_bytes(self.public.n())),
            "e": b64url(be_bytes(self.public.e())),
            "issuer": format!("https://login.microsoftonline.com/{}/v2.0", crate::EMULATOR_TENANT_ID),
        }]})
    }

    /// Sign `claims` as a compact JWS.
    pub fn issue(&self, claims: &Value) -> String {
        let header = json!({ "typ": "JWT", "alg": "RS256", "kid": self.kid, "x5t": self.kid });
        let signing_input = format!(
            "{}.{}",
            b64url(serde_json::to_vec(&header).unwrap_or_default()),
            b64url(serde_json::to_vec(claims).unwrap_or_default())
        );
        let sig: Signature = self.signing.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64url(sig.to_bytes()))
    }

    /// Verify signature and lifetime. Audience is the caller's to check.
    pub fn verify(&self, token: &str) -> Result<Claims, String> {
        let mut parts = token.trim().split('.');
        let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err("the token is not a compact JWT".into());
        };
        let sig_bytes = b64url_decode(s).ok_or("the token signature is not base64url")?;
        let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| "malformed token signature")?;
        self.verifying
            .verify(format!("{h}.{p}").as_bytes(), &sig)
            .map_err(|_| "the token signature is invalid; it was not issued by this emulator".to_string())?;
        let payload = b64url_decode(p).ok_or("the token payload is not base64url")?;
        let raw: Value = serde_json::from_slice(&payload).map_err(|_| "the token payload is not JSON")?;
        let now = chrono::Utc::now().timestamp();
        if let Some(exp) = raw.get("exp").and_then(Value::as_i64) {
            if now > exp + 300 {
                return Err(format!("Lifetime validation failed, the token is expired (exp {exp})"));
            }
        }
        if let Some(nbf) = raw.get("nbf").and_then(Value::as_i64) {
            if now + 300 < nbf {
                return Err("Lifetime validation failed, the token is not yet valid".into());
            }
        }
        Ok(Claims { raw })
    }

    /// Decode the claims of a token without verifying it (used when authentication
    /// is off, to still learn who a caller claims to be).
    pub fn peek(token: &str) -> Option<Claims> {
        let p = token.split('.').nth(1)?;
        let raw = serde_json::from_slice(&b64url_decode(p)?).ok()?;
        Some(Claims { raw })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify() {
        let issuer = TokenIssuer::generate();
        let now = chrono::Utc::now().timestamp();
        let tok = issuer.issue(&json!({"aud": "https://vault.azure.net", "exp": now + 3600, "oid": "x"}));
        let claims = issuer.verify(&tok).unwrap();
        assert_eq!(claims.audience(), "https://vault.azure.net");
        let other = TokenIssuer::generate();
        assert!(other.verify(&tok).is_err());
        let expired = issuer.issue(&json!({"exp": now - 4000}));
        assert!(issuer.verify(&expired).is_err());
    }
}
