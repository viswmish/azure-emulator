// SPDX-License-Identifier: CC0-1.0

//! Request authentication: every credential a request carries is verified here,
//! before any service sees the request.
//!
//! With authentication on (the default, `-a on`), a credential that does not verify
//! is refused in the target service's own error format, and an anonymous request
//! reaches only what the service lets anonymous callers reach. With `-a off`, any
//! credential (or none) is accepted and the request carries [`Identity::Unverified`].
//!
//! Two kinds of secrets exist, as in the AWS emulator:
//!
//! * the emulator's own client credentials ([`Authenticator::client_credentials`]),
//!   which the identity endpoint exchanges for tokens and which are written to the
//!   emulator's home folder at boot, and
//! * keys a service hands out (`listKeys`), registered in the
//!   [`crate::keys::KeyDirectory`].

pub mod jwt;
pub mod other;
pub mod storage;

use crate::keys::KeyDirectory;
use crate::routing::RouteKey;
use crate::ServiceRequest;
use http::StatusCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub use jwt::{Claims, TokenIssuer};
pub use other::SbGrant;
pub use storage::{SasGrant, SasKind};

/// Who a request was authenticated as.
#[derive(Debug, Clone, PartialEq)]
pub enum Identity {
    Anonymous,
    /// Authentication is off: the request was not verified.
    Unverified,
    /// An Entra ID bearer token issued by this emulator.
    Bearer(Claims),
    StorageSharedKey { account: String },
    StorageSas(SasGrant),
    CosmosKey { read_only: bool },
    AppConfigKey { credential: String, read_only: bool },
    ServiceBusSas(SbGrant),
    EventGridKey,
}

impl Identity {
    /// The caller's object id when it is an Entra principal.
    pub fn oid(&self) -> Option<&str> {
        match self {
            Identity::Bearer(c) => Some(c.oid()),
            _ => None,
        }
    }

    pub fn is_anonymous(&self) -> bool {
        matches!(self, Identity::Anonymous)
    }
}

/// Whether a service lets an anonymous request through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRequirement {
    Required,
    /// Anonymous requests reach the service, which decides (public containers).
    Optional,
    /// The route needs no credential at all (identity endpoint, admin).
    None,
}

/// A refused credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailure {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    /// True when no credential was presented at all.
    pub missing: bool,
}

impl AuthFailure {
    pub fn new(status: StatusCode, code: &str, message: &str) -> Self {
        AuthFailure { status, code: code.into(), message: message.into(), missing: false }
    }

    pub fn missing(status: StatusCode, code: &str, message: &str) -> Self {
        AuthFailure { missing: true, ..Self::new(status, code, message) }
    }
}

/// The emulator's own service principal, exchanged at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCredentials {
    pub tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug)]
pub struct Authenticator {
    enabled: AtomicBool,
    issuer: Arc<TokenIssuer>,
    user_delegation_root: Vec<u8>,
    client: ClientCredentials,
}

impl Authenticator {
    pub fn new(enabled: bool) -> Self {
        let root: Vec<u8> = (0..32).map(|_| rand::random::<u8>()).collect();
        Authenticator {
            enabled: AtomicBool::new(enabled),
            issuer: Arc::new(TokenIssuer::generate()),
            user_delegation_root: root,
            client: ClientCredentials {
                tenant_id: crate::EMULATOR_TENANT_ID.into(),
                client_id: uuid::Uuid::new_v4().to_string(),
                client_secret: format!("emu~{}", crate::util::random_key(24).replace(['+', '/', '='], "")),
            },
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    pub fn issuer(&self) -> &Arc<TokenIssuer> {
        &self.issuer
    }

    pub fn client_credentials(&self) -> &ClientCredentials {
        &self.client
    }

    pub fn user_delegation_root(&self) -> &[u8] {
        &self.user_delegation_root
    }

    /// Verify whatever credential `req` carries. `authority` is the Host the request
    /// was addressed to (App Configuration signs it).
    pub fn authenticate(&self, req: &ServiceRequest, keys: &KeyDirectory) -> Result<Identity, AuthFailure> {
        let result = self.verify(req, keys);
        if self.enabled() {
            return result;
        }
        Ok(match result {
            Ok(Identity::Anonymous) | Err(_) => match bearer(req).and_then(TokenIssuer::peek) {
                Some(claims) => Identity::Bearer(claims),
                None => Identity::Unverified,
            },
            Ok(id) => id,
        })
    }

    fn verify(&self, req: &ServiceRequest, keys: &KeyDirectory) -> Result<Identity, AuthFailure> {
        let key = req.route.key;
        let auth = req.h("authorization").unwrap_or("").trim();
        let scheme = auth.split(' ').next().unwrap_or("");

        if let Some(token) = bearer(req) {
            if matches!(key, RouteKey::Cosmos) {
                // Cosmos DB carries AAD tokens as `type=aad&ver=1.0&sig=<jwt>`; a
                // plain bearer header is not part of its protocol.
            } else {
                return self.verify_bearer(req, token);
            }
        }
        match key {
            RouteKey::Blob | RouteKey::Queue | RouteKey::Table => {
                let sreq = storage::StorageRequest {
                    key,
                    method: &req.method,
                    raw_path: &req.full_path,
                    raw_query: req.uri.query(),
                    headers: &req.headers,
                    route_account: req.route.resource.as_deref(),
                };
                if scheme == "SharedKey" || scheme == "SharedKeyLite" {
                    return storage::verify_shared_key(&sreq, keys)
                        .map(|account| Identity::StorageSharedKey { account });
                }
                if storage::has_sas(req.uri.query()) {
                    let service_path = crate::util::percent_decode(&req.path);
                    let grant = storage::verify_sas(&sreq, &service_path, keys, &self.user_delegation_root)?;
                    let scheme = if req.origin.starts_with("https://") { "https" } else { "http" };
                    grant.check_restrictions(scheme, req.peer)?;
                    return Ok(Identity::StorageSas(grant));
                }
                if !auth.is_empty() {
                    return Err(AuthFailure::new(
                        StatusCode::FORBIDDEN,
                        "AuthenticationFailed",
                        "Server failed to authenticate the request. The Authorization header scheme is not supported.",
                    ));
                }
                Err(AuthFailure::missing(
                    StatusCode::UNAUTHORIZED,
                    "NoAuthenticationInformation",
                    "Server failed to authenticate the request. Please refer to the information in the www-authenticate header.",
                ))
            }
            RouteKey::Cosmos => {
                let decoded = crate::util::percent_decode(auth);
                if decoded.starts_with("type=aad") {
                    let token = decoded.split("sig=").nth(1).unwrap_or("");
                    return self.verify_jwt_for(req, token);
                }
                if auth.is_empty() {
                    return Err(AuthFailure::missing(
                        StatusCode::UNAUTHORIZED,
                        "Unauthorized",
                        "Required Header authorization is missing. Ensure a valid Authorization token is passed.",
                    ));
                }
                other::verify_cosmos(req.method.as_str(), &req.path, &req.headers, &req.resource(), keys)
                    .map(|read_only| Identity::CosmosKey { read_only })
            }
            RouteKey::AppConfig => {
                if scheme == "HMAC-SHA256" {
                    let authority = req.origin.split("://").nth(1).unwrap_or("");
                    let pq = req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                    return other::verify_appconfig(
                        req.method.as_str(),
                        pq,
                        authority,
                        &req.headers,
                        &req.body,
                        &req.resource(),
                        keys,
                    )
                    .map(|(credential, read_only)| Identity::AppConfigKey { credential, read_only });
                }
                Err(AuthFailure::missing(StatusCode::UNAUTHORIZED, "Unauthorized", "The request is not authenticated."))
            }
            RouteKey::ServiceBus => {
                if scheme == "SharedAccessSignature" {
                    return other::verify_servicebus_token(auth, &req.resource(), keys).map(Identity::ServiceBusSas);
                }
                Err(AuthFailure::missing(
                    StatusCode::UNAUTHORIZED,
                    "401",
                    "MissingToken: The authorization header was not found.",
                ))
            }
            RouteKey::EventGrid => {
                if req.h("aeg-sas-key").is_some() || req.h("aeg-sas-token").is_some() || scheme == "SharedAccessSignature" || scheme == "SharedAccessKey" {
                    return other::verify_eventgrid(&req.headers, &req.resource(), keys).map(|_| Identity::EventGridKey);
                }
                Err(AuthFailure::missing(StatusCode::UNAUTHORIZED, "Unauthorized", "The request is not authenticated."))
            }
            RouteKey::Arm => Err(AuthFailure::missing(
                StatusCode::UNAUTHORIZED,
                "AuthenticationFailed",
                "Authentication failed. The 'Authorization' header is missing.",
            )),
            RouteKey::KeyVault => Err(AuthFailure::missing(
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "AKV10000: Request is missing a Bearer or PoP token.",
            )),
            RouteKey::Identity | RouteKey::Imds | RouteKey::Admin | RouteKey::Unknown => Ok(Identity::Anonymous),
        }
    }

    fn verify_bearer(&self, req: &ServiceRequest, token: &str) -> Result<Identity, AuthFailure> {
        self.verify_jwt_for(req, token)
    }

    fn verify_jwt_for(&self, req: &ServiceRequest, token: &str) -> Result<Identity, AuthFailure> {
        let key = req.route.key;
        let (status, code) = match key {
            RouteKey::Arm => (StatusCode::UNAUTHORIZED, "InvalidAuthenticationToken"),
            RouteKey::Blob | RouteKey::Queue | RouteKey::Table => (StatusCode::FORBIDDEN, "AuthenticationFailed"),
            _ => (StatusCode::UNAUTHORIZED, "Unauthorized"),
        };
        let claims = self
            .issuer
            .verify(token)
            .map_err(|e| AuthFailure::new(status, code, &format!("The access token is invalid. {e}")))?;
        let aud = claims.audience().trim_end_matches('/').to_ascii_lowercase();
        if !audience_allowed(key, &aud, &req.origin, &req.resource()) {
            let code = if key == RouteKey::Arm { "InvalidAuthenticationTokenAudience" } else { code };
            return Err(AuthFailure::new(
                status,
                code,
                &format!(
                    "The access token has been obtained for wrong audience or resource '{}'. It should exactly match with one of the allowed audiences {}.",
                    claims.audience(),
                    allowed_audiences(key).join(", ")
                ),
            ));
        }
        Ok(Identity::Bearer(claims))
    }
}

/// The bearer token of a request, if it carries one.
pub fn bearer(req: &ServiceRequest) -> Option<&str> {
    let auth = req.h("authorization")?.trim();
    let (scheme, token) = auth.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("pop")).then_some(token.trim())
}

/// Audiences each route accepts, as printed in refusals.
pub fn allowed_audiences(key: RouteKey) -> Vec<&'static str> {
    match key {
        RouteKey::Arm => vec![
            "https://management.core.windows.net/",
            "https://management.core.windows.net",
            "https://management.azure.com/",
            "https://management.azure.com",
        ],
        RouteKey::Blob | RouteKey::Queue | RouteKey::Table => vec!["https://storage.azure.com"],
        RouteKey::KeyVault => vec!["https://vault.azure.net", "https://managedhsm.azure.net"],
        RouteKey::AppConfig => vec!["https://azconfig.io", "https://appconfig.azure.com"],
        RouteKey::Cosmos => vec!["https://cosmos.azure.com"],
        RouteKey::ServiceBus => vec!["https://servicebus.azure.net", "https://eventhubs.azure.net"],
        RouteKey::EventGrid => vec!["https://eventgrid.azure.net"],
        _ => vec![],
    }
}

fn audience_allowed(key: RouteKey, aud: &str, origin: &str, resource: &str) -> bool {
    if aud == origin.trim_end_matches('/').to_ascii_lowercase() {
        return true;
    }
    if allowed_audiences(key).iter().any(|a| a.trim_end_matches('/') == aud) {
        return true;
    }
    let host = aud.strip_prefix("https://").unwrap_or(aud);
    let resource = resource.to_ascii_lowercase();
    let label_ok = |label: &str| host.starts_with(&format!("{resource}.{label}.")) || host.contains(&format!(".{label}."));
    match key {
        RouteKey::Blob => label_ok("blob"),
        RouteKey::Queue => label_ok("queue"),
        RouteKey::Table => label_ok("table"),
        RouteKey::KeyVault => label_ok("vault") || host.starts_with("vault."),
        RouteKey::AppConfig => host.ends_with(".azconfig.io"),
        RouteKey::Cosmos => host.contains(".documents."),
        RouteKey::ServiceBus => host.contains(".servicebus."),
        RouteKey::EventGrid => host.contains(".eventgrid."),
        _ => false,
    }
}
