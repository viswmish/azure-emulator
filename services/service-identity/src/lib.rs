// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! Microsoft Entra ID, as far as an SDK needs it to get tokens:
//!
//! * OpenID Connect discovery (`/{tenant}/v2.0/.well-known/openid-configuration`),
//!   MSAL instance discovery (`/common/discovery/instance`) and the JWKS;
//! * the token endpoint (`/{tenant}/oauth2/v2.0/token` and the v1
//!   `/{tenant}/oauth2/token`) for the client-credentials, password and refresh-token
//!   grants — `ClientSecretCredential`, `EnvironmentCredential`,
//!   `UsernamePasswordCredential` and `DefaultAzureCredential` work against it;
//! * managed identity: the IMDS endpoint (`/metadata/identity/oauth2/token`) and the
//!   App Service endpoint (`IDENTITY_ENDPOINT` = `<emulator>/msi/token`).
//!
//! Tokens are RS256 JWTs signed with this emulator's key, with the audience the
//! caller's scope names; every service verifies them and checks the audience.
//! With authentication on, the client secret must be the one this run minted (see
//! `<home>/<port>/emulator_credentials`); with it off, any secret is accepted.

use async_trait::async_trait;
use emulator_server::auth::Authenticator;
use emulator_server::{
    json_response, AuthRequirement, EmulatedService, Response, RouteKey, ServiceRequest,
    EMULATOR_SUBSCRIPTION_ID, EMULATOR_TENANT_ID,
};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;

/// Lifetime of issued tokens.
pub const TOKEN_LIFETIME_SECS: i64 = 3600;
/// The username `UsernamePasswordCredential` signs in with (password: the client
/// secret).
pub const EMULATOR_USER: &str = "emulator@emulator.onmicrosoft.com";
/// The principal id managed identity tokens carry.
pub const MANAGED_IDENTITY_PRINCIPAL_ID: &str = "00000000-0000-0000-0000-0000000000a1";
pub const MANAGED_IDENTITY_CLIENT_ID: &str = "00000000-0000-0000-0000-0000000000a2";

pub struct Service {
    engine: Arc<InMemoryEngine>,
}


impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        Service { engine }
    }

    fn auth(&self) -> Arc<Authenticator> {
        emulator_server::router::authenticator(&self.engine)
    }
}

/// The object id of a client application's service principal (stable per client id).
pub fn principal_oid(client_id: &str) -> String {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, client_id.as_bytes()).to_string()
}

fn oauth_error(status: StatusCode, error: &str, code: u32, description: &str) -> Response {
    let now = chrono::Utc::now();
    json_response(
        status,
        &json!({
            "error": error,
            "error_description": format!("AADSTS{code}: {description}\r\nTrace ID: {}\r\nCorrelation ID: {}\r\nTimestamp: {}",
                uuid::Uuid::new_v4(), uuid::Uuid::new_v4(), now.format("%Y-%m-%d %H:%M:%SZ")),
            "error_codes": [code],
            "timestamp": now.format("%Y-%m-%d %H:%M:%SZ").to_string(),
            "trace_id": uuid::Uuid::new_v4().to_string(),
            "correlation_id": uuid::Uuid::new_v4().to_string(),
        }),
    )
}

/// `https://management.azure.com/.default` → `https://management.azure.com`.
fn audience_from_scope(scope: &str) -> String {
    let first = scope
        .split_whitespace()
        .find(|s| !matches!(*s, "openid" | "profile" | "offline_access" | "email"))
        .unwrap_or("");
    let aud = first.strip_suffix("/.default").or_else(|| first.strip_suffix(".default")).unwrap_or(first);
    aud.trim_end_matches('/').to_string()
}

fn form(req: &ServiceRequest) -> std::collections::HashMap<String, String> {
    emulator_server::util::parse_query(Some(&req.body_str())).into_iter().collect()
}

impl Service {
    fn tenant_of(seg: &str) -> String {
        if uuid::Uuid::parse_str(seg).is_ok() {
            seg.to_string()
        } else {
            EMULATOR_TENANT_ID.to_string()
        }
    }

    fn issue(&self, req: &ServiceRequest, tenant: &str, aud: &str, claims: Value, v1: bool) -> (String, i64) {
        let now = chrono::Utc::now().timestamp();
        let exp = now + TOKEN_LIFETIME_SECS;
        let iss = if v1 || aud.contains("management") {
            format!("https://sts.windows.net/{tenant}/")
        } else {
            format!("{}/{tenant}/v2.0", req.origin)
        };
        let mut body = json!({
            "aud": aud,
            "iss": iss,
            "iat": now,
            "nbf": now,
            "exp": exp,
            "tid": tenant,
            "ver": if v1 { "1.0" } else { "2.0" },
            "uti": uuid::Uuid::new_v4().simple().to_string(),
        });
        if let (Some(target), Some(extra)) = (body.as_object_mut(), claims.as_object()) {
            for (k, v) in extra {
                target.insert(k.clone(), v.clone());
            }
        }
        (self.auth().issuer().issue(&body), exp)
    }

    fn openid_configuration(&self, req: &ServiceRequest, tenant: &str, v2: bool) -> Response {
        let base = &req.origin;
        let (prefix, issuer) = if v2 {
            ("/v2.0", format!("{base}/{tenant}/v2.0"))
        } else {
            ("", format!("https://sts.windows.net/{tenant}/"))
        };
        json_response(
            StatusCode::OK,
            &json!({
                "token_endpoint": format!("{base}/{tenant}/oauth2{prefix}/token"),
                "token_endpoint_auth_methods_supported": ["client_secret_post", "private_key_jwt", "client_secret_basic"],
                "jwks_uri": format!("{base}/{tenant}/discovery{prefix}/keys"),
                "response_modes_supported": ["query", "fragment", "form_post"],
                "subject_types_supported": ["pairwise"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "response_types_supported": ["code", "id_token", "code id_token", "id_token token"],
                "scopes_supported": ["openid", "profile", "email", "offline_access"],
                "issuer": issuer,
                "request_uri_parameter_supported": false,
                "userinfo_endpoint": format!("{base}/oidc/userinfo"),
                "authorization_endpoint": format!("{base}/{tenant}/oauth2{prefix}/authorize"),
                "device_authorization_endpoint": format!("{base}/{tenant}/oauth2{prefix}/devicecode"),
                "http_logout_supported": true,
                "frontchannel_logout_supported": true,
                "end_session_endpoint": format!("{base}/{tenant}/oauth2{prefix}/logout"),
                "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nbf", "oid", "tid", "ver"],
                "kerberos_endpoint": format!("{base}/{tenant}/kerberos"),
                "tenant_region_scope": "NA",
                "cloud_instance_name": "microsoftonline.com",
                "cloud_graph_host_name": "graph.windows.net",
                "msgraph_host": "graph.microsoft.com",
                "rbac_url": "https://pas.windows.net",
            }),
        )
    }

    fn instance_discovery(&self, req: &ServiceRequest) -> Response {
        let host = req.origin.split("://").nth(1).unwrap_or("").to_string();
        json_response(
            StatusCode::OK,
            &json!({
                "tenant_discovery_endpoint": format!("{}/{}/v2.0/.well-known/openid-configuration", req.origin, EMULATOR_TENANT_ID),
                "api-version": "1.1",
                "metadata": [{
                    "preferred_network": host,
                    "preferred_cache": host,
                    "aliases": [host, "login.microsoftonline.com", "login.windows.net", "login.microsoft.com", "sts.windows.net"],
                }],
            }),
        )
    }

    fn token(&self, req: &ServiceRequest, tenant_seg: &str, v1: bool) -> Response {
        let f = form(req);
        let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        let tenant = Self::tenant_of(tenant_seg);
        let auth = self.auth();
        let creds = auth.client_credentials().clone();
        let scope = get("scope");
        let aud = if v1 || scope.is_empty() {
            get("resource").trim_end_matches('/').to_string()
        } else {
            audience_from_scope(scope)
        };
        if aud.is_empty() {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", 900144,
                "The request body must contain the following parameter: 'scope'.");
        }
        // Client authentication: form fields or HTTP Basic.
        let (mut client_id, mut client_secret) = (get("client_id").to_string(), get("client_secret").to_string());
        if let Some(basic) = req.h("authorization").and_then(|a| a.strip_prefix("Basic ")) {
            if let Some(decoded) = emulator_server::util::b64_decode(basic).and_then(|b| String::from_utf8(b).ok()) {
                if let Some((id, secret)) = decoded.split_once(':') {
                    client_id = emulator_server::util::percent_decode(id);
                    client_secret = emulator_server::util::percent_decode(secret);
                }
            }
        }
        let enforce = auth.enabled();
        let grant = get("grant_type");
        let check_client = |client_id: &str, client_secret: &str, assertion: &str| -> Result<(), Response> {
            if !enforce {
                return Ok(());
            }
            if client_id != creds.client_id {
                return Err(oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client", 700016, &format!(
                    "Application with identifier '{client_id}' was not found in the directory '{tenant}'. This can happen if the application has not been installed by the administrator of the tenant. \
                     The Azure emulator's application id for this run is in <emulator home>/<port>/emulator_credentials.")));
            }
            if !assertion.is_empty() {
                return auth.issuer().verify(assertion).map(|_| ()).map_err(|e| oauth_error(StatusCode::UNAUTHORIZED,
                    "invalid_client", 700027, &format!("Client assertion failed signature validation. {e}")));
            }
            if client_secret != creds.client_secret {
                return Err(oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", 7000215, &format!(
                    "Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '{client_id}'.")));
            }
            Ok(())
        };
        let (claims, refresh) = match grant {
            "client_credentials" => {
                if let Err(resp) = check_client(&client_id, &client_secret, get("client_assertion")) {
                    return resp;
                }
                let oid = principal_oid(&client_id);
                (json!({"appid": client_id, "azp": client_id, "oid": oid, "sub": oid, "idtyp": "app", "roles": []}), false)
            }
            "password" => {
                let user = get("username");
                if enforce && (get("password") != creds.client_secret || !user.eq_ignore_ascii_case(EMULATOR_USER)) {
                    return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", 50126,
                        &format!("Error validating credentials due to invalid username or password. The emulator's user is '{EMULATOR_USER}' and its password is the client secret of this run."));
                }
                let oid = principal_oid(user);
                (json!({"appid": client_id, "oid": oid, "sub": oid, "upn": user, "unique_name": user, "name": "Emulator User", "idtyp": "user", "scp": "user_impersonation"}), true)
            }
            "refresh_token" => {
                let Ok(old) = auth.issuer().verify(get("refresh_token")) else {
                    return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", 9002313, "Invalid request. Request is malformed or invalid.");
                };
                let mut c = old.raw.clone();
                if let Some(o) = c.as_object_mut() {
                    for k in ["aud", "exp", "iat", "nbf", "iss", "typ"] {
                        o.remove(k);
                    }
                }
                (c, true)
            }
            "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
                let Ok(assertion) = auth.issuer().verify(get("assertion")) else {
                    return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", 50013, "Assertion failed signature validation.");
                };
                let mut c = assertion.raw.clone();
                if let Some(o) = c.as_object_mut() {
                    for k in ["aud", "exp", "iat", "nbf", "iss"] {
                        o.remove(k);
                    }
                }
                (c, false)
            }
            "" => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", 900144,
                "The request body must contain the following parameter: 'grant_type'."),
            other => return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", 70003,
                &format!("The app requested an unsupported grant type '{other}'. The emulator supports client_credentials, password, refresh_token and jwt-bearer.")),
        };
        let (token, exp) = self.issue(req, &tenant, &aud, claims.clone(), v1);
        let mut body = json!({
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECS,
            "ext_expires_in": TOKEN_LIFETIME_SECS,
            "access_token": token,
        });
        if v1 {
            body["expires_on"] = json!(exp.to_string());
            body["resource"] = json!(aud);
        }
        if refresh {
            let mut rc = claims;
            rc["typ"] = json!("refresh");
            let (rt, _) = self.issue(req, &tenant, "refresh", rc, v1);
            body["refresh_token"] = json!(rt);
            body["scope"] = json!(scope);
            let oid = body.get("oid").cloned();
            let _ = oid;
            let id_claims = json!({"oid": principal_oid(get("username")), "preferred_username": get("username"), "name": "Emulator User", "sub": principal_oid(get("username"))});
            let (id_token, _) = self.issue(req, &tenant, &client_id, id_claims, v1);
            body["id_token"] = json!(id_token);
            body["client_info"] = json!(emulator_server::util::b64url(
                json!({"uid": principal_oid(get("username")), "utid": tenant}).to_string()
            ));
        }
        json_response(StatusCode::OK, &body)
    }

    /// IMDS (`/metadata/identity/oauth2/token`) and App Service (`/msi/token`).
    fn managed_identity(&self, req: &ServiceRequest) -> Response {
        let app_service = req.path.starts_with("/msi");
        if !app_service && req.h("metadata").map(|v| v.eq_ignore_ascii_case("true")) != Some(true) {
            return json_response(StatusCode::BAD_REQUEST, &json!({
                "error": "invalid_request",
                "error_description": "Required metadata header not specified",
            }));
        }
        if app_service && req.h("x-identity-header").is_none() && req.h("secret").is_none() {
            return json_response(StatusCode::UNAUTHORIZED, &json!({
                "error": "invalid_request",
                "error_description": "The X-IDENTITY-HEADER header is required.",
            }));
        }
        let resource = req.q("resource").unwrap_or("").trim_end_matches('/').to_string();
        if resource.is_empty() {
            return json_response(StatusCode::BAD_REQUEST, &json!({
                "error": "invalid_request", "error_description": "Required query variable 'resource' is missing",
            }));
        }
        let client_id = req.q("client_id").unwrap_or(MANAGED_IDENTITY_CLIENT_ID).to_string();
        let oid = req.q("object_id").or(req.q("principal_id")).map(str::to_string).unwrap_or_else(|| {
            if client_id == MANAGED_IDENTITY_CLIENT_ID { MANAGED_IDENTITY_PRINCIPAL_ID.to_string() } else { principal_oid(&client_id) }
        });
        let claims = json!({
            "appid": client_id, "azp": client_id, "oid": oid, "sub": oid, "idtyp": "app",
            "xms_mirid": format!("/subscriptions/{EMULATOR_SUBSCRIPTION_ID}/resourcegroups/emulator/providers/Microsoft.ManagedIdentity/userAssignedIdentities/emulator-identity"),
        });
        let (token, exp) = self.issue(req, EMULATOR_TENANT_ID, &resource, claims, true);
        let now = chrono::Utc::now().timestamp();
        json_response(StatusCode::OK, &json!({
            "access_token": token,
            "client_id": client_id,
            "expires_in": (exp - now).to_string(),
            "expires_on": exp.to_string(),
            "ext_expires_in": (exp - now).to_string(),
            "not_before": now.to_string(),
            "resource": resource,
            "token_type": "Bearer",
        }))
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "identity"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Identity, RouteKey::Imds]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::None
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let segs = req.segments();
        let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
        let l: Vec<&str> = lower.iter().map(String::as_str).collect();
        if req.route.key == RouteKey::Imds {
            return match l.as_slice() {
                ["metadata", "identity", "oauth2", "token"] | ["msi", "token", ..] | ["msi", ..] => self.managed_identity(&req),
                ["metadata", "instance", ..] => json_response(StatusCode::OK, &json!({
                    "compute": {
                        "azEnvironment": "AzurePublicCloud", "location": emulator_server::DEFAULT_LOCATION,
                        "name": "emulator-vm", "resourceGroupName": "emulator", "subscriptionId": EMULATOR_SUBSCRIPTION_ID,
                        "vmId": "00000000-0000-0000-0000-0000000000f1", "osType": "Linux", "vmSize": "Standard_D2s_v3",
                    },
                    "network": { "interface": [] },
                })),
                _ => emulator_server::errors::json_error(StatusCode::NOT_FOUND, "NotFound", "Unknown IMDS path.", &req.request_id),
            };
        }
        match (req.method.clone(), l.as_slice()) {
            (Method::GET, [_, "v2.0", ".well-known", "openid-configuration"]) => self.openid_configuration(&req, &Self::tenant_of(&segs[0]), true),
            (Method::GET, [_, ".well-known", "openid-configuration"]) => self.openid_configuration(&req, &Self::tenant_of(&segs[0]), false),
            (Method::GET, [".well-known", "openid-configuration"]) => self.openid_configuration(&req, EMULATOR_TENANT_ID, true),
            (Method::GET, [_, "discovery", "instance"]) | (Method::GET, ["common", "discovery", "instance"]) => self.instance_discovery(&req),
            (Method::GET, [_, "discovery", "v2.0", "keys"]) | (Method::GET, [_, "discovery", "keys"]) | (Method::GET, ["common", "discovery", "keys"]) => {
                json_response(StatusCode::OK, &self.auth().issuer().jwks())
            }
            (Method::POST, [_, "oauth2", "v2.0", "token"]) => self.token(&req, &segs[0], false),
            (Method::POST, [_, "oauth2", "token"]) => self.token(&req, &segs[0], true),
            (Method::GET, ["common", "userrealm", ..]) | (Method::GET, [_, "userrealm", ..]) => json_response(StatusCode::OK, &json!({
                "ver": "1.0", "account_type": "Managed", "domain_name": "emulator.onmicrosoft.com",
                "cloud_instance_name": "microsoftonline.com", "cloud_audience_urn": "urn:federation:MicrosoftOnline",
            })),
            (_, [_, "oauth2", ..]) => oauth_error(StatusCode::BAD_REQUEST, "invalid_request", 50058,
                "This OAuth flow needs a browser or a device and is not emulated. Use a client secret (EnvironmentCredential / ClientSecretCredential), a username and password, or managed identity."),
            _ => emulator_server::errors::json_error(StatusCode::NOT_FOUND, "NotFound", "Unknown identity endpoint path.", &req.request_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        assert_eq!(audience_from_scope("https://management.azure.com/.default"), "https://management.azure.com");
        assert_eq!(audience_from_scope("https://vault.azure.net/.default offline_access"), "https://vault.azure.net");
        assert_eq!(principal_oid("a"), principal_oid("a"));
    }
}
