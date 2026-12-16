// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! Shared HTTP plumbing for the Azure emulator.
//!
//! This crate owns everything that is the same for every emulated service:
//!
//! * the listeners — one main endpoint (`:9298`, TLS and plaintext on the same port,
//!   and an HTTPS forward proxy for real Azure host names) plus optional
//!   compatibility listeners on the ports the Azurite and Cosmos DB emulators use;
//! * TLS — a local certificate authority and per-host leaf certificates minted on the
//!   fly ([`tls`]);
//! * routing — deciding which service a request is for from the listener, the host
//!   name and the path ([`routing`]);
//! * request authentication — every Azure credential scheme (Entra bearer tokens,
//!   Storage Shared Key and SAS, Cosmos DB master keys, App Configuration HMAC,
//!   Service Bus SAS, Event Grid keys) is verified HERE, never in a service
//!   ([`auth`]);
//! * the command line, the configuration file and local usage statistics.
//!
//! A service implements [`EmulatedService`] and only ever sees an authenticated
//! [`ServiceRequest`].

pub mod admin;
pub mod arm;
pub mod auth;
pub mod cli;
pub mod config;
pub mod console;
pub mod errors;
pub mod internal;
pub mod keys;
pub mod listen;
pub mod router;
pub mod routing;
pub mod streams;
pub mod telemetry;
pub mod tls;
pub mod util;
pub mod xml;

pub use auth::{AuthRequirement, Identity};
pub use bytes::Bytes;
pub use http;
pub use router::MultiServiceRouter;
pub use routing::{Route, RouteKey};

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode};
use std::collections::BTreeMap;

/// The subscription every emulated resource lives in, the Azure analogue of the
/// AWS emulator's `000000000000` account.
pub const EMULATOR_SUBSCRIPTION_ID: &str = "00000000-0000-0000-0000-000000000000";
/// The Entra ID tenant the emulator's identity endpoint issues tokens for.
pub const EMULATOR_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";
/// Default location for resources that do not name one.
pub const DEFAULT_LOCATION: &str = "eastus";
/// Default port of the main endpoint.
pub const DEFAULT_DATA_PORT: u16 = 9298;
/// Readiness endpoint.
pub const HEALTH_PATH: &str = "/__admin/health";
/// Name of the resource a bare-host request (`https://127.0.0.1:9298/...`) addresses
/// for services whose resources are normally named by host (Key Vault, App
/// Configuration, Cosmos DB, Service Bus, Event Grid).
pub const BARE_HOST_RESOURCE: &str = "localhost";

/// Azurite's well-known development storage account and key.
pub const DEV_STORAGE_ACCOUNT: &str = "devstoreaccount1";
pub const DEV_STORAGE_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
/// The Cosmos DB emulator's well-known master key.
pub const DEV_COSMOS_KEY: &str =
    "C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==";
/// The Service Bus / Event Hubs emulator's well-known SAS key.
pub const DEV_SERVICEBUS_KEY_NAME: &str = "RootManageSharedAccessKey";
pub const DEV_SERVICEBUS_KEY: &str = "SAS_KEY_VALUE";
/// The well-known App Configuration access key of the bare-host store.
pub const DEV_APPCONFIG_ID: &str = "emulator-key";
pub const DEV_APPCONFIG_SECRET: &str = "ZW11bGF0b3Itc2VjcmV0LWZvci1hcHAtY29uZmlndXJhdGlvbg==";

pub type Response = http::Response<Bytes>;

/// One request as a service sees it: fully read, routed and authenticated.
#[derive(Debug, Clone)]
pub struct ServiceRequest {
    pub method: Method,
    pub uri: http::Uri,
    /// The raw (still percent-encoded) path with the route prefix (a path-style
    /// storage account segment) removed. Always starts with `/`.
    pub path: String,
    /// The raw path exactly as the client sent it.
    pub full_path: String,
    /// Decoded query parameters, in the order sent. Keys keep their case.
    pub query: Vec<(String, String)>,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub route: Route,
    /// `scheme://authority[/prefix]` — what URLs handed back to the caller start with,
    /// so every URL the emulator returns leads back to the emulator.
    pub base_url: String,
    /// `scheme://authority` of the endpoint the request reached.
    pub origin: String,
    pub identity: Identity,
    pub request_id: String,
    /// The client's address, when the request came over the network.
    pub peer: Option<std::net::IpAddr>,
}

impl ServiceRequest {
    /// First value of query parameter `name` (case-insensitive).
    pub fn q(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn has_q(&self, name: &str) -> bool {
        self.q(name).is_some()
    }

    /// Header value as a string (lossy for non-UTF-8).
    pub fn h(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Path segments, percent-decoded, empty segments removed.
    pub fn segments(&self) -> Vec<String> {
        util::path_segments(&self.path)
    }

    /// Raw (percent-encoded) path segments, empty segments kept except a leading one.
    pub fn raw_segments(&self) -> Vec<&str> {
        let p = self.path.strip_prefix('/').unwrap_or(&self.path);
        if p.is_empty() {
            Vec::new()
        } else {
            p.split('/').collect()
        }
    }

    pub fn query_map(&self) -> BTreeMap<String, String> {
        self.query.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect()
    }

    /// The resource the route names (storage account, vault, store, namespace, ...),
    /// or [`BARE_HOST_RESOURCE`].
    pub fn resource(&self) -> String {
        self.route.resource.clone().unwrap_or_else(|| BARE_HOST_RESOURCE.to_string())
    }

    pub fn body_json(&self) -> Result<serde_json::Value, String> {
        if self.body.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&self.body).map_err(|e| e.to_string())
    }

    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// An emulated Azure service: a data plane (Blob, Key Vault, ...), the identity
/// endpoint, or the Azure Resource Manager control plane.
#[async_trait]
pub trait EmulatedService: Send + Sync + 'static {
    /// Short stable name, e.g. `blob`, used in logs, stats and `/__admin/health`.
    fn name(&self) -> &'static str;

    /// The routes this service serves. Exactly one service may claim each key.
    fn route_keys(&self) -> &'static [RouteKey];

    /// Which credentials this request needs. The framework verifies any credential
    /// a request carries regardless; this only decides whether an anonymous request
    /// is let through (for example a read of a public blob container).
    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    /// The service's own wire format for a refused credential. The default is the
    /// ARM-style JSON error body.
    fn auth_failure(&self, req: &ServiceRequest, failure: &auth::AuthFailure) -> Response {
        errors::json_error(failure.status, &failure.code, &failure.message, &req.request_id)
    }

    /// Serve the request. Never panic: a panic is contained as a 500 the real
    /// service never returns.
    async fn handle(&self, req: ServiceRequest) -> Response;
}

/// Build a response with a body and content type.
pub fn response(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Response {
    let body = body.into();
    let mut builder = http::Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header(http::header::CONTENT_TYPE, content_type);
    }
    builder.body(body).expect("static response parts are valid")
}

/// A JSON response.
pub fn json_response(status: StatusCode, value: &serde_json::Value) -> Response {
    response(
        status,
        "application/json; charset=utf-8",
        serde_json::to_vec(value).unwrap_or_default(),
    )
}

/// An empty response.
pub fn empty(status: StatusCode) -> Response {
    response(status, "", Bytes::new())
}

/// Add (or replace) a header on a response; invalid values are dropped.
pub fn set_header(resp: &mut Response, name: &str, value: impl AsRef<str>) {
    if let (Ok(n), Ok(v)) = (
        http::header::HeaderName::from_bytes(name.as_bytes()),
        http::header::HeaderValue::from_str(value.as_ref()),
    ) {
        resp.headers_mut().insert(n, v);
    }
}

/// Builder-style header add.
pub fn with_header(mut resp: Response, name: &str, value: impl AsRef<str>) -> Response {
    set_header(&mut resp, name, value);
    resp
}
