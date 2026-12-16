// SPDX-License-Identifier: CC0-1.0

//! The multi-service router: routes, authenticates and dispatches every request.

use crate::auth::{AuthRequirement, Authenticator, Identity};
use crate::keys::KeyDirectory;
use crate::routing::{self, ListenerRole, Route, RouteKey};
use crate::telemetry::UsageStats;
use crate::tls::CertificateAuthority;
use crate::{errors, util, EmulatedService, Response, ServiceRequest};
use bytes::Bytes;
use engine::InMemoryEngine;
use http::StatusCode;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Where the emulator can be reached, for URLs services hand back (a storage
/// account's `primaryEndpoints`, a vault's `vaultUri`).
#[derive(Debug, Clone, Default)]
pub struct Endpoints {
    /// `host:port` of the main endpoint, e.g. `127.0.0.1:9298`.
    pub main_authority: String,
    pub blob_port: Option<u16>,
    pub queue_port: Option<u16>,
    pub table_port: Option<u16>,
    pub cosmos_port: Option<u16>,
    /// AMQP (Service Bus): plain and TLS ports.
    pub amqp_port: Option<u16>,
    pub amqps_port: Option<u16>,
}

/// How a connection reached the emulator.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    pub role: ListenerRole,
    pub scheme: &'static str,
    /// The host a CONNECT tunnel was opened to (proxy mode).
    pub tunnel_authority: Option<String>,
}

impl ConnInfo {
    pub fn direct(scheme: &'static str) -> Self {
        ConnInfo { role: ListenerRole::Main, scheme, tunnel_authority: None }
    }
}

/// Seconds since the last API call, for `--idle-timeout`.
#[derive(Debug)]
pub struct IdleClock {
    started: Instant,
    last_ms: AtomicU64,
}

impl IdleClock {
    pub fn new() -> Self {
        IdleClock { started: Instant::now(), last_ms: AtomicU64::new(0) }
    }
    pub fn touch(&self) {
        self.last_ms.store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    pub fn idle(&self) -> std::time::Duration {
        let last = std::time::Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.started.elapsed().saturating_sub(last)
    }
}

impl Default for IdleClock {
    fn default() -> Self {
        Self::new()
    }
}

pub struct MultiServiceRouter {
    engine: Arc<InMemoryEngine>,
    services: HashMap<RouteKey, Arc<dyn EmulatedService>>,
    names: Vec<&'static str>,
    auth: Arc<Authenticator>,
    stats: Arc<UsageStats>,
    ca: Arc<CertificateAuthority>,
    endpoints: Arc<RwLock<Endpoints>>,
    idle: Arc<IdleClock>,
}

impl std::fmt::Debug for MultiServiceRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiServiceRouter").field("services", &self.names).finish_non_exhaustive()
    }
}

/// The authenticator of the emulator `engine` belongs to.
pub fn authenticator(engine: &InMemoryEngine) -> Arc<Authenticator> {
    engine.get::<Authenticator>().unwrap_or_else(|| {
        let a = Arc::new(Authenticator::new(false));
        engine.provide(a.clone());
        a
    })
}

/// The endpoints of the emulator `engine` belongs to.
pub fn endpoints(engine: &InMemoryEngine) -> Endpoints {
    engine.get::<RwLock<Endpoints>>().map(|e| e.read().clone()).unwrap_or_default()
}

/// The key directory, with the well-known development keys always present.
pub fn keys(engine: &InMemoryEngine) -> engine::ServiceState<KeyDirectory> {
    let state = engine.state::<KeyDirectory>();
    {
        let mut dir = state.lock();
        if !dir.has_resource(crate::keys::KeyKind::Storage, crate::DEV_STORAGE_ACCOUNT) {
            crate::keys::register_well_known(&mut dir);
        }
    }
    state
}

impl MultiServiceRouter {
    /// A router over `engine`. Authentication starts ON; the boot path applies `-a`.
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        Self::with_ca(engine, Arc::new(CertificateAuthority::generate()))
    }

    pub fn with_ca(engine: Arc<InMemoryEngine>, ca: Arc<CertificateAuthority>) -> Self {
        let auth = Arc::new(Authenticator::new(true));
        engine.provide(auth.clone());
        let endpoints = Arc::new(RwLock::new(Endpoints::default()));
        engine.provide(endpoints.clone());
        let stats = Arc::new(UsageStats::new(true));
        engine.provide(stats.clone());
        engine.provide(ca.clone());
        MultiServiceRouter {
            engine,
            services: HashMap::new(),
            names: Vec::new(),
            auth,
            stats,
            ca,
            endpoints,
            idle: Arc::new(IdleClock::new()),
        }
    }

    /// Mount a service on every route key it claims.
    pub fn register_service<S: EmulatedService>(&mut self, service: S) -> &mut Self {
        let service: Arc<dyn EmulatedService> = Arc::new(service);
        for key in service.route_keys() {
            if let Some(previous) = self.services.insert(*key, service.clone()) {
                panic!("route {:?} claimed by both {} and {}", key, previous.name(), service.name());
            }
        }
        self.names.push(service.name());
        self
    }

    pub fn engine(&self) -> &Arc<InMemoryEngine> {
        &self.engine
    }
    pub fn authenticator(&self) -> &Arc<Authenticator> {
        &self.auth
    }
    pub fn set_request_authentication(&mut self, on: bool) {
        self.auth.set_enabled(on);
    }
    pub fn stats(&self) -> &Arc<UsageStats> {
        &self.stats
    }
    pub fn certificate_authority(&self) -> &Arc<CertificateAuthority> {
        &self.ca
    }
    pub fn idle_clock(&self) -> &Arc<IdleClock> {
        &self.idle
    }
    pub fn service_names(&self) -> &[&'static str] {
        &self.names
    }
    pub fn set_endpoints(&self, endpoints: Endpoints) {
        *self.endpoints.write() = endpoints;
    }
    pub fn endpoints(&self) -> Endpoints {
        self.endpoints.read().clone()
    }

    /// Serve one fully-read request.
    pub async fn dispatch(&self, req: http::Request<Bytes>, conn: &ConnInfo) -> Response {
        let request_id = util::new_uuid();
        let (parts, body) = req.into_parts();
        let authority = conn
            .tunnel_authority
            .clone()
            .or_else(|| parts.headers.get(http::header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string))
            .or_else(|| parts.uri.authority().map(|a| a.to_string()))
            .unwrap_or_else(|| self.endpoints.read().main_authority.clone());
        // A CONNECT tunnel's host was checked when it opened; a direct request's
        // Host must name the emulator, which defeats DNS rebinding.
        if conn.tunnel_authority.is_none() && !routing::is_allowed_request_host(&routing::host_only(&authority)) {
            let mut resp = errors::json_error(
                StatusCode::MISDIRECTED_REQUEST,
                "HostNotAllowed",
                &format!(
                    "The emulator does not serve the host '{}'. It answers only for IP addresses, localhost and Azure host names, \
                     so that a web page cannot reach it through DNS rebinding. Add the host to {} (comma-separated) to allow it.",
                    routing::host_only(&authority),
                    routing::ALLOWED_HOSTS_ENV
                ),
                &request_id,
            );
            finish_headers(&mut resp, &parts.headers, &request_id);
            return resp;
        }
        let raw_path = {
            let p = parts.uri.path();
            if p.is_empty() { "/".to_string() } else { p.to_string() }
        };
        let query = util::parse_query(parts.uri.query());
        let route: Route = routing::resolve(conn.role, &authority, &parts.method, &raw_path, &query, &parts.headers);

        let mut resp = if route.key == RouteKey::Admin {
            crate::admin::handle(self, &parts.method, &raw_path, &parts.headers, &body, &request_id).await
        } else {
            self.idle.touch();
            match self.services.get(&route.key).cloned() {
                None => no_service(&route, &authority, &raw_path, &request_id),
                Some(service) => {
                    let path = raw_path.strip_prefix(route.prefix.as_str()).unwrap_or(&raw_path);
                    let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
                    let origin = format!("{}://{}", conn.scheme, authority);
                    let sreq = ServiceRequest {
                        method: parts.method.clone(),
                        uri: parts.uri.clone(),
                        path,
                        full_path: raw_path.clone(),
                        query,
                        headers: parts.headers.clone(),
                        body,
                        base_url: format!("{origin}{}", route.prefix),
                        origin,
                        route: route.clone(),
                        identity: Identity::Anonymous,
                        request_id: request_id.clone(),
                    };
                    let name = service.name();
                    let resp = self.authenticate_and_serve(service, sreq).await;
                    self.stats.record(name, resp.status().as_u16());
                    resp
                }
            }
        };
        finish_headers(&mut resp, &parts.headers, &request_id);
        resp
    }

    async fn authenticate_and_serve(&self, service: Arc<dyn EmulatedService>, mut sreq: ServiceRequest) -> Response {
        let requirement = service.auth_requirement(&sreq);
        if requirement != AuthRequirement::None {
            let outcome = {
                let keys = keys(&self.engine);
                let dir = keys.lock();
                self.auth.authenticate(&sreq, &dir)
            };
            match outcome {
                Ok(identity) => sreq.identity = identity,
                Err(failure) if failure.missing && requirement == AuthRequirement::Optional => {
                    sreq.identity = Identity::Anonymous;
                }
                Err(failure) => {
                    tracing::debug!(service = service.name(), code = %failure.code, "request refused by authentication");
                    return service.auth_failure(&sreq, &failure);
                }
            }
        }
        let request_id = sreq.request_id.clone();
        let name = service.name();
        // Contain a panicking handler as a 500 instead of dropping the connection.
        match tokio::spawn(async move { service.handle(sreq).await }).await {
            Ok(resp) => resp,
            Err(join_error) => {
                tracing::error!(service = name, error = %join_error, "handler panicked");
                let mut resp = errors::json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "The emulator hit an internal error serving this request (a handler panicked). Please file an issue.",
                    &request_id,
                );
                crate::set_header(&mut resp, "x-emulator-panic", "1");
                resp
            }
        }
    }

    /// Drop every emulated resource (`POST /__admin/reset`).
    pub fn reset(&self) {
        self.engine.reset();
        let _ = keys(&self.engine);
    }
}

fn no_service(route: &Route, authority: &str, path: &str, request_id: &str) -> Response {
    errors::json_error(
        StatusCode::BAD_REQUEST,
        "UnknownEndpoint",
        &format!(
            "The Azure emulator could not tell which service '{authority}{path}' is for (route: {}). \
             Address the service by host name (for example <account>.blob.core.windows.net through the proxy mode), \
             use a compatibility port, or see GET /__admin/info.",
            route.key.as_str()
        ),
        request_id,
    )
}

fn finish_headers(resp: &mut Response, req_headers: &http::HeaderMap, request_id: &str) {
    let headers = resp.headers_mut();
    if !headers.contains_key("x-ms-request-id") {
        if let Ok(v) = request_id.parse() {
            headers.insert("x-ms-request-id", v);
        }
    }
    if let Some(client_id) = req_headers.get("x-ms-client-request-id") {
        headers.insert("x-ms-client-request-id", client_id.clone());
    }
    if !headers.contains_key(http::header::DATE) {
        if let Ok(v) = util::rfc1123(util::now()).parse() {
            headers.insert(http::header::DATE, v);
        }
    }
    if let Ok(v) = "Azure-Emulator".parse() {
        headers.insert(http::header::SERVER, v);
    }
}
