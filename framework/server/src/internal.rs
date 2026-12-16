// SPDX-License-Identifier: CC0-1.0

//! Calls between emulated services, and system events.
//!
//! * [`call`] sends a request to another emulated service through the router,
//!   as if it came over the network to that service's host. It is authenticated
//!   with an Entra token the emulator issues to its managed identity, which is
//!   how Azure services reach each other (Event Grid delivering to a queue).
//! * [`publish_system_event`] lets a service announce something that happened to
//!   one of its resources (a blob was created); a registered [`SystemEventSink`]
//!   (Event Grid) routes it to subscribers.

use crate::router::{ConnInfo, MultiServiceRouter};
use crate::routing::ListenerRole;
use crate::Response;
use bytes::Bytes;
use engine::InMemoryEngine;
use std::sync::{Arc, Weak};

/// Registries here are provided singletons, so `POST /__admin/reset` keeps them.
#[derive(Default)]
struct RouterHandle(parking_lot::Mutex<Option<Weak<MultiServiceRouter>>>);

fn singleton<T: Default + Send + Sync + 'static>(engine: &InMemoryEngine) -> Arc<T> {
    if let Some(v) = engine.get::<T>() {
        return v;
    }
    let v = Arc::new(T::default());
    engine.provide(v.clone());
    v
}

/// Make the router reachable from services (called once it is shared).
pub fn set_router(router: &Arc<MultiServiceRouter>) {
    *singleton::<RouterHandle>(router.engine()).0.lock() = Some(Arc::downgrade(router));
}

/// The principal internal calls are made as (the emulator's managed identity).
pub const INTERNAL_PRINCIPAL_ID: &str = "00000000-0000-0000-0000-0000000000a1";

/// A token for `audience` issued to the emulator's managed identity.
pub fn token_for(engine: &InMemoryEngine, audience: &str) -> String {
    internal_token(engine, audience)
}

fn internal_token(engine: &InMemoryEngine, audience: &str) -> String {
    let auth = crate::router::authenticator(engine);
    let now = chrono::Utc::now().timestamp();
    let tenant = crate::EMULATOR_TENANT_ID;
    auth.issuer().issue(&serde_json::json!({
        "aud": audience,
        "iss": format!("https://sts.windows.net/{tenant}/"),
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "tid": tenant,
        "oid": INTERNAL_PRINCIPAL_ID,
        "sub": INTERNAL_PRINCIPAL_ID,
        "appid": "00000000-0000-0000-0000-0000000000a2",
        "idtyp": "app",
    }))
}

/// Send `method url` to the emulated service that serves `url`'s host, with a
/// token for `audience` (when given) unless `headers` carry an authorization.
pub async fn call(
    engine: &InMemoryEngine,
    method: http::Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
    audience: Option<&str>,
) -> Result<Response, String> {
    let router = singleton::<RouterHandle>(engine).0.lock().as_ref().and_then(Weak::upgrade).ok_or("the emulator is not serving")?;
    let parsed = url::Url::parse(url).map_err(|e| format!("'{url}' is not a URL: {e}"))?;
    let host = parsed.host_str().ok_or_else(|| format!("'{url}' has no host"))?.to_string();
    let authority = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let mut builder = http::Request::builder().method(method).uri(path_and_query).header(http::header::HOST, &authority);
    let mut has_auth = false;
    for (k, v) in headers {
        has_auth |= k.eq_ignore_ascii_case("authorization");
        builder = builder.header(*k, *v);
    }
    if let (Some(aud), false) = (audience, has_auth) {
        builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {}", internal_token(engine, aud)));
    }
    let req = builder.body(body).map_err(|e| e.to_string())?;
    let conn = ConnInfo {
        role: ListenerRole::Main,
        scheme: if parsed.scheme() == "http" { "http" } else { "https" },
        tunnel_authority: if crate::routing::is_bare_host(&host) { None } else { Some(authority) },
        peer: None,
    };
    Ok(router.dispatch(req, &conn).await)
}

/// Receives events services publish about their resources.
pub trait SystemEventSink: Send + Sync {
    /// `provider_type` is the lowercase resource type (`microsoft.storage/storageaccounts`),
    /// `resource` the resource's name, `event` an Event Grid schema event whose
    /// `topic` the sink fills in.
    fn publish(&self, provider_type: &str, resource: &str, event: serde_json::Value);
}

#[derive(Default)]
struct Sinks(parking_lot::Mutex<Vec<Arc<dyn SystemEventSink>>>);

pub fn register_event_sink(engine: &InMemoryEngine, sink: Arc<dyn SystemEventSink>) {
    singleton::<Sinks>(engine).0.lock().push(sink);
}

pub fn publish_system_event(engine: &InMemoryEngine, provider_type: &str, resource: &str, event: serde_json::Value) {
    let sinks = singleton::<Sinks>(engine).0.lock().clone();
    for s in sinks {
        s.publish(provider_type, resource, event.clone());
    }
}
