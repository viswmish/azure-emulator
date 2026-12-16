// SPDX-License-Identifier: CC0-1.0

//! The request console: `GET /__admin/console` serves a Postman-like page, and
//! `POST /__admin/console/send` relays the requests it builds.
//!
//! A browser cannot set `Host` or use the emulator as its proxy, so the page sends
//! the request as JSON and the relay runs it **in process**, through the same
//! router the network listeners use. Nothing is ever sent over the network: a URL
//! whose host the emulator does not serve is refused. With `"auth": "auto"` the
//! relay adds the credential the target service expects when the request has none
//! (an Entra token with the right audience; Cosmos DB's `type=aad` form), plus
//! `x-ms-version` and `x-ms-date` where storage and Cosmos DB require them.

use crate::router::{ConnInfo, MultiServiceRouter};
use crate::routing::{self, ListenerRole, RouteKey};
use crate::{json_response, response, Response};
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{json, Value};

/// The console page, served as is.
pub const PAGE: &str = include_str!("console.html");

/// Serve the page.
pub fn page() -> Response {
    let mut r = response(StatusCode::OK, "text/html; charset=utf-8", PAGE);
    crate::set_header(&mut r, "cache-control", "no-store");
    r
}

fn bad(status: StatusCode, message: impl Into<String>) -> Response {
    json_response(status, &json!({ "error": { "code": "ConsoleRequestRefused", "message": message.into() } }))
}

/// The resource an Entra token for `key` names, when the service takes one.
pub fn audience(key: RouteKey) -> Option<&'static str> {
    Some(match key {
        RouteKey::Arm => "https://management.azure.com",
        RouteKey::Blob | RouteKey::Queue | RouteKey::Table => "https://storage.azure.com",
        RouteKey::KeyVault => "https://vault.azure.net",
        RouteKey::AppConfig => "https://azconfig.io",
        RouteKey::Cosmos => "https://cosmos.azure.com",
        RouteKey::ServiceBus => "https://servicebus.azure.net",
        RouteKey::EventGrid => "https://eventgrid.azure.net",
        _ => return None,
    })
}

/// Which listener a URL addressed to the emulator itself would reach: a
/// compatibility port is dedicated to one service.
fn role_for(router: &MultiServiceRouter, host: &str, port: Option<u16>) -> ListenerRole {
    if !routing::is_bare_host(host) {
        return ListenerRole::Main;
    }
    let ep = router.endpoints();
    let Some(p) = port else { return ListenerRole::Main };
    for (key, compat) in [
        (RouteKey::Blob, ep.blob_port),
        (RouteKey::Queue, ep.queue_port),
        (RouteKey::Table, ep.table_port),
        (RouteKey::Cosmos, ep.cosmos_port),
    ] {
        if compat == Some(p) {
            return ListenerRole::Dedicated(key);
        }
    }
    ListenerRole::Main
}

/// A host the relay may address: an Azure host name the emulator serves, or the
/// loopback address the emulator listens on.
fn allowed_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if routing::is_bare_host(&h) {
        return h == "localhost"
            || h.ends_with(".localhost")
            || h.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
    }
    routing::is_emulated_host(&h)
}

/// The same-origin check: a page on another site must not drive the relay.
fn cross_site(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(http::header::ORIGIN).and_then(|v| v.to_str().ok()) else { return false };
    let host = headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let origin_authority = origin.split("://").nth(1).unwrap_or("");
    origin != "null" && !origin_authority.eq_ignore_ascii_case(host)
}

/// Like [`cross_site`], but an opaque origin (`Origin: null`, sent by sandboxed
/// frames and some redirects) also counts as cross-site. For admin routes a
/// simple cross-site request can reach without a CORS preflight.
pub fn cross_site_strict(headers: &HeaderMap) -> bool {
    let origin = headers.get(http::header::ORIGIN).and_then(|v| v.to_str().ok());
    origin.is_some_and(|o| o.eq_ignore_ascii_case("null")) || cross_site(headers)
}

/// `POST /__admin/console/send`.
pub async fn send(router: &MultiServiceRouter, headers: &HeaderMap, body: &Bytes) -> Response {
    let ct = headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.to_ascii_lowercase().starts_with("application/json") {
        return bad(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Send the request as application/json.");
    }
    if cross_site(headers) {
        return bad(StatusCode::FORBIDDEN, "The console relay only accepts requests from the console page itself.");
    }
    let spec: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return bad(StatusCode::BAD_REQUEST, format!("The body is not JSON: {e}")),
    };
    match relay(router, &spec).await {
        Ok(v) => json_response(StatusCode::OK, &v),
        Err(msg) => bad(StatusCode::BAD_REQUEST, msg),
    }
}

/// Run one request described by `spec` and describe the answer.
pub async fn relay(router: &MultiServiceRouter, spec: &Value) -> Result<Value, String> {
    let method_s = spec["method"].as_str().unwrap_or("GET").trim().to_ascii_uppercase();
    let method = Method::from_bytes(method_s.as_bytes()).map_err(|_| format!("'{method_s}' is not an HTTP method."))?;
    let url_s = spec["url"].as_str().ok_or("The request has no url.")?.trim();
    let url = url::Url::parse(url_s).map_err(|e| format!("'{url_s}' is not a URL: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("Only http and https URLs can be sent, not '{}'.", url.scheme()));
    }
    let host = url.host_str().ok_or_else(|| format!("'{url_s}' has no host."))?.to_ascii_lowercase();
    if !allowed_host(&host) {
        return Err(format!(
            "'{host}' is not served by the emulator. The console only sends to the emulator itself: Azure host names (*.windows.net, *.azure.com, *.azure.net, *.azconfig.io, ...) and 127.0.0.1 / localhost. Nothing leaves this machine."
        ));
    }
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    if url.path().trim_end_matches('/').eq_ignore_ascii_case("/__admin/console/send") {
        return Err("The console cannot relay a request to its own relay.".into());
    }

    // Headers, as an object or a list of [name, value] pairs.
    let mut headers: Vec<(String, String)> = Vec::new();
    match &spec["headers"] {
        Value::Object(m) => {
            for (k, v) in m {
                headers.push((k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())));
            }
        }
        Value::Array(items) => {
            for item in items {
                let (k, v) = match item {
                    Value::Array(p) if p.len() == 2 => (p[0].as_str().unwrap_or(""), p[1].as_str().unwrap_or("")),
                    Value::Object(o) => (o.get("name").and_then(Value::as_str).unwrap_or(""), o.get("value").and_then(Value::as_str).unwrap_or("")),
                    _ => continue,
                };
                if !k.trim().is_empty() {
                    headers.push((k.trim().to_string(), v.to_string()));
                }
            }
        }
        _ => {}
    }
    let has = |headers: &[(String, String)], name: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));

    let body = match &spec["body"] {
        Value::Null => Bytes::new(),
        Value::String(s) if spec["bodyEncoding"].as_str() == Some("base64") => Bytes::from(
            base64::engine::general_purpose::STANDARD.decode(s.trim()).map_err(|e| format!("The body is not base64: {e}"))?,
        ),
        Value::String(s) => Bytes::from(s.clone()),
        other => Bytes::from(other.to_string()),
    };

    let role = role_for(router, &host, url.port());
    let route = routing::resolve(role, &authority, &method, url.path(), &crate::util::parse_query(url.query()), &HeaderMap::new());
    let auth_mode = spec["auth"].as_str().unwrap_or("auto");
    let mut added = Vec::new();
    if auth_mode == "auto" {
        if !has(&headers, "authorization") {
            if let Some(aud) = audience(route.key) {
                let token = crate::internal::token_for(router.engine(), aud);
                let value = if route.key == RouteKey::Cosmos {
                    percent_encoding::utf8_percent_encode(&format!("type=aad&ver=1.0&sig={token}"), percent_encoding::NON_ALPHANUMERIC).to_string()
                } else {
                    format!("Bearer {token}")
                };
                headers.push(("Authorization".into(), value));
                added.push("Authorization");
            }
        }
        if route.key.is_storage() && !has(&headers, "x-ms-version") {
            headers.push(("x-ms-version".into(), "2023-11-03".into()));
            added.push("x-ms-version");
        }
        if route.key == RouteKey::Cosmos {
            if !has(&headers, "x-ms-version") {
                headers.push(("x-ms-version".into(), "2018-12-31".into()));
                added.push("x-ms-version");
            }
            if !has(&headers, "x-ms-date") {
                headers.push(("x-ms-date".into(), crate::util::rfc1123(chrono::Utc::now())));
                added.push("x-ms-date");
            }
        }
    }

    let mut builder = http::Request::builder().method(method).uri(&path_and_query).header(http::header::HOST, &authority);
    for (k, v) in &headers {
        let name = http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| format!("'{k}' is not a valid header name."))?;
        let value = http::HeaderValue::from_str(v).map_err(|_| format!("The value of header '{k}' is not valid."))?;
        builder = builder.header(name, value);
    }
    let req = builder.body(body).map_err(|e| e.to_string())?;
    let conn = ConnInfo {
        role,
        scheme: if url.scheme() == "http" { "http" } else { "https" },
        tunnel_authority: if routing::is_bare_host(&host) { None } else { Some(authority.clone()) },
    };
    let started = std::time::Instant::now();
    // Boxed: the admin route that called this is itself reached through `dispatch`.
    let resp = Box::pin(router.dispatch(req, &conn)).await;
    let time_ms = started.elapsed().as_secs_f64() * 1000.0;

    let status = resp.status();
    let resp_headers: Vec<Value> = resp
        .headers()
        .iter()
        .map(|(k, v)| json!([k.as_str(), String::from_utf8_lossy(v.as_bytes())]))
        .collect();
    let bytes = resp.body();
    let (body, encoding) = match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), "text"),
        Err(_) => (base64::engine::general_purpose::STANDARD.encode(bytes), "base64"),
    };
    Ok(json!({
        "status": status.as_u16(),
        "statusText": status.canonical_reason().unwrap_or(""),
        "headers": resp_headers,
        "body": body,
        "bodyEncoding": encoding,
        "size": bytes.len(),
        "timeMs": (time_ms * 10.0).round() / 10.0,
        "service": format!("{:?}", route.key),
        "addedHeaders": added,
    }))
}
