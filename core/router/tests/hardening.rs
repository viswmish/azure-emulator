// SPDX-License-Identifier: CC0-1.0

//! Defences against web pages that reach the emulator from a browser: DNS
//! rebinding (a foreign `Host`) and cross-site form posts to admin routes.

use azure_emulator_router::{build_router, new_engine};
use bytes::Bytes;
use emulator_server::router::ConnInfo;
use std::sync::Arc;

fn router() -> Arc<emulator_server::MultiServiceRouter> {
    let r = Arc::new(build_router(new_engine()));
    emulator_server::internal::set_router(&r);
    r
}

async fn call(r: &emulator_server::MultiServiceRouter, method: &str, path: &str, headers: &[(&str, &str)]) -> http::StatusCode {
    let mut b = http::Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    r.dispatch(b.body(Bytes::new()).unwrap(), &ConnInfo::direct("http")).await.status()
}

#[tokio::test]
async fn foreign_host_names_are_refused() {
    let r = router();
    for host in ["attacker.example", "attacker.example:9298", "127.0.0.1.nip.io:9298", "evil.blob.attacker.example"] {
        assert_eq!(call(&r, "GET", "/__admin/info", &[("host", host)]).await, http::StatusCode::MISDIRECTED_REQUEST, "{host}");
        let imds = call(&r, "GET", "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net", &[("host", host), ("metadata", "true")]).await;
        assert_eq!(imds, http::StatusCode::MISDIRECTED_REQUEST, "{host}");
    }
    for host in ["127.0.0.1:9298", "localhost:9298", "[::1]:9298", "acct.blob.localhost:9298", "management.azure.com", "myvault.vault.azure.net", "host.docker.internal:9298", "10.1.2.3:9298"] {
        assert_eq!(call(&r, "GET", "/__admin/health", &[("host", host)]).await, http::StatusCode::OK, "{host}");
    }
    // A request without Host (HTTP/1.0) is served.
    assert_eq!(call(&r, "GET", "/__admin/health", &[]).await, http::StatusCode::OK);
}

#[tokio::test]
async fn reset_refuses_cross_site_posts() {
    let r = router();
    let host = ("host", "127.0.0.1:9298");
    for origin in ["https://evil.example", "null", "http://127.0.0.1:9999"] {
        let s = call(&r, "POST", "/__admin/reset", &[host, ("origin", origin), ("content-type", "application/x-www-form-urlencoded")]).await;
        assert_eq!(s, http::StatusCode::FORBIDDEN, "{origin}");
    }
    assert_eq!(call(&r, "POST", "/__admin/reset", &[host]).await, http::StatusCode::OK);
    assert_eq!(call(&r, "POST", "/__admin/reset", &[host, ("origin", "http://127.0.0.1:9298")]).await, http::StatusCode::OK);
}
