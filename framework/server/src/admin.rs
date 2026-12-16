// SPDX-License-Identifier: CC0-1.0

//! `/__admin/*`: health, connection info, the CA, stats, reset and the request console.

use crate::router::MultiServiceRouter;
use bytes::Bytes;
use http::HeaderMap;
use crate::{json_response, response, Response};
use http::{Method, StatusCode};
use serde_json::json;

pub async fn handle(
    router: &MultiServiceRouter,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &Bytes,
    request_id: &str,
) -> Response {
    match (method.as_str(), path.trim_end_matches('/')) {
        ("GET", "/__admin/health") | ("HEAD", "/__admin/health") => json_response(
            StatusCode::OK,
            &json!({ "status": "healthy", "services": router.service_names() }),
        ),
        ("GET", "/__admin/info") => json_response(StatusCode::OK, &info(router)),
        ("GET", "/__admin/ca.pem") => {
            response(StatusCode::OK, "application/x-pem-file", router.certificate_authority().pem().to_string())
        }
        ("GET", "/__admin/stats") => json_response(StatusCode::OK, &router.stats().snapshot()),
        ("GET", "/__admin/console") => crate::console::page(),
        ("POST", "/__admin/console/send") => crate::console::send(router, headers, body).await,
        ("POST", "/__admin/reset") => {
            // A form on any web site can POST here without a CORS preflight.
            if crate::console::cross_site_strict(headers) {
                return crate::errors::json_error(
                    StatusCode::FORBIDDEN,
                    "CrossSiteRequestRefused",
                    "POST /__admin/reset only accepts requests without an Origin header or from the emulator's own pages.",
                    request_id,
                );
            }
            router.reset();
            json_response(StatusCode::OK, &json!({ "reset": true }))
        }
        _ => crate::errors::json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "Unknown admin route. Admin routes: GET /__admin/health, /__admin/info, /__admin/ca.pem, /__admin/stats, /__admin/console; POST /__admin/reset, /__admin/console/send.",
            request_id,
        ),
    }
}

/// Everything a client needs to connect, as JSON.
pub fn info(router: &MultiServiceRouter) -> serde_json::Value {
    let ep = router.endpoints();
    let main = format!("https://{}", ep.main_authority);
    let creds = router.authenticator().client_credentials();
    let storage_cs = match (ep.blob_port, ep.queue_port, ep.table_port) {
        (Some(b), Some(q), Some(t)) => format!(
            "DefaultEndpointsProtocol=http;AccountName={a};AccountKey={k};BlobEndpoint=http://127.0.0.1:{b}/{a};QueueEndpoint=http://127.0.0.1:{q}/{a};TableEndpoint=http://127.0.0.1:{t}/{a};",
            a = crate::DEV_STORAGE_ACCOUNT,
            k = crate::DEV_STORAGE_KEY
        ),
        _ => format!(
            "DefaultEndpointsProtocol=https;AccountName={a};AccountKey={k};BlobEndpoint={main}/{a};",
            a = crate::DEV_STORAGE_ACCOUNT,
            k = crate::DEV_STORAGE_KEY
        ),
    };
    let cosmos = ep.cosmos_port.map(|p| format!("https://localhost:{p}/")).unwrap_or_else(|| format!("{main}/"));
    json!({
        "endpoint": main,
        "proxy": format!("http://{}", ep.main_authority),
        "authentication": router.authenticator().enabled(),
        "subscriptionId": crate::EMULATOR_SUBSCRIPTION_ID,
        "tenantId": crate::EMULATOR_TENANT_ID,
        "clientId": creds.client_id,
        "authorityHost": main,
        "certificateAuthority": crate::config::home_dir().join("ca.pem"),
        "services": router.service_names(),
        "connectionStrings": {
            "storage": storage_cs,
            "cosmos": format!("AccountEndpoint={cosmos};AccountKey={};", crate::DEV_COSMOS_KEY),
            "appConfiguration": format!("Endpoint={main};Id={};Secret={}", crate::DEV_APPCONFIG_ID, crate::DEV_APPCONFIG_SECRET),
            "serviceBus": format!(
                "Endpoint=sb://localhost;SharedAccessKeyName={};SharedAccessKey={};UseDevelopmentEmulator=true;",
                crate::DEV_SERVICEBUS_KEY_NAME, crate::DEV_SERVICEBUS_KEY
            ),
        },
        "compatibilityPorts": {
            "blob": ep.blob_port, "queue": ep.queue_port, "table": ep.table_port, "cosmos": ep.cosmos_port,
            "amqp": ep.amqp_port, "amqps": ep.amqps_port
        },
    })
}
