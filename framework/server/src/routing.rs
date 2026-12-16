// SPDX-License-Identifier: CC0-1.0

//! Which service a request is for.
//!
//! Azure has no single endpoint and no signing name to key on (the AWS emulator keys
//! on the SigV4 service name). A request reaches a service in one of three ways, and
//! each is resolved here, in this order:
//!
//! 1. **The listener.** A compatibility listener serves one service only (Azurite's
//!    `10000`/`10001`/`10002` for Blob/Queue/Table, the Cosmos DB emulator's `8081`).
//! 2. **The host name.** `<account>.blob.core.windows.net`, `<vault>.vault.azure.net`,
//!    `management.azure.com`, ... — reached through the HTTPS proxy mode or an
//!    `/etc/hosts` entry. Any suffix works (`<account>.blob.localhost` too): the label
//!    after the resource name picks the service.
//! 3. **The path**, on a bare host (`127.0.0.1`, `localhost`): `/subscriptions/...` is
//!    ARM, `/{tenant}/oauth2/...` is the identity endpoint, `/secrets/...` is Key
//!    Vault, `/{account}/{container}` is path-style storage (as Azurite serves it), and
//!    so on. Services whose resources are named by host serve a default resource
//!    named [`crate::BARE_HOST_RESOURCE`] on a bare host.

use http::{HeaderMap, Method};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RouteKey {
    Admin,
    Identity,
    Imds,
    Arm,
    Blob,
    Queue,
    Table,
    KeyVault,
    AppConfig,
    Cosmos,
    ServiceBus,
    EventGrid,
    Unknown,
}

impl RouteKey {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteKey::Admin => "admin",
            RouteKey::Identity => "identity",
            RouteKey::Imds => "imds",
            RouteKey::Arm => "arm",
            RouteKey::Blob => "blob",
            RouteKey::Queue => "queue",
            RouteKey::Table => "table",
            RouteKey::KeyVault => "keyvault",
            RouteKey::AppConfig => "appconfig",
            RouteKey::Cosmos => "cosmos",
            RouteKey::ServiceBus => "servicebus",
            RouteKey::EventGrid => "eventgrid",
            RouteKey::Unknown => "unknown",
        }
    }

    pub fn is_storage(self) -> bool {
        matches!(self, RouteKey::Blob | RouteKey::Queue | RouteKey::Table)
    }
}

/// The outcome of routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub key: RouteKey,
    /// Account / vault / store / namespace / topic the request addresses, if any.
    pub resource: Option<String>,
    /// Raw path prefix that names the resource (`/devstoreaccount1` in path-style
    /// storage), stripped before the service sees the path.
    pub prefix: String,
    /// True when the resource came from the host name.
    pub host_style: bool,
}

impl Route {
    pub fn new(key: RouteKey) -> Self {
        Route { key, resource: None, prefix: String::new(), host_style: false }
    }
}

/// What a listener contributes to routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerRole {
    /// The main endpoint: route by host and path.
    Main,
    /// A compatibility listener dedicated to one service.
    Dedicated(RouteKey),
}

/// Host labels that name a service, keyed by the label that follows the resource name.
fn service_from_label(label: &str) -> Option<RouteKey> {
    Some(match label {
        "blob" => RouteKey::Blob,
        "queue" => RouteKey::Queue,
        "table" => RouteKey::Table,
        "vault" | "managedhsm" => RouteKey::KeyVault,
        "azconfig" => RouteKey::AppConfig,
        "documents" => RouteKey::Cosmos,
        "servicebus" => RouteKey::ServiceBus,
        "eventgrid" => RouteKey::EventGrid,
        _ => return None,
    })
}

/// Host suffixes that belong to Azure: the proxy mode serves these and refuses every
/// other host, so code under test can never reach the real cloud (or anything else)
/// through the emulator.
pub const AZURE_HOST_SUFFIXES: &[&str] = &[
    "windows.net",
    "azure.com",
    "azure.net",
    "microsoftonline.com",
    "azconfig.io",
    "azure-api.net",
    "azurewebsites.net",
    "azurecr.io",
    "localhost",
];

/// Whether the proxy mode may serve `host`.
pub fn is_emulated_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "169.254.169.254" || is_bare_host(&host) {
        return true;
    }
    AZURE_HOST_SUFFIXES.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Environment variable naming extra host names (comma-separated; a leading `.`
/// or `*.` allows every subdomain) that requests may address, for `/etc/hosts`
/// set-ups that use a domain other than Azure's or `localhost`.
pub const ALLOWED_HOSTS_ENV: &str = "EMULATOR_ALLOWED_HOSTS";

fn extra_allowed_hosts() -> &'static [String] {
    static EXTRA: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    EXTRA.get_or_init(|| {
        std::env::var(ALLOWED_HOSTS_ENV)
            .unwrap_or_default()
            .split(',')
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect()
    })
}

/// Whether a request whose `Host` names `host` may be served.
///
/// A browser page on another site can make its own domain resolve to 127.0.0.1
/// (DNS rebinding) and then talk to the emulator as a same-origin page. Its
/// requests still carry the attacker's host name in `Host`, so only host names
/// the emulator serves are accepted: IP literals, `localhost`, Azure's domains,
/// and anything listed in `EMULATOR_ALLOWED_HOSTS`.
pub fn is_allowed_request_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || is_emulated_host(&host) {
        return true;
    }
    extra_allowed_hosts().iter().any(|allowed| match allowed.strip_prefix("*.").or_else(|| allowed.strip_prefix('.')) {
        Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
        None => host == *allowed,
    })
}

/// A host with no resource in it: an IP literal or `localhost`.
pub fn is_bare_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok() || h == "host.docker.internal"
}

/// Strip the port from an authority (`host:port`, `[v6]:port`).
pub fn host_only(authority: &str) -> String {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_ascii_lowercase();
        }
    }
    match a.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => {
            h.to_ascii_lowercase()
        }
        _ => a.to_ascii_lowercase(),
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

const KEYVAULT_COLLECTIONS: &[&str] = &[
    "secrets",
    "keys",
    "certificates",
    "deletedsecrets",
    "deletedkeys",
    "deletedcertificates",
    "rng",
    "storage",
    "deletedstorage",
    "securitydomain",
    "settings",
];
const APPCONFIG_COLLECTIONS: &[&str] =
    &["kv", "labels", "revisions", "locks", "snapshots", "operations"];
const ARM_ROOTS: &[&str] = &["subscriptions", "providers", "tenants", "resources", "locations"];
const IDENTITY_SECOND: &[&str] = &["oauth2", "v2.0", "discovery", ".well-known", "kerberos", "userrealm"];

/// Route a request. `authority` is the Host header (or the CONNECT target).
pub fn resolve(
    role: ListenerRole,
    authority: &str,
    method: &Method,
    raw_path: &str,
    query: &[(String, String)],
    headers: &HeaderMap,
) -> Route {
    let segs: Vec<&str> = raw_path.split('/').filter(|s| !s.is_empty()).collect();
    if raw_path.starts_with("/__admin") {
        return Route::new(RouteKey::Admin);
    }
    if let ListenerRole::Dedicated(key) = role {
        return if key.is_storage() {
            path_style_storage(key, &segs)
        } else {
            Route { key, resource: None, prefix: String::new(), host_style: false }
        };
    }

    let host = host_only(authority);
    if host == "169.254.169.254" {
        return Route::new(RouteKey::Imds);
    }
    if !host.is_empty() && !is_bare_host(&host) {
        if let Some(route) = route_by_host(&host) {
            return route;
        }
    }
    route_by_path(method, &segs, query, headers)
}

fn route_by_host(host: &str) -> Option<Route> {
    let labels: Vec<&str> = host.split('.').collect();
    let first = labels.first().copied().unwrap_or("");
    match first {
        "management" | "api-dogfood" => return Some(Route::new(RouteKey::Arm)),
        "login" | "sts" => return Some(Route::new(RouteKey::Identity)),
        _ => {}
    }
    if host.starts_with("login.microsoftonline") {
        return Some(Route::new(RouteKey::Identity));
    }
    for (i, label) in labels.iter().enumerate().skip(1) {
        if let Some(key) = service_from_label(label) {
            // Event Grid hosts carry a region label: `topic.eastus-1.eventgrid.azure.net`.
            let resource = if key == RouteKey::EventGrid { labels[0].to_string() } else { labels[..i].join(".") };
            return Some(Route {
                key,
                resource: Some(resource),
                prefix: String::new(),
                host_style: true,
            });
        }
    }
    None
}

fn path_style_storage(key: RouteKey, segs: &[&str]) -> Route {
    match segs.first() {
        Some(account) => Route {
            key,
            resource: Some(crate::util::percent_decode(account)),
            prefix: format!("/{account}"),
            host_style: false,
        },
        None => Route { key, resource: None, prefix: String::new(), host_style: false },
    }
}

/// Service Bus REST message paths: `/{queue}/messages[/head|/{id}/{lock}]` and
/// `/{topic}/subscriptions/{sub}/messages[...]`.
fn service_bus_message_path(segs: &[&str]) -> bool {
    let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
    match lower.iter().position(|s| s == "messages") {
        Some(1) => true,
        Some(3) => lower[1] == "subscriptions",
        _ => false,
    }
}

fn route_by_path(
    method: &Method,
    segs: &[&str],
    query: &[(String, String)],
    headers: &HeaderMap,
) -> Route {
    let q = |name: &str| query.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    let seg0 = segs.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let seg1 = segs.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let auth = header(headers, "authorization");
    let auth_lower = auth.to_ascii_lowercase();
    let api_version = q("api-version").unwrap_or("");

    // Path-style Event Grid on the main endpoint: `/eventgrid/{topic|namespace}/...`.
    if seg0 == "eventgrid" && segs.len() >= 2 {
        return Route { key: RouteKey::EventGrid, resource: Some(segs[1].to_string()), prefix: format!("/{}/{}", segs[0], segs[1]), host_style: false };
    }
    if seg0 == "metadata" && seg1 == "identity" || seg0 == "msi" {
        return Route::new(RouteKey::Imds);
    }
    if ARM_ROOTS.contains(&seg0.as_str()) && !header(headers, "x-ms-version").starts_with("20") {
        return Route::new(RouteKey::Arm);
    }
    if ARM_ROOTS.contains(&seg0.as_str()) && !api_version.is_empty() {
        return Route::new(RouteKey::Arm);
    }
    if seg0 == ".well-known"
        || matches!(seg0.as_str(), "common" | "organizations" | "consumers")
        || (segs.len() >= 2 && IDENTITY_SECOND.contains(&seg1.as_str()))
    {
        return Route::new(RouteKey::Identity);
    }
    // Cosmos DB: master-key / resource-token / AAD auth in its own `type=` form, or its
    // resource paths.
    if auth_lower.starts_with("type%3d")
        || auth_lower.starts_with("type=")
        || matches!(seg0.as_str(), "dbs" | "offers" | "media" | "addresses" | "partitionkeyranges")
        || (segs.is_empty()
            && !header(headers, "x-ms-version").is_empty()
            && q("comp").is_none()
            && q("restype").is_none()
            && api_version.is_empty())
    {
        return Route::new(RouteKey::Cosmos);
    }
    if APPCONFIG_COLLECTIONS.contains(&seg0.as_str())
        || (seg0 == "keys"
            && (auth_lower.starts_with("hmac-sha256")
                || header(headers, "accept").contains("appconfig")))
    {
        return Route::new(RouteKey::AppConfig);
    }
    if KEYVAULT_COLLECTIONS.contains(&seg0.as_str()) && !api_version.is_empty() {
        return Route::new(RouteKey::KeyVault);
    }
    if seg0 == "api" && seg1 == "events" || !header(headers, "aeg-sas-key").is_empty()
        || !header(headers, "aeg-sas-token").is_empty()
    {
        return Route::new(RouteKey::EventGrid);
    }
    let content_type = header(headers, "content-type");
    if auth.starts_with("SharedAccessSignature ")
        || seg0 == "$resources"
        || content_type.contains("atom+xml")
        || service_bus_message_path(segs) && !header(headers, "x-ms-version").starts_with("20")
    {
        return Route::new(RouteKey::ServiceBus);
    }
    if segs.is_empty() {
        // `GET /` with nothing that names a service.
        return Route::new(RouteKey::Unknown);
    }

    // Path-style storage: `/{account}/...`. Tell Table, Queue and Blob apart by what
    // their SDKs send.
    let table = !header(headers, "dataserviceversion").is_empty()
        || !header(headers, "maxdataserviceversion").is_empty()
        || header(headers, "accept").contains("odata")
        || segs.get(1).is_some_and(|s| s.starts_with("Tables") || s.contains('(') || *s == "$batch");
    if table {
        return path_style_storage(RouteKey::Table, segs);
    }
    let restype = q("restype").unwrap_or("");
    // A two-segment path without `restype` is a queue (`/{account}/{queue}`): every
    // container operation carries `restype=container`, and a blob write names a blob
    // type or a copy source. (A blob directly in `$root` is the one ambiguity.)
    let two_segment_queue = segs.len() == 2
        && restype.is_empty()
        && header(headers, "x-ms-blob-type").is_empty()
        && header(headers, "x-ms-copy-source").is_empty()
        && (matches!(*method, Method::PUT | Method::DELETE)
            || matches!(q("comp"), Some("metadata") | Some("acl")));
    let queue = segs.get(2).is_some_and(|s| *s == "messages") || two_segment_queue;
    if queue {
        return path_style_storage(RouteKey::Queue, segs);
    }
    path_style_storage(RouteKey::Blob, segs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(authority: &str, method: Method, path_and_query: &str, hdrs: &[(&str, &str)]) -> Route {
        let (path, q) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
        let query = crate::util::parse_query(Some(q));
        let mut headers = HeaderMap::new();
        for (k, v) in hdrs {
            headers.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        resolve(ListenerRole::Main, authority, &method, path, &query, &headers)
    }

    #[test]
    fn host_style() {
        let route = r("acct.blob.core.windows.net", Method::GET, "/c/b", &[]);
        assert_eq!(route.key, RouteKey::Blob);
        assert_eq!(route.resource.as_deref(), Some("acct"));
        assert_eq!(r("myvault.vault.azure.net", Method::GET, "/secrets/x", &[]).key, RouteKey::KeyVault);
        assert_eq!(r("s.azconfig.io", Method::GET, "/kv", &[]).key, RouteKey::AppConfig);
        assert_eq!(r("management.azure.com", Method::GET, "/subscriptions", &[]).key, RouteKey::Arm);
        assert_eq!(r("t1.eastus-1.eventgrid.azure.net", Method::POST, "/api/events", &[]).key, RouteKey::EventGrid);
        assert_eq!(r("t1.eastus-1.eventgrid.azure.net", Method::POST, "/api/events", &[]).resource.as_deref(), Some("t1"));
        let path_style = r("127.0.0.1:9298", Method::POST, "/eventgrid/t1/api/events", &[]);
        assert_eq!((path_style.key, path_style.resource.as_deref(), path_style.prefix.as_str()), (RouteKey::EventGrid, Some("t1"), "/eventgrid/t1"));
        assert_eq!(r("acct.blob.localhost:9298", Method::GET, "/c", &[]).resource.as_deref(), Some("acct"));
    }

    #[test]
    fn bare_host_paths() {
        assert_eq!(r("127.0.0.1:9298", Method::GET, "/subscriptions/x/resourceGroups?api-version=2021-04-01", &[]).key, RouteKey::Arm);
        assert_eq!(r("localhost", Method::POST, "/tid/oauth2/v2.0/token", &[]).key, RouteKey::Identity);
        assert_eq!(r("localhost", Method::GET, "/secrets/s1?api-version=7.5", &[]).key, RouteKey::KeyVault);
        assert_eq!(r("localhost", Method::GET, "/kv?api-version=2023-10-01", &[]).key, RouteKey::AppConfig);
        assert_eq!(r("localhost", Method::GET, "/dbs", &[("x-ms-version", "2018-12-31")]).key, RouteKey::Cosmos);
        assert_eq!(r("localhost", Method::GET, "/metadata/identity/oauth2/token", &[]).key, RouteKey::Imds);
        let blob = r("127.0.0.1", Method::PUT, "/devstoreaccount1/c?restype=container", &[]);
        assert_eq!((blob.key, blob.prefix.as_str()), (RouteKey::Blob, "/devstoreaccount1"));
        assert_eq!(r("127.0.0.1", Method::PUT, "/devstoreaccount1/q1", &[]).key, RouteKey::Queue);
        assert_eq!(r("127.0.0.1", Method::POST, "/devstoreaccount1/q1/messages", &[]).key, RouteKey::Queue);
        assert_eq!(r("127.0.0.1", Method::POST, "/devstoreaccount1/Tables", &[("accept", "application/json;odata=minimalmetadata")]).key, RouteKey::Table);
        assert_eq!(r("127.0.0.1", Method::PUT, "/devstoreaccount1/c/b", &[("x-ms-blob-type", "BlockBlob")]).key, RouteKey::Blob);
    }

    #[test]
    fn proxy_allowlist() {
        assert!(is_emulated_host("acct.blob.core.windows.net"));
        assert!(is_emulated_host("login.microsoftonline.com"));
        assert!(!is_emulated_host("example.com"));
        assert!(!is_emulated_host("evil-windows.net"));
    }
}
