// SPDX-License-Identifier: CC0-1.0

//! What Blob, Queue and Table storage share.
//!
//! * [`account_name`]: the storage account a request addresses.
//! * [`authorize`]: whether the request's identity may perform an operation
//!   (SAS permissions, services, resource types and scope; anonymous access).
//! * [`check_conditions`]: `If-Match`, `If-None-Match`, `If-Modified-Since`,
//!   `If-Unmodified-Since`.
//! * [`ServiceProperties`]: the `?restype=service&comp=properties` document.
//! * [`AccessPolicy`]: stored access policies (`?comp=acl`) that a SAS `si` names.
//! * [`Accounts`]: account SKU/kind as the resource provider created them.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use emulator_server::auth::{Identity, SasGrant, SasKind};
use emulator_server::util::{self, xml_escape};
use emulator_server::xml::{self, XmlNode};
use emulator_server::{set_header, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::StatusCode;
use std::collections::{BTreeMap, HashMap};

/// The REST API version answered when the client sends none.
pub const DEFAULT_VERSION: &str = "2025-11-05";

/// The storage account a request addresses (`devstoreaccount1` on a bare host).
pub fn account_name(req: &ServiceRequest) -> String {
    let r = req.resource();
    let r = r.strip_suffix("-secondary").unwrap_or(&r).to_string();
    if r == emulator_server::BARE_HOST_RESOURCE {
        emulator_server::DEV_STORAGE_ACCOUNT.to_string()
    } else {
        r
    }
}

/// Whether the request addresses the read-only secondary endpoint.
pub fn is_secondary(req: &ServiceRequest) -> bool {
    req.resource().ends_with("-secondary")
}

/// Account properties as the resource provider set them.
#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub sku: String,
    pub kind: String,
    pub hns: bool,
}

impl Default for AccountInfo {
    fn default() -> Self {
        AccountInfo { sku: "Standard_RAGRS".into(), kind: "StorageV2".into(), hns: false }
    }
}

#[derive(Debug, Default)]
pub struct Accounts {
    pub accounts: HashMap<String, AccountInfo>,
}

pub fn account_info(engine: &InMemoryEngine, account: &str) -> AccountInfo {
    engine.state::<Accounts>().lock().accounts.get(&account.to_ascii_lowercase()).cloned().unwrap_or_default()
}

/// A refusal: status, error code, message.
#[derive(Debug, Clone)]
pub struct Denied {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl Denied {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Denied { status, code: code.into(), message: message.into() }
    }

    /// As the XML error Blob and Queue storage write.
    pub fn xml(&self, req: &ServiceRequest) -> Response {
        let mut r = emulator_server::errors::storage_xml_error(self.status, &self.code, &self.message, &req.request_id);
        finish(req, &mut r);
        r
    }

    /// As the JSON error Table storage writes.
    pub fn json(&self, req: &ServiceRequest) -> Response {
        let mut r = emulator_server::errors::table_json_error(self.status, &self.code, &self.message, &req.request_id);
        finish(req, &mut r);
        r
    }
}

pub fn auth_failed(message: &str) -> Denied {
    Denied::new(
        StatusCode::FORBIDDEN,
        "AuthorizationFailure",
        format!("This request is not authorized to perform this operation. {message}").trim().to_string(),
    )
}

/// What an operation needs from the caller.
#[derive(Debug, Clone)]
pub struct Need<'a> {
    /// SAS permission letter (`r`, `a`, `c`, `w`, `d`, `l`, `u`, `p`, `t`, `f`, `x`, ...).
    pub perm: char,
    /// Account SAS resource type: `s` service, `c` container/queue/table, `o` object.
    pub rtype: char,
    /// Container, queue or table the operation addresses.
    pub container: Option<&'a str>,
    /// Blob name.
    pub object: Option<&'a str>,
}

impl<'a> Need<'a> {
    pub fn service(perm: char) -> Self {
        Need { perm, rtype: 's', container: None, object: None }
    }
    pub fn container(perm: char, container: &'a str) -> Self {
        Need { perm, rtype: 'c', container: Some(container), object: None }
    }
    pub fn object(perm: char, container: &'a str, object: &'a str) -> Self {
        Need { perm, rtype: 'o', container: Some(container), object: Some(object) }
    }
}

/// A stored access policy (`SignedIdentifier`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccessPolicy {
    pub id: String,
    pub start: Option<String>,
    pub expiry: Option<String>,
    pub permission: Option<String>,
}

/// Parse a `SignedIdentifiers` document.
pub fn parse_acl(body: &[u8]) -> Result<Vec<AccessPolicy>, Denied> {
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let root = xml::parse(&text).map_err(|_| invalid_xml())?;
    let root = if root.local().eq_ignore_ascii_case("SignedIdentifiers") { root } else { root.find("SignedIdentifiers").cloned().unwrap_or(root) };
    let mut out = Vec::new();
    for si in root.children_named("SignedIdentifier") {
        let id = si.child_text("Id").unwrap_or_default();
        if id.len() > 64 {
            return Err(invalid_xml());
        }
        let ap = si.child("AccessPolicy");
        let get = |n: &str| ap.and_then(|a| a.child_text(n)).filter(|s| !s.is_empty());
        out.push(AccessPolicy { id, start: get("Start"), expiry: get("Expiry"), permission: get("Permission") });
    }
    if out.len() > 5 {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidXmlDocument", "XML specified is not syntactically valid."));
    }
    Ok(out)
}

pub fn acl_xml(policies: &[AccessPolicy]) -> String {
    let mut w = emulator_server::xml::XmlWriter::new();
    w.open("SignedIdentifiers");
    for p in policies {
        w.open("SignedIdentifier").elem("Id", &p.id).open("AccessPolicy");
        w.elem_opt("Start", p.start.as_deref()).elem_opt("Expiry", p.expiry.as_deref()).elem_opt("Permission", p.permission.as_deref());
        w.close().close();
    }
    w.close();
    w.finish()
}

pub fn invalid_xml() -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "InvalidXmlDocument", "XML specified is not syntactically valid.")
}

/// Check that the request's identity may do what `need` describes.
///
/// `anonymous_ok` is for public-access containers. `policy` resolves a SAS `si`
/// against the stored access policies of the container, queue or table.
pub fn authorize(
    req: &ServiceRequest,
    need: &Need<'_>,
    anonymous_ok: bool,
    policy: &dyn Fn(&str) -> Option<AccessPolicy>,
) -> Result<(), Denied> {
    match &req.identity {
        Identity::Unverified | Identity::StorageSharedKey { .. } | Identity::Bearer(_) => Ok(()),
        Identity::Anonymous => {
            if anonymous_ok {
                Ok(())
            } else if need.container.is_some() && req.route.key == RouteKey::Blob {
                Err(Denied::new(StatusCode::NOT_FOUND, if need.object.is_some() { "BlobNotFound" } else { "ResourceNotFound" }, if need.object.is_some() { "The specified blob does not exist." } else { "The specified resource does not exist." }))
            } else {
                Err(Denied::new(
                    StatusCode::UNAUTHORIZED,
                    "NoAuthenticationInformation",
                    "Server failed to authenticate the request. Please refer to the information in the www-authenticate header.",
                ))
            }
        }
        Identity::StorageSas(g) => authorize_sas(req, g, need, policy),
        _ => Err(auth_failed("")),
    }
}

fn authorize_sas(req: &ServiceRequest, g: &SasGrant, need: &Need<'_>, policy: &dyn Fn(&str) -> Option<AccessPolicy>) -> Result<(), Denied> {
    let mut permissions = g.permissions.clone();
    if let Some(si) = &g.identifier {
        let p = policy(si).ok_or_else(|| {
            Denied::new(StatusCode::FORBIDDEN, "AuthenticationFailed", format!("Server failed to authenticate the request. The specified signed identifier '{si}' does not exist."))
        })?;
        if let Some(exp) = p.expiry.as_deref().and_then(util::parse_iso8601) {
            if exp < util::now() && g.expiry.is_none() {
                return Err(Denied::new(StatusCode::FORBIDDEN, "AuthenticationFailed", "Server failed to authenticate the request. Signed expiry time has passed."));
            }
        } else if g.expiry.as_deref().unwrap_or("").is_empty() {
            // Neither the SAS nor its policy says when it expires: Azure refuses it.
            return Err(Denied::new(StatusCode::FORBIDDEN, "AuthenticationFailed", "Server failed to authenticate the request. Signed expiry time must be given in the SAS or in its stored access policy."));
        }
        if permissions.is_empty() {
            permissions = p.permission.unwrap_or_default();
        }
    }
    let svc = req.route.key;
    match g.kind {
        SasKind::Account => {
            if !g.allows_service(svc) {
                return Err(Denied::new(StatusCode::FORBIDDEN, "AuthorizationServiceMismatch", "This request is not authorized to perform this operation using this service."));
            }
            if !g.allows_resource_type(need.rtype) {
                return Err(Denied::new(StatusCode::FORBIDDEN, "AuthorizationResourceTypeMismatch", "This request is not authorized to perform this operation using this resource type."));
            }
        }
        _ => {
            // A service or user delegation SAS is scoped to one container/queue/table
            // (and, for `sr=b`, one blob).
            let canon: Vec<&str> = g.canonical_resource.split('/').filter(|s| !s.is_empty()).collect();
            let scope_container = canon.get(2).copied();
            let scope_object = if canon.len() > 3 { Some(canon[3..].join("/")) } else { None };
            let same = |a: Option<&str>, b: Option<&str>| match (a, b) {
                (Some(a), Some(b)) => if svc == RouteKey::Blob { a == b } else { a.eq_ignore_ascii_case(b) },
                _ => false,
            };
            let table_scope = g.table_name.as_deref().or(scope_container);
            let target_ok = match need.rtype {
                's' => false,
                'c' => same(need.container, if svc == RouteKey::Table { table_scope } else { scope_container }) && scope_object.is_none(),
                _ => {
                    let c_ok = same(need.container, if svc == RouteKey::Table { table_scope } else { scope_container });
                    let o_ok = match (&scope_object, g.signed_resource.as_str()) {
                        (None, _) => true,
                        (Some(o), "d") => need.object.is_some_and(|n| n.starts_with(&format!("{o}/")) || n == o),
                        (Some(o), _) => need.object == Some(o.as_str()),
                    };
                    c_ok && o_ok
                }
            };
            // Listing blobs of the SAS's container is a container-level `l`.
            let listing = need.rtype == 'c' && need.perm == 'l' && same(need.container, scope_container);
            if !target_ok && !listing {
                return Err(auth_failed("The SAS does not grant access to this resource."));
            }
        }
    }
    let ok = permissions.contains(need.perm)
        // Write implies the narrower add/create on a blob.
        || (matches!(need.perm, 'a' | 'c') && permissions.contains('w'));
    if !ok {
        return Err(Denied::new(StatusCode::FORBIDDEN, "AuthorizationPermissionMismatch", "This request is not authorized to perform this operation using this permission."));
    }
    Ok(())
}

/// Conditional headers. `etag`/`last_modified` describe the current resource
/// (`None` when it does not exist). `read` makes failed `If-None-Match` /
/// `If-Modified-Since` a `304` instead of a `412`.
pub fn check_conditions(req: &ServiceRequest, etag: Option<&str>, last_modified: Option<DateTime<Utc>>, read: bool) -> Result<(), Denied> {
    check_conditions_with(req, etag, last_modified, read, "")
}

/// Same as [`check_conditions`] for the `x-ms-source-if-*` headers (prefix `x-ms-source-`).
pub fn check_conditions_with(req: &ServiceRequest, etag: Option<&str>, last_modified: Option<DateTime<Utc>>, read: bool, prefix: &str) -> Result<(), Denied> {
    let h = |n: &str| req.h(&format!("{prefix}{n}"));
    let not_met = || Denied::new(StatusCode::PRECONDITION_FAILED, if prefix.is_empty() { "ConditionNotMet" } else { "SourceConditionNotMet" }, "The condition specified using HTTP conditional header(s) is not met.");
    let not_modified = || Denied::new(StatusCode::NOT_MODIFIED, "ConditionNotMet", "The condition specified using HTTP conditional header(s) is not met.");
    let matches = |list: &str| list.split(',').map(str::trim).any(|t| t == "*" && etag.is_some() || etag.is_some_and(|e| t.trim_matches('"') == e.trim_matches('"')));
    if let Some(m) = h("if-match") {
        if !matches(m) {
            return Err(not_met());
        }
    }
    if let Some(m) = h("if-none-match") {
        if matches(m) {
            return Err(if read { not_modified() } else { not_met() });
        }
    }
    let secs = |t: DateTime<Utc>| t.timestamp();
    if let (Some(since), Some(lm)) = (h("if-modified-since").and_then(util::parse_rfc1123), last_modified) {
        if secs(lm) <= secs(since) {
            return Err(if read { not_modified() } else { not_met() });
        }
    }
    if let (Some(since), Some(lm)) = (h("if-unmodified-since").and_then(util::parse_rfc1123), last_modified) {
        if secs(lm) > secs(since) {
            return Err(not_met());
        }
    }
    Ok(())
}

/// Headers every storage response carries.
pub fn finish(req: &ServiceRequest, resp: &mut Response) {
    let version = req.h("x-ms-version").unwrap_or(DEFAULT_VERSION).to_string();
    set_header(resp, "x-ms-version", version);
}

/// An XML response with the storage headers.
pub fn xml_response(req: &ServiceRequest, status: StatusCode, body: String) -> Response {
    let mut r = emulator_server::response(status, "application/xml", Bytes::from(body));
    finish(req, &mut r);
    r
}

pub fn empty(req: &ServiceRequest, status: StatusCode) -> Response {
    let mut r = emulator_server::empty(status);
    finish(req, &mut r);
    r
}

/// User metadata from `x-ms-meta-*` headers.
pub fn metadata_from_headers(req: &ServiceRequest) -> Result<BTreeMap<String, String>, Denied> {
    let mut out = BTreeMap::new();
    for (k, v) in req.headers.iter() {
        if let Some(name) = k.as_str().strip_prefix("x-ms-meta-") {
            let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid {
                return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidMetadata", "The metadata specified is invalid. It has characters that are not permitted."));
            }
            out.insert(name.to_string(), v.to_str().unwrap_or("").to_string());
        }
    }
    let size: usize = out.iter().map(|(k, v)| k.len() + v.len()).sum();
    if size > 8 * 1024 {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "MetadataTooLarge", "The size of the request metadata exceeds the maximum size permitted."));
    }
    Ok(out)
}

/// Write `x-ms-meta-*` headers. Header names are case-insensitive on the wire;
/// clients read them back as written.
pub fn set_metadata_headers(resp: &mut Response, meta: &BTreeMap<String, String>) {
    for (k, v) in meta {
        set_header(resp, &format!("x-ms-meta-{k}"), v);
    }
}

pub fn metadata_xml(w: &mut emulator_server::xml::XmlWriter, meta: &BTreeMap<String, String>) {
    w.open("Metadata");
    for (k, v) in meta {
        w.elem(k, v);
    }
    w.close();
}

/// `StorageServiceProperties`: kept element by element, so a `PUT` that omits an
/// element leaves it unchanged (as the service does).
#[derive(Debug, Clone)]
pub struct ServiceProperties {
    elements: BTreeMap<String, XmlNode>,
    order: &'static [&'static str],
}

fn node(name: &str, children: Vec<XmlNode>, text: &str) -> XmlNode {
    XmlNode { name: name.into(), attrs: vec![], text: text.into(), children }
}

fn metrics(name: &str, with_apis: bool) -> XmlNode {
    let mut c = vec![node("Version", vec![], "1.0"), node("Enabled", vec![], "false")];
    if with_apis {
        let _ = &mut c;
    }
    c.push(node("RetentionPolicy", vec![node("Enabled", vec![], "false")], ""));
    node(name, c, "")
}

impl ServiceProperties {
    pub fn new(service: RouteKey) -> Self {
        let mut elements = BTreeMap::new();
        let logging = node(
            "Logging",
            vec![
                node("Version", vec![], "1.0"),
                node("Delete", vec![], "false"),
                node("Read", vec![], "false"),
                node("Write", vec![], "false"),
                node("RetentionPolicy", vec![node("Enabled", vec![], "false")], ""),
            ],
            "",
        );
        elements.insert("Logging".into(), logging);
        elements.insert("HourMetrics".into(), metrics("HourMetrics", true));
        elements.insert("MinuteMetrics".into(), metrics("MinuteMetrics", true));
        elements.insert("Cors".into(), node("Cors", vec![], ""));
        let order: &'static [&'static str] = match service {
            RouteKey::Blob => {
                elements.insert("DeleteRetentionPolicy".into(), node("DeleteRetentionPolicy", vec![node("Enabled", vec![], "false")], ""));
                elements.insert("StaticWebsite".into(), node("StaticWebsite", vec![node("Enabled", vec![], "false")], ""));
                &["Logging", "HourMetrics", "MinuteMetrics", "Cors", "DefaultServiceVersion", "DeleteRetentionPolicy", "StaticWebsite"]
            }
            _ => &["Logging", "HourMetrics", "MinuteMetrics", "Cors"],
        };
        ServiceProperties { elements, order }
    }

    pub fn apply(&mut self, body: &[u8]) -> Result<(), Denied> {
        let text = String::from_utf8_lossy(body);
        let root = xml::parse(&text).map_err(|_| invalid_xml())?;
        if !root.local().eq_ignore_ascii_case("StorageServiceProperties") {
            return Err(invalid_xml());
        }
        for c in &root.children {
            if let Some(name) = self.order.iter().find(|n| n.eq_ignore_ascii_case(c.local())) {
                if *name == "Cors" && c.children_named("CorsRule").count() > 5 {
                    return Err(invalid_xml());
                }
                self.elements.insert(name.to_string(), c.clone());
            }
        }
        Ok(())
    }

    pub fn to_xml(&self) -> String {
        let mut s = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties>");
        for n in self.order {
            if let Some(e) = self.elements.get(*n) {
                s.push_str(&e.to_xml());
            }
        }
        s.push_str("</StorageServiceProperties>");
        s
    }

    /// The element `name` (e.g. `StaticWebsite`), if set.
    pub fn element(&self, name: &str) -> Option<&XmlNode> {
        self.elements.get(name)
    }

    /// CORS rules: (origins, methods, allowed headers, exposed headers, max age).
    pub fn cors_rules(&self) -> Vec<CorsRule> {
        let Some(cors) = self.elements.get("Cors") else { return vec![] };
        cors.children_named("CorsRule")
            .map(|r| CorsRule {
                origins: r.child_text("AllowedOrigins").unwrap_or_default(),
                methods: r.child_text("AllowedMethods").unwrap_or_default(),
                allowed_headers: r.child_text("AllowedHeaders").unwrap_or_default(),
                exposed_headers: r.child_text("ExposedHeaders").unwrap_or_default(),
                max_age: r.child_text("MaxAgeInSeconds").unwrap_or_default(),
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct CorsRule {
    pub origins: String,
    pub methods: String,
    pub allowed_headers: String,
    pub exposed_headers: String,
    pub max_age: String,
}

/// Answer a CORS preflight (`OPTIONS`) from the service's CORS rules.
pub fn preflight(req: &ServiceRequest, rules: &[CorsRule]) -> Response {
    let origin = req.h("origin").unwrap_or("");
    let method = req.h("access-control-request-method").unwrap_or("");
    let rule = rules.iter().find(|r| {
        (r.origins == "*" || r.origins.split(',').any(|o| o.trim().eq_ignore_ascii_case(origin)))
            && r.methods.split(',').any(|m| m.trim().eq_ignore_ascii_case(method))
    });
    match rule {
        Some(r) => {
            let mut resp = empty(req, StatusCode::OK);
            set_header(&mut resp, "access-control-allow-origin", if r.origins == "*" { "*" } else { origin });
            set_header(&mut resp, "access-control-allow-methods", method);
            if let Some(h) = req.h("access-control-request-headers") {
                set_header(&mut resp, "access-control-allow-headers", h);
            }
            if !r.max_age.is_empty() {
                set_header(&mut resp, "access-control-max-age", &r.max_age);
            }
            if r.origins != "*" {
                set_header(&mut resp, "access-control-allow-credentials", "true");
            }
            resp
        }
        None => Denied::new(StatusCode::FORBIDDEN, "CorsPreflightFailure", "CORS not enabled or no matching rule found for this request.").xml(req),
    }
}

/// Add CORS response headers for a simple (non-preflight) request with `Origin`.
pub fn apply_cors(req: &ServiceRequest, rules: &[CorsRule], resp: &mut Response) {
    let Some(origin) = req.h("origin") else { return };
    if let Some(r) = rules.iter().find(|r| {
        (r.origins == "*" || r.origins.split(',').any(|o| o.trim().eq_ignore_ascii_case(origin)))
            && r.methods.split(',').any(|m| m.trim().eq_ignore_ascii_case(req.method.as_str()))
    }) {
        set_header(resp, "access-control-allow-origin", if r.origins == "*" { "*" } else { origin });
        if !r.exposed_headers.is_empty() {
            set_header(resp, "access-control-expose-headers", &r.exposed_headers);
        }
        if r.origins != "*" {
            set_header(resp, "access-control-allow-credentials", "true");
        }
        set_header(resp, "vary", "Origin");
    }
}

/// `x-ms-account-kind` / `x-ms-sku-name` for `?restype=account&comp=properties`.
pub fn account_properties(req: &ServiceRequest, engine: &InMemoryEngine) -> Response {
    let info = account_info(engine, &account_name(req));
    let mut r = empty(req, StatusCode::OK);
    set_header(&mut r, "x-ms-sku-name", &info.sku);
    set_header(&mut r, "x-ms-account-kind", &info.kind);
    set_header(&mut r, "x-ms-is-hns-enabled", if info.hns { "true" } else { "false" });
    r
}

/// The `?restype=service&comp=stats` document (secondary endpoint only).
pub fn service_stats(req: &ServiceRequest) -> Response {
    if !is_secondary(req) {
        return Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid.").xml(req);
    }
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceStats><GeoReplication><Status>live</Status><LastSyncTime>{}</LastSyncTime></GeoReplication></StorageServiceStats>",
        util::rfc1123(util::now())
    );
    xml_response(req, StatusCode::OK, body)
}

/// Escape a value for XML text.
pub fn esc(s: &str) -> String {
    xml_escape(s)
}

/// An opaque continuation marker for listings.
pub fn encode_marker(s: &str) -> String {
    util::b64(s.as_bytes())
}

pub fn decode_marker(s: &str) -> Option<String> {
    util::b64_decode(s).and_then(|b| String::from_utf8(b).ok())
}

/// `maxresults` (1..=5000, default 5000).
pub fn max_results(req: &ServiceRequest) -> Result<usize, Denied> {
    match req.q("maxresults") {
        None => Ok(5000),
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n >= 1 => Ok(n.min(5000)),
            _ => Err(Denied::new(StatusCode::BAD_REQUEST, "OutOfRangeQueryParameterValue", "One of the query parameters specified in the request URI is outside the permissible range.")),
        },
    }
}

/// Lease state of a container or blob.
#[derive(Debug, Clone, Default)]
pub struct Lease {
    pub id: Option<String>,
    /// Seconds, or -1 for infinite.
    pub duration: i64,
    pub expires: Option<DateTime<Utc>>,
    pub broken_until: Option<DateTime<Utc>>,
    pub broken: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Available,
    Leased,
    Expired,
    Breaking,
    Broken,
}

impl Lease {
    pub fn state(&self) -> LeaseState {
        let now = util::now();
        if let Some(id) = &self.id {
            let _ = id;
            if let Some(until) = self.broken_until {
                return if until > now { LeaseState::Breaking } else { LeaseState::Broken };
            }
            match self.expires {
                Some(e) if e <= now => LeaseState::Expired,
                _ => LeaseState::Leased,
            }
        } else if self.broken {
            LeaseState::Broken
        } else {
            LeaseState::Available
        }
    }

    pub fn active_id(&self) -> Option<&str> {
        match self.state() {
            LeaseState::Leased | LeaseState::Breaking => self.id.as_deref(),
            _ => None,
        }
    }

    /// (`x-ms-lease-state`, `x-ms-lease-status`, `x-ms-lease-duration`).
    pub fn headers(&self) -> (&'static str, &'static str, Option<&'static str>) {
        match self.state() {
            LeaseState::Available => ("available", "unlocked", None),
            LeaseState::Leased => ("leased", "locked", Some(if self.duration < 0 { "infinite" } else { "fixed" })),
            LeaseState::Expired => ("expired", "unlocked", None),
            LeaseState::Breaking => ("breaking", "locked", None),
            LeaseState::Broken => ("broken", "unlocked", None),
        }
    }

    /// Check a write: a leased resource needs its lease id; an unleased one must not get one.
    pub fn check_write(&self, req: &ServiceRequest, blob: bool) -> Result<(), Denied> {
        let given = req.h("x-ms-lease-id");
        match (self.active_id(), given) {
            (Some(id), Some(g)) if id.eq_ignore_ascii_case(g) => Ok(()),
            (Some(_), Some(_)) => Err(Denied::new(StatusCode::PRECONDITION_FAILED, if blob { "LeaseIdMismatchWithBlobOperation" } else { "LeaseIdMismatchWithContainerOperation" }, "The lease ID specified did not match the lease ID for the resource.")),
            (Some(_), None) => Err(Denied::new(StatusCode::PRECONDITION_FAILED, if blob { "LeaseIdMissing" } else { "LeaseIdMissing" }, "There is currently a lease on the resource and no lease ID was specified in the request.")),
            (None, Some(_)) => Err(Denied::new(StatusCode::PRECONDITION_FAILED, if blob { "LeaseNotPresentWithBlobOperation" } else { "LeaseNotPresentWithContainerOperation" }, "There is currently no lease on the resource.")),
            (None, None) => Ok(()),
        }
    }

    /// Apply `x-ms-lease-action`; returns the response headers to set.
    pub fn act(&mut self, req: &ServiceRequest, blob: bool) -> Result<(StatusCode, Vec<(&'static str, String)>), Denied> {
        let action = req.h("x-ms-lease-action").unwrap_or("").to_ascii_lowercase();
        let given = req.h("x-ms-lease-id").map(str::to_string);
        let now = util::now();
        let what = if blob { "blob" } else { "container" };
        let mismatch = || Denied::new(StatusCode::CONFLICT, "LeaseIdMismatchWithLeaseOperation", "The lease ID specified did not match the lease ID for the resource with the specified lease operation.");
        let state = self.state();
        match action.as_str() {
            "acquire" => {
                let duration: i64 = req.h("x-ms-lease-duration").and_then(|d| d.parse().ok()).unwrap_or(-1);
                if duration != -1 && !(15..=60).contains(&duration) {
                    return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", "The value for one of the HTTP headers is not in the correct format."));
                }
                let proposed = req.h("x-ms-proposed-lease-id").map(str::to_string).unwrap_or_else(util::new_uuid);
                match state {
                    LeaseState::Leased if !self.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(&proposed)) => {
                        return Err(Denied::new(StatusCode::CONFLICT, "LeaseAlreadyPresent", "There is already a lease present."))
                    }
                    LeaseState::Breaking => {
                        return Err(Denied::new(StatusCode::CONFLICT, "LeaseIsBreakingAndCannotBeAcquired", "There is already a breaking lease present."))
                    }
                    _ => {}
                }
                *self = Lease { id: Some(proposed.clone()), duration, expires: (duration > 0).then(|| now + chrono::Duration::seconds(duration)), broken_until: None, broken: false };
                Ok((StatusCode::CREATED, vec![("x-ms-lease-id", proposed)]))
            }
            "renew" => {
                let g = given.ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredHeader", "An HTTP header that's mandatory for this request is not specified."))?;
                if !self.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(&g)) {
                    return Err(mismatch());
                }
                if matches!(state, LeaseState::Breaking | LeaseState::Broken) {
                    return Err(Denied::new(StatusCode::CONFLICT, "LeaseIsBrokenAndCannotBeRenewed", "The lease ID matched, but the lease has been broken explicitly and cannot be renewed."));
                }
                self.expires = (self.duration > 0).then(|| now + chrono::Duration::seconds(self.duration));
                Ok((StatusCode::OK, vec![("x-ms-lease-id", g)]))
            }
            "change" => {
                let g = given.ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredHeader", "An HTTP header that's mandatory for this request is not specified."))?;
                let proposed = req.h("x-ms-proposed-lease-id").map(str::to_string).ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredHeader", "An HTTP header that's mandatory for this request is not specified."))?;
                let cur = self.active_id().map(str::to_string);
                match cur {
                    Some(c) if c.eq_ignore_ascii_case(&g) || c.eq_ignore_ascii_case(&proposed) => {
                        self.id = Some(proposed.clone());
                        Ok((StatusCode::OK, vec![("x-ms-lease-id", proposed)]))
                    }
                    Some(_) => Err(mismatch()),
                    None => Err(Denied::new(StatusCode::CONFLICT, "LeaseNotPresentWithLeaseOperation", format!("There is currently no lease on the {what}."))),
                }
            }
            "release" => {
                let g = given.ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredHeader", "An HTTP header that's mandatory for this request is not specified."))?;
                if !self.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(&g)) {
                    return Err(mismatch());
                }
                *self = Lease::default();
                Ok((StatusCode::OK, vec![]))
            }
            "break" => {
                if matches!(state, LeaseState::Available) {
                    return Err(Denied::new(StatusCode::CONFLICT, "LeaseNotPresentWithLeaseOperation", format!("There is currently no lease on the {what}.")));
                }
                let period: Option<i64> = req.h("x-ms-lease-break-period").and_then(|d| d.parse().ok());
                let remaining = match self.expires {
                    Some(e) if self.duration > 0 => (e - now).num_seconds().max(0),
                    _ => 0,
                };
                let wait = match period {
                    Some(p) if self.duration > 0 => p.min(remaining),
                    Some(p) => p,
                    None => remaining,
                };
                if matches!(state, LeaseState::Leased) {
                    self.broken_until = Some(now + chrono::Duration::seconds(wait));
                }
                let left = self.broken_until.map(|u| (u - now).num_seconds().max(0)).unwrap_or(0);
                Ok((StatusCode::ACCEPTED, vec![("x-ms-lease-time", left.to_string())]))
            }
            _ => Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", "The value for one of the HTTP headers is not in the correct format.")),
        }
    }
}
