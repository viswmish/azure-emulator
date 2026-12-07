// SPDX-License-Identifier: CC0-1.0

//! Azure Blob Storage.
//!
//! Containers (metadata, ACLs and stored access policies, public access, leases),
//! block blobs (Put Blob, Put Block, Put Block List, Get Block List, Put Blob From
//! URL), page blobs (Put Page, Clear Page, Get Page Ranges with diffs, resize,
//! sequence numbers), append blobs (Append Block, seal), snapshots, leases, index
//! tags with Find Blobs by Tags, access tiers, Copy Blob (completes at once),
//! blob batch, conditional headers, range reads, CORS, account and service
//! properties, and user delegation keys. Authentication and SAS verification
//! happen in the framework; this crate only checks what the verified identity may
//! do ([`storage_common::authorize`]).
//!
//! The crate also carries the `Microsoft.Storage` resource-provider hook: a storage
//! account created through ARM gets keys the data plane accepts, endpoints that
//! point at this emulator, and `listKeys` / `regenerateKey` / SAS actions.

pub mod batch;
pub mod blob;
pub mod list;
pub mod model;
pub mod rp;

use async_trait::async_trait;
use emulator_server::auth::{AuthFailure, AuthRequirement, Identity};
use emulator_server::{set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use model::{BlobState, Container};
use std::sync::Arc;
use storage_common::{self as sc, Denied, Need};

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        rp::register(&engine);
        Service { engine }
    }

    pub fn engine(&self) -> &Arc<InMemoryEngine> {
        &self.engine
    }
}

pub type Result<T> = std::result::Result<T, Denied>;

pub(crate) fn not_found_container() -> Denied {
    Denied::new(StatusCode::NOT_FOUND, "ContainerNotFound", "The specified container does not exist.")
}

pub(crate) fn not_found_blob() -> Denied {
    Denied::new(StatusCode::NOT_FOUND, "BlobNotFound", "The specified blob does not exist.")
}

pub(crate) fn bad_header(name: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", format!("The value for one of the HTTP headers is not in the correct format. ({name})"))
}

pub(crate) fn missing_header(name: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredHeader", format!("An HTTP header that's mandatory for this request is not specified. ({name})"))
}

pub(crate) fn invalid_query(name: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", format!("Value for one of the query parameters specified in the request URI is invalid. ({name})"))
}

pub(crate) fn unsupported() -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")
}

/// Container names: 3-63 characters of lowercase letters, digits and single
/// hyphens, starting with a letter or digit; plus `$root`, `$web` and `$logs`.
pub fn valid_container_name(name: &str) -> bool {
    if matches!(name, "$root" | "$web" | "$logs") {
        return true;
    }
    let len_ok = (3..=63).contains(&name.len());
    let chars_ok = name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let start_ok = name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    len_ok && chars_ok && start_ok && !name.ends_with('-') && !name.contains("--")
}

/// What a request addresses.
pub(crate) enum Target {
    Service,
    Container(String),
    Blob(String, String),
}

pub(crate) fn target(req: &ServiceRequest) -> Target {
    let raw = req.raw_segments();
    let raw: Vec<&str> = if raw.last() == Some(&"") && raw.len() == 1 { vec![] } else { raw };
    match raw.as_slice() {
        [] => Target::Service,
        [c] => {
            let c = emulator_server::util::percent_decode(c);
            // A single segment without `restype=container` is a blob in `$root`.
            let is_container = req.q("restype").is_some_and(|r| r.eq_ignore_ascii_case("container"))
                || (req.q("comp").is_some_and(|c| c.eq_ignore_ascii_case("list")))
                || req.method == Method::OPTIONS;
            if is_container || c.starts_with('$') {
                Target::Container(c)
            } else {
                Target::Blob("$root".into(), c)
            }
        }
        [c, rest @ ..] => {
            let name = rest.iter().map(|s| emulator_server::util::percent_decode(s)).collect::<Vec<_>>().join("/");
            Target::Blob(emulator_server::util::percent_decode(c), name)
        }
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "blob"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Blob]
    }

    fn auth_requirement(&self, req: &ServiceRequest) -> AuthRequirement {
        // Anonymous reads of public containers; CORS preflight carries no credentials.
        if req.method == Method::OPTIONS {
            AuthRequirement::None
        } else {
            AuthRequirement::Optional
        }
    }

    fn auth_failure(&self, req: &ServiceRequest, failure: &AuthFailure) -> Response {
        let mut r = Denied::new(failure.status, &failure.code, failure.message.clone()).xml(req);
        if failure.missing {
            set_header(&mut r, "www-authenticate", "Bearer authorization_uri=https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/oauth2/authorize resource_id=https://storage.azure.com");
        }
        r
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let mut resp = match self.dispatch(&req) {
            Ok(r) => r,
            Err(d) => d.xml(&req),
        };
        if req.method != Method::OPTIONS {
            let rules = self.state().lock().account(&sc::account_name(&req)).props.cors_rules();
            sc::apply_cors(&req, &rules, &mut resp);
        }
        resp
    }
}

impl Service {
    pub(crate) fn state(&self) -> engine::ServiceState<BlobState> {
        self.engine.state::<BlobState>()
    }

    pub fn dispatch(&self, req: &ServiceRequest) -> Result<Response> {
        let account = sc::account_name(req);
        if sc::is_secondary(req) && !matches!(req.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Err(Denied::new(StatusCode::FORBIDDEN, "WriteOperationNotSupportedOnSecondary", "Write operations are not allowed on the secondary location."));
        }
        let comp = req.q("comp").map(str::to_ascii_lowercase);
        let restype = req.q("restype").map(str::to_ascii_lowercase);
        if req.method == Method::OPTIONS {
            let rules = self.state().lock().account(&account).props.cors_rules();
            return Ok(sc::preflight(req, &rules));
        }
        match target(req) {
            Target::Service => self.service_op(req, &account, comp.as_deref(), restype.as_deref()),
            Target::Container(c) => self.container_op(req, &account, &c, comp.as_deref(), restype.as_deref()),
            Target::Blob(c, b) => blob::handle(self, req, &account, &c, &b, comp.as_deref()),
        }
    }

    fn service_op(&self, req: &ServiceRequest, account: &str, comp: Option<&str>, restype: Option<&str>) -> Result<Response> {
        let none = |_: &str| None;
        match (&req.method, restype, comp) {
            (&Method::GET, _, Some("list")) => {
                sc::authorize(req, &Need::service('l'), false, &none)?;
                list::list_containers(self, req, account)
            }
            (&Method::GET, Some("service"), Some("properties")) => {
                sc::authorize(req, &Need::service('r'), false, &none)?;
                let xml = self.state().lock().account(account).props.to_xml();
                Ok(sc::xml_response(req, StatusCode::OK, xml))
            }
            (&Method::PUT, Some("service"), Some("properties")) => {
                sc::authorize(req, &Need::service('w'), false, &none)?;
                self.state().lock().account(account).props.apply(&req.body)?;
                Ok(sc::empty(req, StatusCode::ACCEPTED))
            }
            (&Method::GET, Some("service"), Some("stats")) => {
                sc::authorize(req, &Need::service('r'), false, &none)?;
                Ok(sc::service_stats(req))
            }
            (&Method::GET | &Method::HEAD, Some("account"), Some("properties")) | (&Method::GET | &Method::HEAD, Some("account"), None) => {
                sc::authorize(req, &Need::service('r'), false, &none).or_else(|e| {
                    // Any SAS may read account information.
                    if matches!(req.identity, Identity::StorageSas(_)) { Ok(()) } else { Err(e) }
                })?;
                Ok(sc::account_properties(req, &self.engine))
            }
            (&Method::POST, Some("service"), Some("userdelegationkey")) => self.user_delegation_key(req),
            (&Method::GET, _, Some("blobs")) => {
                sc::authorize(req, &Need::service('f'), false, &none)?;
                list::find_by_tags(self, req, account, None)
            }
            (&Method::POST, _, Some("batch")) => batch::handle(self, req, account, None),
            _ => Err(unsupported_op(req)),
        }
    }

    fn user_delegation_key(&self, req: &ServiceRequest) -> Result<Response> {
        let claims = match &req.identity {
            Identity::Bearer(c) => c.clone(),
            Identity::Unverified => {
                return Err(Denied::new(StatusCode::FORBIDDEN, "AuthenticationFailed", "Only an OAuth bearer token can request a user delegation key (authentication is off, so there is no principal to bind it to)."))
            }
            _ => {
                return Err(Denied::new(StatusCode::FORBIDDEN, "AuthenticationFailed", "Server failed to authenticate the request. Only OAuth tokens may get a user delegation key."))
            }
        };
        let body = req.body_str();
        let root = emulator_server::xml::parse(&body).map_err(|_| sc::invalid_xml())?;
        let start = root.child_text("Start").filter(|s| !s.is_empty()).unwrap_or_else(|| emulator_server::util::iso8601_secs(emulator_server::util::now()));
        let expiry = root.child_text("Expiry").ok_or_else(sc::invalid_xml)?;
        let (Some(st), Some(ex)) = (emulator_server::util::parse_iso8601(&start), emulator_server::util::parse_iso8601(&expiry)) else {
            return Err(sc::invalid_xml());
        };
        if ex <= st || ex - emulator_server::util::now() > chrono::Duration::days(7) {
            return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "The expiry must be after the start and no more than 7 days in the future."));
        }
        let version = req.h("x-ms-version").unwrap_or(sc::DEFAULT_VERSION).to_string();
        let auth = emulator_server::router::authenticator(&self.engine);
        let oid = claims.oid().to_string();
        let tid = claims.tenant().to_string();
        let value = emulator_server::auth::storage::user_delegation_key_b64(auth.user_delegation_root(), &oid, &tid, &start, &expiry, "b", &version);
        let mut w = emulator_server::xml::XmlWriter::new();
        w.open("UserDelegationKey")
            .elem("SignedOid", &oid)
            .elem("SignedTid", &tid)
            .elem("SignedStart", &start)
            .elem("SignedExpiry", &expiry)
            .elem("SignedService", "b")
            .elem("SignedVersion", &version)
            .elem("Value", &value)
            .close();
        Ok(sc::xml_response(req, StatusCode::OK, w.finish()))
    }

    /// Authorize a container-level operation, resolving `si` against the container's policies.
    pub(crate) fn authorize_container(&self, req: &ServiceRequest, account: &str, container: &str, perm: char, public_ok: bool) -> Result<()> {
        let (acl, public) = {
            let st = self.state();
            let mut s = st.lock();
            match s.account(account).containers.get(container) {
                Some(c) => (c.acl.clone(), c.public.clone()),
                None => (Vec::new(), None),
            }
        };
        let anonymous_ok = public_ok && public.as_deref() == Some("container");
        sc::authorize(req, &Need::container(perm, container), anonymous_ok, &|si| acl.iter().find(|p| p.id == si).cloned())
    }

    fn container_op(&self, req: &ServiceRequest, account: &str, name: &str, comp: Option<&str>, restype: Option<&str>) -> Result<Response> {
        let is_container = restype == Some("container");
        match (&req.method, comp) {
            (&Method::PUT, None) if is_container => {
                self.authorize_container(req, account, name, 'c', false)?;
                if !valid_container_name(name) {
                    return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidResourceName", "The specifed resource name contains invalid characters."));
                }
                let meta = sc::metadata_from_headers(req)?;
                let public = match req.h("x-ms-blob-public-access").map(str::to_ascii_lowercase) {
                    None => None,
                    Some(p) if p == "container" || p == "blob" => Some(p),
                    Some(_) => return Err(bad_header("x-ms-blob-public-access")),
                };
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                if acct.containers.contains_key(name) {
                    return Err(Denied::new(StatusCode::CONFLICT, "ContainerAlreadyExists", "The specified container already exists."));
                }
                let c = Container::new(name, meta, public);
                let mut r = sc::empty(req, StatusCode::CREATED);
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                acct.containers.insert(name.to_string(), c);
                Ok(r)
            }
            (&Method::GET | &Method::HEAD, None) if is_container => {
                self.authorize_container(req, account, name, 'r', true)?;
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get(name).ok_or_else(not_found_container)?;
                if let Some(id) = req.h("x-ms-lease-id") {
                    if !c.lease.active_id().is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                        return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithContainerOperation", "The lease ID specified did not match the lease ID for the container."));
                    }
                }
                let mut r = sc::empty(req, StatusCode::OK);
                container_headers(&mut r, c);
                Ok(r)
            }
            (&Method::DELETE, None) if is_container => {
                self.authorize_container(req, account, name, 'd', false)?;
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                let c = acct.containers.get(name).ok_or_else(not_found_container)?;
                c.lease.check_write(req, false)?;
                if req.h("if-match").is_some() || req.h("if-none-match").is_some() {
                    return Err(Denied::new(StatusCode::BAD_REQUEST, "UnsupportedHeader", "One of the HTTP headers specified in the request is not supported."));
                }
                sc::check_conditions(req, None, Some(c.last_modified), false)?;
                acct.containers.remove(name);
                Ok(sc::empty(req, StatusCode::ACCEPTED))
            }
            (&Method::PUT, Some("metadata")) if is_container => {
                self.authorize_container(req, account, name, 'w', false)?;
                let meta = sc::metadata_from_headers(req)?;
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get_mut(name).ok_or_else(not_found_container)?;
                if let Some(id) = req.h("x-ms-lease-id") {
                    if !c.lease.active_id().is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                        return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithContainerOperation", "The lease ID specified did not match the lease ID for the container."));
                    }
                }
                sc::check_conditions(req, None, Some(c.last_modified), false)?;
                c.meta = meta;
                c.touch();
                let mut r = sc::empty(req, StatusCode::OK);
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                Ok(r)
            }
            (&Method::GET | &Method::HEAD, Some("metadata")) if is_container => {
                self.authorize_container(req, account, name, 'r', true)?;
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get(name).ok_or_else(not_found_container)?;
                let mut r = sc::empty(req, StatusCode::OK);
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                sc::set_metadata_headers(&mut r, &c.meta);
                Ok(r)
            }
            (&Method::GET | &Method::HEAD, Some("acl")) if is_container => {
                self.authorize_container(req, account, name, 'r', false)?;
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get(name).ok_or_else(not_found_container)?;
                if let Some(id) = req.h("x-ms-lease-id") {
                    if !c.lease.active_id().is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                        return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithContainerOperation", "The lease ID specified did not match the lease ID for the container."));
                    }
                }
                let mut r = sc::xml_response(req, StatusCode::OK, sc::acl_xml(&c.acl));
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                if let Some(p) = &c.public {
                    set_header(&mut r, "x-ms-blob-public-access", p);
                }
                Ok(r)
            }
            (&Method::PUT, Some("acl")) if is_container => {
                self.authorize_container(req, account, name, 'w', false)?;
                let acl = sc::parse_acl(&req.body)?;
                let public = match req.h("x-ms-blob-public-access").map(str::to_ascii_lowercase) {
                    None => None,
                    Some(p) if p == "container" || p == "blob" => Some(p),
                    Some(_) => return Err(bad_header("x-ms-blob-public-access")),
                };
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get_mut(name).ok_or_else(not_found_container)?;
                if let Some(id) = req.h("x-ms-lease-id") {
                    if !c.lease.active_id().is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                        return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithContainerOperation", "The lease ID specified did not match the lease ID for the container."));
                    }
                }
                sc::check_conditions(req, None, Some(c.last_modified), false)?;
                c.acl = acl;
                c.public = public;
                c.touch();
                let mut r = sc::empty(req, StatusCode::OK);
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                Ok(r)
            }
            (&Method::PUT, Some("lease")) if is_container => {
                self.authorize_container(req, account, name, 'w', false)?;
                let st = self.state();
                let mut s = st.lock();
                let c = s.account(account).containers.get_mut(name).ok_or_else(not_found_container)?;
                sc::check_conditions(req, None, Some(c.last_modified), false)?;
                let (status, headers) = c.lease.act(req, false)?;
                let mut r = sc::empty(req, status);
                for (k, v) in headers {
                    set_header(&mut r, k, v);
                }
                set_header(&mut r, "etag", &c.etag);
                set_header(&mut r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
                Ok(r)
            }
            (&Method::GET, Some("list")) => {
                self.authorize_container(req, account, name, 'l', true)?;
                list::list_blobs(self, req, account, name)
            }
            (&Method::GET, Some("blobs")) if is_container => {
                self.authorize_container(req, account, name, 'f', false)?;
                list::find_by_tags(self, req, account, Some(name))
            }
            (&Method::POST, Some("batch")) if is_container => batch::handle(self, req, account, Some(name)),
            (&Method::PUT, Some("rename")) if is_container => {
                self.authorize_container(req, account, name, 'w', false)?;
                let source = req.h("x-ms-source-container-name").ok_or_else(|| missing_header("x-ms-source-container-name"))?.to_string();
                if !valid_container_name(name) {
                    return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidResourceName", "The specifed resource name contains invalid characters."));
                }
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                if acct.containers.contains_key(name) {
                    return Err(Denied::new(StatusCode::CONFLICT, "ContainerAlreadyExists", "The specified container already exists."));
                }
                let mut c = acct.containers.remove(&source).ok_or_else(not_found_container)?;
                c.name = name.to_string();
                c.touch();
                acct.containers.insert(name.to_string(), c);
                Ok(sc::empty(req, StatusCode::OK))
            }
            _ => Err(unsupported_op(req)),
        }
    }
}

pub(crate) fn unsupported_op(req: &ServiceRequest) -> Denied {
    match req.q("comp") {
        Some(c) if !matches!(c.to_ascii_lowercase().as_str(), "list" | "properties" | "metadata" | "acl" | "lease" | "blobs" | "batch" | "stats" | "userdelegationkey" | "rename") => invalid_query("comp"),
        _ => unsupported(),
    }
}

fn container_headers(r: &mut Response, c: &Container) {
    set_header(r, "etag", &c.etag);
    set_header(r, "last-modified", emulator_server::util::rfc1123(c.last_modified));
    sc::set_metadata_headers(r, &c.meta);
    let (state, status, duration) = c.lease.headers();
    set_header(r, "x-ms-lease-state", state);
    set_header(r, "x-ms-lease-status", status);
    if let Some(d) = duration {
        set_header(r, "x-ms-lease-duration", d);
    }
    if let Some(p) = &c.public {
        set_header(r, "x-ms-blob-public-access", p);
    }
    set_header(r, "x-ms-has-immutability-policy", "false");
    set_header(r, "x-ms-has-legal-hold", "false");
    set_header(r, "x-ms-default-encryption-scope", "$account-encryption-key");
    set_header(r, "x-ms-deny-encryption-scope-override", "false");
    set_header(r, "x-ms-immutable-storage-with-versioning-enabled", "false");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_names() {
        assert!(valid_container_name("abc"));
        assert!(valid_container_name("a-b-c1"));
        assert!(valid_container_name("$root"));
        assert!(!valid_container_name("ab"));
        assert!(!valid_container_name("Abc"));
        assert!(!valid_container_name("a--b"));
        assert!(!valid_container_name("-ab"));
        assert!(!valid_container_name("ab-"));
    }
}
