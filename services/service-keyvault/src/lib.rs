// SPDX-License-Identifier: CC0-1.0

//! Azure Key Vault.
//!
//! * Secrets: versions, attributes, tags, content types, listing with paging.
//! * Keys: RSA (2048/3072/4096), EC (P-256, P-256K, P-384, P-521) and AES keys
//!   created here or imported as JWK, with real cryptography: encrypt/decrypt
//!   (RSA-OAEP, RSA-OAEP-256, RSA1_5, AES-GCM), sign/verify (RS*, PS*, ES*),
//!   wrap/unwrap (RSA, AES-KW), rotation and rotation policies, random bytes.
//! * Certificates: self-signed creation from a policy, `Unknown` issuers with a CSR
//!   and merge, import of PEM and PKCS#12, policies, issuers, contacts; each
//!   certificate version has its key and secret, as in the service.
//! * Soft delete (recover, purge), backup and restore for all three.
//! * The challenge flow: an unauthenticated request gets a `401` with a
//!   `WWW-Authenticate: Bearer authorization=..., resource=...` challenge.
//!
//! Vault access policies and RBAC are not enforced: any valid token for the vault
//! audience is accepted.

pub mod certs;
pub mod crypto;
pub mod keys;
pub mod pfx;
pub mod rp;
pub mod secrets;

use async_trait::async_trait;
use emulator_server::auth::{AuthFailure, AuthRequirement};
use emulator_server::{json_response, set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::StatusCode;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Days a deleted object stays recoverable.
pub const RECOVERABLE_DAYS: i64 = 90;
pub const MAX_PAGE: usize = 25;

/// An error response the way Key Vault writes it.
#[derive(Debug, Clone)]
pub struct KvError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub inner: Option<String>,
}

impl KvError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        KvError { status, code: code.into(), message: message.into(), inner: None }
    }

    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BadParameter", message)
    }

    pub fn forbidden(message: impl Into<String>, inner: &str) -> Self {
        KvError { inner: Some(inner.into()), ..Self::new(StatusCode::FORBIDDEN, "Forbidden", message) }
    }

    pub fn into_response(self) -> Response {
        let mut err = json!({ "code": self.code, "message": self.message });
        if let Some(i) = &self.inner {
            err["innererror"] = json!({ "code": i });
        }
        let mut r = json_response(self.status, &json!({ "error": err }));
        set_header(&mut r, "x-ms-error-code", &self.code);
        r
    }
}

pub type KvResult<T> = Result<T, KvError>;

/// Object kinds, for error messages and URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Secret,
    Key,
    Certificate,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Secret => "secret",
            Kind::Key => "key",
            Kind::Certificate => "certificate",
        }
    }
    pub fn collection(self) -> &'static str {
        match self {
            Kind::Secret => "secrets",
            Kind::Key => "keys",
            Kind::Certificate => "certificates",
        }
    }
    pub fn deleted_collection(self) -> &'static str {
        match self {
            Kind::Secret => "deletedsecrets",
            Kind::Key => "deletedkeys",
            Kind::Certificate => "deletedcertificates",
        }
    }
    fn not_found_code(self) -> &'static str {
        match self {
            Kind::Secret => "SecretNotFound",
            Kind::Key => "KeyNotFound",
            Kind::Certificate => "CertificateNotFound",
        }
    }
    fn title(self) -> &'static str {
        match self {
            Kind::Secret => "Secret",
            Kind::Key => "Key",
            Kind::Certificate => "Certificate",
        }
    }
}

pub fn not_found(kind: Kind, name: &str) -> KvError {
    KvError::new(
        StatusCode::NOT_FOUND,
        kind.not_found_code(),
        format!(
            "A {} with (name/id) {name} was not found in this key vault. If you recently deleted this {} you may be able to recover it using the correct recovery command. For help resolving this issue, please see https://go.microsoft.com/fwlink/?linkid=2125182",
            kind.word(),
            kind.word()
        ),
    )
}

pub fn deleted_not_found(kind: Kind, name: &str) -> KvError {
    KvError::new(StatusCode::NOT_FOUND, kind.not_found_code(), format!("Deleted {} not found: {name}", kind.title()))
}

pub fn in_deleted_state(kind: Kind, name: &str) -> KvError {
    KvError::new(
        StatusCode::CONFLICT,
        "Conflict",
        format!("{} {name} is currently in a deleted but recoverable state, and its name cannot be reused; in this state, the {} can only be recovered or purged.", kind.title(), kind.word()),
    )
}

pub fn valid_name(name: &str) -> bool {
    (1..=127).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn check_name(name: &str) -> KvResult<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(KvError::bad(format!("The request URI contains an invalid name: {name}")))
    }
}

pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn new_version() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Object attributes.
#[derive(Debug, Clone, PartialEq)]
pub struct Attrs {
    pub enabled: bool,
    pub nbf: Option<i64>,
    pub exp: Option<i64>,
    pub created: i64,
    pub updated: i64,
    pub exportable: Option<bool>,
}

impl Attrs {
    pub fn new() -> Self {
        let t = now_unix();
        Attrs { enabled: true, nbf: None, exp: None, created: t, updated: t, exportable: None }
    }

    /// Apply `{enabled, nbf, exp, exportable}` from a request.
    pub fn apply(&mut self, v: Option<&Value>) {
        let Some(v) = v else { return };
        if let Some(e) = v.get("enabled").and_then(Value::as_bool) {
            self.enabled = e;
        }
        if let Some(n) = v.get("nbf") {
            self.nbf = n.as_i64();
        }
        if let Some(n) = v.get("exp") {
            self.exp = n.as_i64();
        }
        if let Some(e) = v.get("exportable").and_then(Value::as_bool) {
            self.exportable = Some(e);
        }
        self.updated = now_unix();
    }

    pub fn to_json(&self) -> Value {
        let mut o = json!({
            "enabled": self.enabled,
            "created": self.created,
            "updated": self.updated,
            "recoveryLevel": "Recoverable+Purgeable",
            "recoverableDays": RECOVERABLE_DAYS,
        });
        if let Some(n) = self.nbf {
            o["nbf"] = json!(n);
        }
        if let Some(e) = self.exp {
            o["exp"] = json!(e);
        }
        if let Some(x) = self.exportable {
            o["exportable"] = json!(x);
        }
        o
    }

    pub fn from_json(v: &Value) -> Self {
        let mut a = Attrs::new();
        a.enabled = v.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        a.nbf = v.get("nbf").and_then(Value::as_i64);
        a.exp = v.get("exp").and_then(Value::as_i64);
        a.created = v.get("created").and_then(Value::as_i64).unwrap_or(a.created);
        a.updated = v.get("updated").and_then(Value::as_i64).unwrap_or(a.updated);
        a.exportable = v.get("exportable").and_then(Value::as_bool);
        a
    }
}

impl Default for Attrs {
    fn default() -> Self {
        Self::new()
    }
}

/// What a stored version must offer the generic store.
pub trait Version: Clone {
    fn version(&self) -> &str;
    fn attrs(&self) -> &Attrs;
}

#[derive(Debug, Clone)]
pub struct Versioned<T> {
    pub name: String,
    pub versions: Vec<T>,
}

impl<T: Version> Versioned<T> {
    pub fn latest(&self) -> Option<&T> {
        self.versions.last()
    }

    pub fn get(&self, version: Option<&str>) -> Option<&T> {
        match version.filter(|v| !v.is_empty()) {
            Some(v) => self.versions.iter().find(|x| x.version().eq_ignore_ascii_case(v)),
            None => self.latest(),
        }
    }

    pub fn get_mut(&mut self, version: Option<&str>) -> Option<&mut T> {
        match version.filter(|v| !v.is_empty()) {
            Some(v) => self.versions.iter_mut().find(|x| x.version().eq_ignore_ascii_case(v)),
            None => self.versions.last_mut(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Deleted<T> {
    pub object: Versioned<T>,
    pub deleted_date: i64,
}

/// Live and soft-deleted objects of one kind, keyed by lowercase name.
#[derive(Debug, Clone)]
pub struct Store<T> {
    pub live: BTreeMap<String, Versioned<T>>,
    pub deleted: BTreeMap<String, Deleted<T>>,
}

impl<T> Default for Store<T> {
    fn default() -> Self {
        Store { live: BTreeMap::new(), deleted: BTreeMap::new() }
    }
}

impl<T: Version> Store<T> {
    pub fn get(&self, kind: Kind, name: &str, version: Option<&str>) -> KvResult<&T> {
        self.live.get(&name.to_ascii_lowercase()).and_then(|o| o.get(version)).ok_or_else(|| not_found(kind, name))
    }

    pub fn get_mut(&mut self, kind: Kind, name: &str, version: Option<&str>) -> KvResult<&mut T> {
        self.live.get_mut(&name.to_ascii_lowercase()).and_then(|o| o.get_mut(version)).ok_or_else(|| not_found(kind, name))
    }

    /// Add a version (creating the object), refusing names in the deleted state.
    pub fn push(&mut self, kind: Kind, name: &str, v: T) -> KvResult<&T> {
        let key = name.to_ascii_lowercase();
        if self.deleted.contains_key(&key) {
            return Err(in_deleted_state(kind, name));
        }
        let o = self.live.entry(key).or_insert_with(|| Versioned { name: name.to_string(), versions: vec![] });
        o.versions.push(v);
        Ok(o.versions.last().expect("just pushed"))
    }

    pub fn delete(&mut self, kind: Kind, name: &str) -> KvResult<&Deleted<T>> {
        let key = name.to_ascii_lowercase();
        let o = self.live.remove(&key).ok_or_else(|| not_found(kind, name))?;
        self.deleted.insert(key.clone(), Deleted { object: o, deleted_date: now_unix() });
        Ok(&self.deleted[&key])
    }

    pub fn recover(&mut self, kind: Kind, name: &str) -> KvResult<&Versioned<T>> {
        let key = name.to_ascii_lowercase();
        let d = self.deleted.remove(&key).ok_or_else(|| deleted_not_found(kind, name))?;
        self.live.insert(key.clone(), d.object);
        Ok(&self.live[&key])
    }

    pub fn purge(&mut self, kind: Kind, name: &str) -> KvResult<()> {
        self.deleted.remove(&name.to_ascii_lowercase()).map(|_| ()).ok_or_else(|| deleted_not_found(kind, name))
    }
}

/// One vault's contents.
#[derive(Debug, Default)]
pub struct Vault {
    pub secrets: Store<secrets::SecretVersion>,
    pub keys: Store<keys::KeyVersion>,
    pub certs: Store<certs::CertVersion>,
    pub cert_policies: HashMap<String, Value>,
    pub cert_ops: HashMap<String, certs::PendingOp>,
    pub issuers: BTreeMap<String, Value>,
    pub contacts: Option<Value>,
    pub rotation_policies: HashMap<String, Value>,
}

#[derive(Debug, Default)]
pub struct VaultState {
    pub vaults: HashMap<String, Vault>,
}

impl VaultState {
    pub fn vault(&mut self, name: &str) -> &mut Vault {
        self.vaults.entry(name.to_ascii_lowercase()).or_default()
    }
}

/// What every handler gets.
pub struct Ctx<'a> {
    pub engine: &'a InMemoryEngine,
    pub req: &'a ServiceRequest,
    /// The vault's URL without a trailing slash (`https://myvault.vault.azure.net`).
    pub base: String,
    pub vault: String,
}

impl Ctx<'_> {
    pub fn id(&self, kind: Kind, name: &str, version: &str) -> String {
        format!("{}/{}/{name}/{version}", self.base, kind.collection())
    }

    pub fn body(&self) -> KvResult<Value> {
        self.req.body_json().map_err(|e| KvError::bad(format!("The request body is not valid JSON: {e}")))
    }

    pub fn with_state<R>(&self, f: impl FnOnce(&mut Vault) -> KvResult<R>) -> KvResult<R> {
        let st = self.engine.state::<VaultState>();
        let mut s = st.lock();
        f(s.vault(&self.vault))
    }

    /// `{value: [...], nextLink}` over `items`, `maxresults` at a time.
    pub fn page(&self, items: Vec<Value>) -> KvResult<Response> {
        let max = match self.req.q("maxresults") {
            Some(v) => v.parse::<usize>().ok().filter(|n| (1..=MAX_PAGE).contains(n)).ok_or_else(|| KvError::bad("maxresults must be between 1 and 25."))?,
            None => MAX_PAGE,
        };
        let skip: usize = self.req.q("$skiptoken").and_then(|s| s.parse().ok()).unwrap_or(0);
        let total = items.len();
        let page: Vec<Value> = items.into_iter().skip(skip).take(max).collect();
        let next = if skip + max < total {
            let path = self.req.uri.path();
            let api = self.req.q("api-version").unwrap_or("7.5");
            Value::String(format!("{}{}?api-version={api}&$skiptoken={}&maxresults={max}", self.req.origin, path, skip + max))
        } else {
            Value::Null
        };
        Ok(json_response(StatusCode::OK, &json!({ "value": page, "nextLink": next })))
    }
}

pub fn tags_of(v: &Value) -> Option<Map<String, Value>> {
    v.get("tags").and_then(Value::as_object).cloned()
}

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        rp::register(&engine);
        Service { engine }
    }
}

/// The resource a challenge names: the vault host minus its first label, so it is
/// a suffix of the vault host (`https://vault.azure.net` for
/// `myvault.vault.azure.net`).
fn challenge_resource(req: &ServiceRequest) -> String {
    let authority = req.origin.split("://").nth(1).unwrap_or("");
    let host = emulator_server::routing::host_only(authority);
    if host.contains(".vault.") {
        let rest = authority.split_once('.').map(|(_, r)| r).unwrap_or(authority);
        let rest = rest.strip_suffix(":443").unwrap_or(rest);
        return format!("https://{rest}");
    }
    if host.contains(".managedhsm.") {
        return "https://managedhsm.azure.net".into();
    }
    "https://vault.azure.net".into()
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "keyvault"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::KeyVault]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    fn auth_failure(&self, req: &ServiceRequest, failure: &AuthFailure) -> Response {
        let message = if failure.missing { "AKV10000: Request is missing a Bearer or PoP token.".to_string() } else { failure.message.clone() };
        let mut r = KvError::new(StatusCode::UNAUTHORIZED, "Unauthorized", message).into_response();
        set_header(
            &mut r,
            "www-authenticate",
            format!(
                "Bearer authorization=\"https://login.microsoftonline.com/{}\", resource=\"{}\"",
                emulator_server::EMULATOR_TENANT_ID,
                challenge_resource(req)
            ),
        );
        r
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let ctx = Ctx {
            engine: &self.engine,
            req: &req,
            base: req.base_url.trim_end_matches('/').to_string(),
            vault: req.resource(),
        };
        let result = dispatch(&ctx);
        let mut r = result.unwrap_or_else(KvError::into_response);
        set_header(&mut r, "x-ms-keyvault-service-version", "1.9.0.0");
        set_header(&mut r, "x-ms-keyvault-region", emulator_server::DEFAULT_LOCATION);
        r
    }
}

fn dispatch(ctx: &Ctx<'_>) -> KvResult<Response> {
    let segs = ctx.req.segments();
    let first = segs.first().map(|s| s.to_ascii_lowercase());
    match first.as_deref() {
        Some("secrets") | Some("deletedsecrets") => secrets::handle(ctx, &segs),
        Some("keys") | Some("deletedkeys") | Some("rng") => keys::handle(ctx, &segs),
        Some("certificates") | Some("deletedcertificates") => certs::handle(ctx, &segs),
        Some("settings") => Ok(json_response(StatusCode::OK, &json!({ "settings": [] }))),
        Some("securitydomain") | Some("rbac") | Some("backup") | Some("restore") => {
            Ok(emulator_server::errors::not_implemented("Key Vault", "Managed HSM operations", &ctx.req.request_id))
        }
        _ => Err(KvError::new(StatusCode::NOT_FOUND, "NotFound", "The requested resource was not found.")),
    }
}

/// Opaque backup blobs: base64url of a tagged JSON document.
pub fn backup_blob(kind: Kind, doc: Value) -> String {
    let v = json!({ "kind": kind.word(), "emulator": "azure-emulator", "doc": doc });
    emulator_server::util::b64url(serde_json::to_vec(&v).unwrap_or_default())
}

pub fn read_backup(kind: Kind, blob: &str) -> KvResult<Value> {
    let bytes = emulator_server::util::b64url_decode(blob).or_else(|| emulator_server::util::b64_decode(blob)).ok_or_else(|| KvError::bad("Backup blob is not valid."))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| KvError::bad("Backup blob is corrupt or was not produced by this emulator."))?;
    if v["kind"].as_str() != Some(kind.word()) {
        return Err(KvError::bad(format!("Backup blob does not contain a {}.", kind.word())));
    }
    Ok(v["doc"].clone())
}
