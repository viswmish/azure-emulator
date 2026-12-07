// SPDX-License-Identifier: CC0-1.0

//! The seam between the generic Azure Resource Manager control plane and the
//! services that give resource types their provider-specific behaviour.
//!
//! ARM itself (the `service-arm` crate) stores every resource of every type the
//! catalog knows, with the standard semantics: create-or-update, read, patch,
//! delete, list, parents and children, resource groups. A service registers a
//! [`ResourceProviderHook`] to add what only its resource provider does — fill in
//! read-only properties (a storage account's `primaryEndpoints`, a vault's
//! `vaultUri`), validate names with the provider's own error codes, create the
//! data-plane resource (and its keys) when the control-plane resource is created,
//! and answer actions such as `listKeys`.

use crate::ServiceRequest;
use engine::InMemoryEngine;
use http::StatusCode;
use parking_lot::RwLock;
use serde_json::Value;
use std::sync::Arc;

/// An ARM error: `{"error":{"code":..,"message":..}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl ArmError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        ArmError { status, code: code.into(), message: message.into() }
    }
    pub fn bad_request(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }
    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    pub fn into_response(self, request_id: &str) -> crate::Response {
        crate::errors::json_error(self.status, &self.code, &self.message, request_id)
    }
}

/// What a hook is told about the request.
pub struct ArmContext<'a> {
    pub engine: &'a InMemoryEngine,
    pub req: &'a ServiceRequest,
    pub subscription: &'a str,
    pub resource_group: Option<&'a str>,
}

impl ArmContext<'_> {
    /// Whether the ARM request came in on a real Azure host (`management.azure.com`
    /// through the proxy mode): URLs handed back then use real Azure host names
    /// too, which the proxy mode also routes.
    pub fn via_azure_hosts(&self) -> bool {
        self.req.route.host_style || !crate::routing::is_bare_host(&crate::routing::host_only(self.req.origin.split("://").nth(1).unwrap_or("")))
    }

    /// The URL a data-plane resource is reached at.
    ///
    /// * through the proxy mode: `https://<name>.<label>.<azure suffix>/`;
    /// * otherwise, for storage, the Azurite-style compatibility port
    ///   (`http://127.0.0.1:10000/<account>/`) when it is open;
    /// * otherwise `https://<name>.<label>.localhost:<port>/` on the main endpoint,
    ///   which resolves wherever `*.localhost` does (or with an /etc/hosts entry).
    pub fn data_plane_url(&self, label: &str, name: &str) -> String {
        let suffix = match label {
            "blob" | "queue" | "table" | "file" | "dfs" | "web" => "core.windows.net",
            "vault" => "azure.net",
            "azconfig" => "io",
            "documents" => "azure.com",
            "servicebus" => "windows.net",
            "eventgrid" => "azure.net",
            _ => "azure.net",
        };
        if self.via_azure_hosts() {
            return match label {
                "azconfig" => format!("https://{name}.azconfig.io/"),
                "eventgrid" => format!("https://{name}.{}-1.eventgrid.azure.net/", crate::DEFAULT_LOCATION),
                _ => format!("https://{name}.{label}.{suffix}/"),
            };
        }
        let ep = crate::router::endpoints(self.engine);
        let compat = match label {
            "blob" => ep.blob_port,
            "queue" => ep.queue_port,
            "table" => ep.table_port,
            _ => None,
        };
        if let Some(port) = compat {
            return format!("http://127.0.0.1:{port}/{name}/");
        }
        if label == "eventgrid" {
            // Path style needs no DNS: `https://127.0.0.1:9298/eventgrid/{name}/`.
            return format!("https://{}/eventgrid/{name}/", ep.main_authority);
        }
        let port = ep.main_authority.rsplit(':').next().unwrap_or("9298").to_string();
        format!("https://{name}.{label}.localhost:{port}/")
    }

    /// The object id of the caller, for `systemData` and access policies.
    pub fn caller_oid(&self) -> String {
        self.req.identity.oid().unwrap_or("00000000-0000-0000-0000-000000000000").to_string()
    }
}

/// Provider-specific behaviour for resource types.
pub trait ResourceProviderHook: Send + Sync {
    /// Whether this hook handles `resource_type`, the lowercase full type
    /// (`microsoft.storage/storageaccounts`, `microsoft.storage/storageaccounts/blobservices/containers`).
    fn handles(&self, resource_type: &str) -> bool;

    /// Before a create or update is stored: validate and fill in read-only
    /// properties. `resource` is the full resource as it will be stored (id, name,
    /// type, location, properties, ...); `existing` is the stored one on an update.
    fn on_put(
        &self,
        _ctx: &ArmContext<'_>,
        _resource_type: &str,
        _resource: &mut Value,
        _existing: Option<&Value>,
    ) -> Result<(), ArmError> {
        Ok(())
    }

    /// After a resource is deleted (children are deleted first, each with its own call).
    fn on_delete(&self, _ctx: &ArmContext<'_>, _resource_type: &str, _resource: &Value) -> Result<(), ArmError> {
        Ok(())
    }

    /// Child resources Azure creates along with a new resource (a Service Bus
    /// namespace's `RootManageSharedAccessKey` rule): full resources with `id`,
    /// `name` and `type`. Each is stored after its own `on_put`.
    fn default_children(&self, _ctx: &ArmContext<'_>, _resource_type: &str, _resource: &Value) -> Vec<Value> {
        vec![]
    }

    /// Refresh a resource as it is read (dynamic properties such as counts).
    fn on_get(&self, _ctx: &ArmContext<'_>, _resource_type: &str, _resource: &mut Value) {}

    /// An action on a resource: `POST {id}/{action}`. `None` = not handled here.
    fn on_action(
        &self,
        _ctx: &ArmContext<'_>,
        _resource_type: &str,
        _action: &str,
        _resource: &Value,
        _body: &Value,
    ) -> Option<Result<Value, ArmError>> {
        None
    }

    /// A provider-level action: `POST /subscriptions/{s}/providers/{ns}/{action}`
    /// (`checkNameAvailability`). `namespace` is lowercase.
    fn provider_action(
        &self,
        _ctx: &ArmContext<'_>,
        _namespace: &str,
        _action: &str,
        _body: &Value,
    ) -> Option<Result<Value, ArmError>> {
        None
    }
}

/// The registered hooks of one emulator.
#[derive(Default)]
pub struct ArmHooks {
    hooks: RwLock<Vec<Arc<dyn ResourceProviderHook>>>,
}

pub fn register_hook(engine: &InMemoryEngine, hook: Arc<dyn ResourceProviderHook>) {
    let registry = match engine.get::<ArmHooks>() {
        Some(r) => r,
        None => {
            let r = Arc::new(ArmHooks::default());
            engine.provide(r.clone());
            r
        }
    };
    registry.hooks.write().push(hook);
}

/// Hooks that handle `resource_type`.
pub fn hooks_for(engine: &InMemoryEngine, resource_type: &str) -> Vec<Arc<dyn ResourceProviderHook>> {
    engine
        .get::<ArmHooks>()
        .map(|r| r.hooks.read().iter().filter(|h| h.handles(resource_type)).cloned().collect())
        .unwrap_or_default()
}

pub fn all_hooks(engine: &InMemoryEngine) -> Vec<Arc<dyn ResourceProviderHook>> {
    engine.get::<ArmHooks>().map(|r| r.hooks.read().clone()).unwrap_or_default()
}

/// Helpers for reading resource JSON.
pub fn prop<'a>(resource: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = resource;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

pub fn set_prop(resource: &mut Value, path: &str, value: Value) {
    let mut cur = resource;
    let parts: Vec<&str> = path.split('.').collect();
    for (i, part) in parts.iter().enumerate() {
        if !cur.is_object() {
            *cur = Value::Object(Default::default());
        }
        let obj = cur.as_object_mut().expect("just made an object");
        if i == parts.len() - 1 {
            obj.insert(part.to_string(), value);
            return;
        }
        cur = obj.entry(part.to_string()).or_insert_with(|| Value::Object(Default::default()));
    }
}

/// Set `path` only when it is absent or null.
pub fn default_prop(resource: &mut Value, path: &str, value: Value) {
    if prop(resource, path).map_or(true, Value::is_null) {
        set_prop(resource, path, value);
    }
}

/// Split an ARM id into `(subscription, resource_group, name segments)`.
pub fn id_parts(id: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let segs: Vec<&str> = id.split('/').filter(|s| !s.is_empty()).collect();
    let mut sub = None;
    let mut rg = None;
    let mut i = 0;
    if segs.first().map(|s| s.eq_ignore_ascii_case("subscriptions")) == Some(true) {
        sub = segs.get(1).map(|s| s.to_string());
        i = 2;
        if segs.get(2).map(|s| s.eq_ignore_ascii_case("resourcegroups")) == Some(true) {
            rg = segs.get(3).map(|s| s.to_string());
            i = 4;
        }
    }
    (sub, rg, segs[i..].iter().map(|s| s.to_string()).collect())
}

/// The last name in an id.
pub fn id_name(id: &str) -> String {
    id.rsplit('/').next().unwrap_or("").to_string()
}
