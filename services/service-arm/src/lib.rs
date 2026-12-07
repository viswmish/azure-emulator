// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! Azure Resource Manager.
//!
//! One control plane for every resource provider: the generic semantics ARM gives
//! every resource type (create-or-update, read, patch, delete, list, child
//! resources, extension resources, resource groups, tags) are served here for all
//! 5,000+ resource types of the 300+ providers in `catalog/arm-catalog.json`,
//! generated from Azure/azure-rest-api-specs. The catalog decides what exists:
//! an unknown namespace, an unknown type or an API version the provider does not
//! publish is refused with ARM's own error, listing the supported versions.
//!
//! Provider-specific behaviour (a storage account's endpoints and keys, a vault's
//! URI, `listKeys`, `checkNameAvailability`) comes from
//! [`emulator_server::arm::ResourceProviderHook`]s the service crates register.
//! An action no hook implements answers `501 NotImplemented` rather than a
//! made-up result.
//!
//! ARM template deployments (`Microsoft.Resources/deployments`) are evaluated by
//! [`template`] and [`deploy`]: expressions, parameters, variables, copy loops,
//! `dependsOn` ordering, nested resources, `reference()`/`list*()` and outputs.

pub mod catalog;
pub mod deploy;
pub mod locations;
pub mod lro;
pub mod path;
pub mod resources;
pub mod template;

use async_trait::async_trait;
use emulator_server::arm::{ArmContext, ArmError};
use emulator_server::{json_response, EmulatedService, Response, RouteKey, ServiceRequest, EMULATOR_SUBSCRIPTION_ID, EMULATOR_TENANT_ID};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use path::ArmTarget;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Everything ARM stores. Keys are lowercase; values keep the casing of the
/// first create.
#[derive(Debug, Default)]
pub struct ArmState {
    pub subscriptions: BTreeMap<String, Value>,
    /// Keyed by lowercase `/subscriptions/{s}/resourcegroups/{rg}`.
    pub resource_groups: BTreeMap<String, Value>,
    /// Keyed by lowercase resource id.
    pub resources: BTreeMap<String, Value>,
    /// `{sub}/{namespace}` (lowercase) → registration state.
    pub registrations: BTreeMap<String, String>,
}

impl ArmState {
    pub fn rg_key(sub: &str, rg: &str) -> String {
        format!("/subscriptions/{sub}/resourcegroups/{rg}").to_ascii_lowercase()
    }

    pub fn resource_group(&self, sub: &str, rg: &str) -> Option<&Value> {
        self.resource_groups.get(&Self::rg_key(sub, rg))
    }

    /// A resource, resource group or subscription by id.
    pub fn get_any(&self, id: &str) -> Option<&Value> {
        let mut key = id.trim_end_matches('/').to_ascii_lowercase();
        // `subscriptionResourceId('Microsoft.Resources/resourceGroups', rg)` form.
        if let Some(i) = key.find("/providers/microsoft.resources/resourcegroups/") {
            if key[..i].matches('/').count() == 2 {
                key = format!("{}/resourcegroups/{}", &key[..i], &key[i + "/providers/microsoft.resources/resourcegroups/".len()..]);
            }
        }
        self.resources.get(&key).or_else(|| self.resource_groups.get(&key)).or_else(|| self.subscriptions.get(&key))
    }

    /// Ids (lowercase) of everything below `id` (children and extension resources).
    pub fn descendants(&self, id: &str) -> Vec<String> {
        let prefix = format!("{}/", id.trim_end_matches('/').to_ascii_lowercase());
        self.resources.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)).map(|(k, _)| k.clone()).collect()
    }
}

/// The subscription object ARM returns.
pub fn subscription_json(id: &str) -> Value {
    json!({
        "id": format!("/subscriptions/{id}"),
        "authorizationSource": "RoleBased",
        "managedByTenants": [],
        "subscriptionId": id,
        "tenantId": EMULATOR_TENANT_ID,
        "displayName": if id == EMULATOR_SUBSCRIPTION_ID { "Azure Emulator".to_string() } else { format!("Azure Emulator ({id})") },
        "state": "Enabled",
        "subscriptionPolicies": {
            "locationPlacementId": "Public_2014-09-01",
            "quotaId": "PayAsYouGo_2014-09-01",
            "spendingLimit": "Off",
        },
    })
}

pub fn state(engine: &InMemoryEngine) -> engine::ServiceState<ArmState> {
    let st = engine.state::<ArmState>();
    {
        let mut s = st.lock();
        let key = format!("/subscriptions/{EMULATOR_SUBSCRIPTION_ID}");
        s.subscriptions.entry(key).or_insert_with(|| subscription_json(EMULATOR_SUBSCRIPTION_ID));
    }
    st
}

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        Service { engine }
    }
}

pub(crate) fn err(e: ArmError, req: &ServiceRequest) -> Response {
    e.into_response(&req.request_id)
}

pub(crate) fn api_version(req: &ServiceRequest) -> Result<String, ArmError> {
    match req.q("api-version") {
        Some(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
        _ => Err(ArmError::bad_request(
            "MissingApiVersionParameter",
            "The api-version query parameter (?api-version=) is required for all requests.",
        )),
    }
}

/// Register a subscription id on first use (any well-formed GUID works, like any
/// account id works against the AWS emulator).
pub(crate) fn ensure_subscription(engine: &InMemoryEngine, sub: &str) -> Result<(), ArmError> {
    if uuid::Uuid::parse_str(sub).is_err() {
        return Err(ArmError::not_found(
            "InvalidSubscriptionId",
            format!("The provided subscription identifier '{sub}' is malformed or invalid."),
        ));
    }
    let st = state(engine);
    let mut s = st.lock();
    s.subscriptions.entry(format!("/subscriptions/{sub}").to_ascii_lowercase()).or_insert_with(|| subscription_json(sub));
    Ok(())
}

pub(crate) fn system_data(ctx_oid: &str, created: Option<&Value>) -> Value {
    let now = emulator_server::util::iso8601(chrono::Utc::now());
    let created_by = created.and_then(|c| c.get("createdBy")).cloned().unwrap_or_else(|| json!(ctx_oid));
    let created_at = created.and_then(|c| c.get("createdAt")).cloned().unwrap_or_else(|| json!(now.clone()));
    json!({
        "createdBy": created_by,
        "createdByType": "Application",
        "createdAt": created_at,
        "lastModifiedBy": ctx_oid,
        "lastModifiedByType": "Application",
        "lastModifiedAt": now,
    })
}

fn rg_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 90
        && !name.ends_with('.')
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '(' | ')'))
}

impl Service {
    fn ctx<'a>(&'a self, req: &'a ServiceRequest, sub: &'a str, rg: Option<&'a str>) -> ArmContext<'a> {
        ArmContext { engine: &self.engine, req, subscription: sub, resource_group: rg }
    }

    fn subscriptions(&self, req: &ServiceRequest) -> Response {
        let st = state(&self.engine);
        let s = st.lock();
        let value: Vec<Value> = s.subscriptions.values().cloned().collect();
        json_response(StatusCode::OK, &json!({ "value": value, "count": { "type": "Total", "value": value.len() } }))
            .tap(req)
    }

    fn resource_group(&self, req: &ServiceRequest, sub: &str, name: &str, action: Option<&str>) -> Result<Response, ArmError> {
        api_version(req)?;
        ensure_subscription(&self.engine, sub)?;
        let key = ArmState::rg_key(sub, name);
        let not_found = || ArmError::not_found("ResourceGroupNotFound", format!("Resource group '{name}' could not be found."));
        if let Some(action) = action {
            if req.method != Method::POST {
                return Err(ArmError::not_found("NotFound", format!("No HTTP resource was found that matches the request URI '{}'.", req.full_path)));
            }
            return match action.to_ascii_lowercase().as_str() {
                "exporttemplate" => {
                    let st = state(&self.engine);
                    let s = st.lock();
                    let rg = s.resource_groups.get(&key).ok_or_else(not_found)?;
                    let rg_id = rg["id"].as_str().unwrap_or("").to_string();
                    let resources: Vec<Value> = s
                        .resources
                        .iter()
                        .filter(|(k, _)| k.starts_with(&format!("{key}/")))
                        .map(|(_, v)| deploy::export_resource(v))
                        .collect();
                    let _ = rg_id;
                    Ok(json_response(StatusCode::OK, &json!({
                        "template": {
                            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                            "contentVersion": "1.0.0.0",
                            "parameters": {},
                            "variables": {},
                            "resources": resources,
                        }
                    })))
                }
                "moveresources" | "validatemoveresources" => Ok(emulator_server::errors::not_implemented("Azure Resource Manager", "moveResources", &req.request_id)),
                _ => Err(ArmError::not_found("NotFound", format!("No HTTP resource was found that matches the request URI '{}'.", req.full_path))),
            };
        }
        match req.method.clone() {
            Method::PUT => {
                if !rg_name_valid(name) {
                    return Err(ArmError::bad_request(
                        "InvalidResourceGroup",
                        format!("The provided resource group name '{name}' has these invalid characters: '{}'. The name can only be a letter, digit, '-', '.', '(', ')' or '_'.",
                            name.chars().filter(|c| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '(' | ')'))).collect::<String>()),
                    ));
                }
                let body = req.body_json().map_err(|e| ArmError::bad_request("InvalidRequestContent", format!("The request content was invalid and could not be deserialized: '{e}'.")))?;
                let location = body.get("location").and_then(Value::as_str).map(locations::normalize);
                let st = state(&self.engine);
                let mut s = st.lock();
                let existing = s.resource_groups.get(&key).cloned();
                let location = match (location, &existing) {
                    (Some(l), Some(e)) if e["location"].as_str() != Some(l.as_str()) => {
                        return Err(ArmError::conflict("InvalidResourceGroupLocation", format!(
                            "Invalid resource group location '{l}'. The Resource group already exists in location '{}'.", e["location"].as_str().unwrap_or(""))));
                    }
                    (Some(l), _) => l,
                    (None, Some(e)) => e["location"].as_str().unwrap_or("").to_string(),
                    (None, None) => return Err(ArmError::bad_request("LocationRequired", "The location property is required for this definition.")),
                };
                if !locations::is_known(&location) {
                    return Err(ArmError::bad_request("LocationNotAvailableForResourceGroup", format!(
                        "The provided location '{location}' is not available for resource group. List of available regions is '{}'.",
                        locations::REGIONS.iter().map(|r| r.0).collect::<Vec<_>>().join(","))));
                }
                let display_name = existing.as_ref().and_then(|e| e["name"].as_str()).unwrap_or(name).to_string();
                let rg = json!({
                    "id": format!("/subscriptions/{sub}/resourceGroups/{display_name}"),
                    "name": display_name,
                    "type": "Microsoft.Resources/resourceGroups",
                    "location": location,
                    "tags": body.get("tags").cloned().unwrap_or_else(|| existing.as_ref().and_then(|e| e.get("tags").cloned()).unwrap_or(json!({}))),
                    "managedBy": body.get("managedBy").cloned().unwrap_or(Value::Null),
                    "properties": { "provisioningState": "Succeeded" },
                });
                let mut rg = rg;
                if rg["managedBy"].is_null() {
                    rg.as_object_mut().map(|o| o.remove("managedBy"));
                }
                s.resource_groups.insert(key, rg.clone());
                Ok(json_response(if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED }, &rg))
            }
            Method::GET => {
                let st = state(&self.engine);
                let s = st.lock();
                Ok(json_response(StatusCode::OK, s.resource_groups.get(&key).ok_or_else(not_found)?))
            }
            Method::HEAD => {
                let st = state(&self.engine);
                let exists = st.lock().resource_groups.contains_key(&key);
                Ok(emulator_server::empty(if exists { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }))
            }
            Method::PATCH => {
                let body = req.body_json().unwrap_or(Value::Null);
                let st = state(&self.engine);
                let mut s = st.lock();
                let rg = s.resource_groups.get_mut(&key).ok_or_else(not_found)?;
                if let Some(tags) = body.get("tags") {
                    rg["tags"] = tags.clone();
                }
                if let Some(m) = body.get("managedBy") {
                    rg["managedBy"] = m.clone();
                }
                Ok(json_response(StatusCode::OK, rg))
            }
            Method::DELETE => {
                let (exists, ids) = {
                    let st = state(&self.engine);
                    let s = st.lock();
                    (s.resource_groups.contains_key(&key), s.descendants(&key))
                };
                if !exists {
                    return Err(not_found());
                }
                let ctx = self.ctx(req, sub, Some(name));
                resources::delete_ids(&ctx, ids)?;
                state(&self.engine).lock().resource_groups.remove(&key);
                Ok(emulator_server::empty(StatusCode::OK))
            }
            _ => Err(method_not_allowed(&req.method)),
        }
    }

    fn resource_groups(&self, req: &ServiceRequest, sub: &str) -> Result<Response, ArmError> {
        api_version(req)?;
        ensure_subscription(&self.engine, sub)?;
        let prefix = format!("/subscriptions/{sub}/resourcegroups/").to_ascii_lowercase();
        let filter = resources::Filter::parse(req.q("$filter"));
        let st = state(&self.engine);
        let s = st.lock();
        let mut value: Vec<Value> =
            s.resource_groups.iter().filter(|(k, _)| k.starts_with(&prefix)).map(|(_, v)| v.clone()).filter(|v| filter.matches(v)).collect();
        if let Some(top) = req.q("$top").and_then(|t| t.parse::<usize>().ok()) {
            value.truncate(top);
        }
        Ok(json_response(StatusCode::OK, &json!({ "value": value })))
    }

    fn providers(&self, req: &ServiceRequest, sub: Option<&str>) -> Result<Response, ArmError> {
        if let Some(sub) = sub {
            ensure_subscription(&self.engine, sub)?;
        }
        let value: Vec<Value> = catalog::catalog()
            .providers
            .keys()
            .map(|ns| provider_json(&self.engine, sub, ns, req.q("$expand").is_some()))
            .collect();
        Ok(json_response(StatusCode::OK, &json!({ "value": value })))
    }
}

/// The provider object (`GET /subscriptions/{s}/providers/{ns}`).
pub fn provider_json(engine: &InMemoryEngine, sub: Option<&str>, ns_lower: &str, _expand: bool) -> Value {
    let Some(p) = catalog::provider(ns_lower) else { return Value::Null };
    let registration = sub
        .and_then(|s| state(engine).lock().registrations.get(&format!("{s}/{ns_lower}").to_ascii_lowercase()).cloned())
        .unwrap_or_else(|| "Registered".to_string());
    let regions = locations::display_names();
    let resource_types: Vec<Value> = catalog::types_of(ns_lower)
        .map(|t| {
            let tracked = t.location;
            json!({
                "resourceType": t.type_path,
                "locations": if tracked { json!(regions) } else { json!([]) },
                "apiVersions": t.all_versions_desc(),
                "defaultApiVersion": t.latest_stable(),
                "capabilities": "None",
            })
        })
        .collect();
    let id = match sub {
        Some(s) => format!("/subscriptions/{s}/providers/{}", p.ns),
        None => format!("/providers/{}", p.ns),
    };
    json!({
        "id": id,
        "namespace": p.ns,
        "registrationState": registration,
        "registrationPolicy": "RegistrationRequired",
        "resourceTypes": resource_types,
    })
}

pub(crate) fn method_not_allowed(method: &Method) -> ArmError {
    ArmError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "MethodNotAllowed",
        format!("The requested resource does not support http method '{method}'."),
    )
}

trait Tap {
    fn tap(self, req: &ServiceRequest) -> Self;
}

impl Tap for Response {
    fn tap(self, _req: &ServiceRequest) -> Self {
        self
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "arm"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Arm]
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let segs = req.segments();
        let target = path::parse(&segs);
        let outcome: Result<Response, ArmError> = match target {
            ArmTarget::Subscriptions => match req.method {
                Method::GET => Ok(self.subscriptions(&req)),
                _ => Err(method_not_allowed(&req.method)),
            },
            ArmTarget::Subscription(sub) => ensure_subscription(&self.engine, &sub).map(|_| {
                let st = state(&self.engine);
                let v = st.lock().subscriptions.get(&format!("/subscriptions/{sub}").to_ascii_lowercase()).cloned().unwrap_or(Value::Null);
                json_response(StatusCode::OK, &v)
            }),
            ArmTarget::Tenants => Ok(json_response(StatusCode::OK, &json!({ "value": [{
                "id": format!("/tenants/{EMULATOR_TENANT_ID}"),
                "tenantId": EMULATOR_TENANT_ID,
                "countryCode": "US",
                "displayName": "Azure Emulator",
                "domains": ["emulator.onmicrosoft.com"],
                "defaultDomain": "emulator.onmicrosoft.com",
                "tenantCategory": "Home",
                "tenantType": "AAD",
            }]}))),
            ArmTarget::Locations => {
                let sub = segs.get(1).filter(|_| segs.len() == 3).cloned();
                Ok(json_response(StatusCode::OK, &locations::list(sub.as_deref())))
            }
            ArmTarget::ProviderList => {
                let sub = segs.get(1).filter(|_| segs.len() == 3).cloned();
                self.providers(&req, sub.as_deref())
            }
            ArmTarget::ResourceGroups(sub) => self.resource_groups(&req, &sub),
            ArmTarget::ResourceGroup { subscription, name, action } => self.resource_group(&req, &subscription, &name, action.as_deref()),
            ArmTarget::ResourceList { subscription, resource_group } => {
                resources::list_resources(&self.engine, &req, &subscription, resource_group.as_deref())
            }
            ArmTarget::TagNames { subscription, .. } => resources::tag_names(&self.engine, &req, &subscription),
            ArmTarget::Resource(rp) => {
                let sub = rp.subscription.clone().unwrap_or_else(|| EMULATOR_SUBSCRIPTION_ID.to_string());
                let rg = rp.resource_group.clone();
                let ctx = self.ctx(&req, &sub, rg.as_deref());
                resources::handle(&ctx, &rp)
            }
            ArmTarget::Unknown => Err(ArmError::not_found(
                "NotFound",
                format!("No HTTP resource was found that matches the request URI '{}'.", req.full_path),
            )),
        };
        outcome.unwrap_or_else(|e| err(e, &req))
    }
}
