// SPDX-License-Identifier: CC0-1.0

//! Generic resources: the semantics ARM gives every resource type.

use crate::catalog::{self, TypeEntry};
use crate::path::ResourcePath;
use crate::{api_version, ensure_subscription, locations, method_not_allowed, state, system_data, ArmState};
use emulator_server::arm::{hooks_for, ArmContext, ArmError};
use emulator_server::{json_response, Response, EMULATOR_TENANT_ID};
use http::{Method, StatusCode};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub fn not_found_uri(ctx: &ArmContext<'_>) -> ArmError {
    ArmError::not_found("NotFound", format!("No HTTP resource was found that matches the request URI '{}'.", ctx.req.full_path))
}

/// `Microsoft.Storage/storageAccounts/acct/blobServices/default` as ARM prints it.
fn display_path(rp: &ResourcePath) -> String {
    let mut s = rp.namespace.clone();
    for (t, n) in rp.types.iter().zip(&rp.names) {
        s.push_str(&format!("/{t}/{n}"));
    }
    s
}

pub(crate) fn resource_not_found(rp: &ResourcePath) -> ArmError {
    let where_ = match &rp.resource_group {
        Some(rg) => format!(" under resource group '{rg}'"),
        None => String::new(),
    };
    ArmError::not_found(
        "ResourceNotFound",
        format!(
            "The Resource '{}'{where_} was not found. For more details please go to https://aka.ms/ARMResourceNotFoundFix",
            display_path(rp)
        ),
    )
}

fn invalid_namespace(ns: &str) -> ArmError {
    ArmError::bad_request("InvalidResourceNamespace", format!("The resource namespace '{ns}' is invalid."))
}

fn invalid_type(rp: &ResourcePath, type_path: &str, version: &str) -> ArmError {
    ArmError::bad_request(
        "InvalidResourceType",
        format!("The resource type '{type_path}' could not be found in the namespace '{}' for api version '{version}'.", rp.namespace),
    )
}

fn check_version(entry: &TypeEntry, version: &str, location: &str) -> Result<(), ArmError> {
    if entry.supports(version) {
        return Ok(());
    }
    let tracked = if entry.location {
        locations::display_names().join(",")
    } else {
        String::new()
    };
    Err(ArmError::bad_request(
        "NoRegisteredProviderFound",
        format!(
            "No registered resource provider found for location '{location}' and API version '{version}' for type '{}'. \
             The supported api-versions are '{}'. The supported locations are '{tracked}'.",
            entry.type_path,
            entry.all_versions_desc().join(", ")
        ),
    ))
}

static REGEX_CACHE: Lazy<Mutex<HashMap<String, Option<regex::Regex>>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn check_name(entry: &TypeEntry, name: &str) -> Result<(), ArmError> {
    let Some(rule) = &entry.name else { return Ok(()) };
    let bad = || {
        ArmError::bad_request(
            "InvalidResourceName",
            format!(
                "Resource name '{name}' is invalid for type '{}'.{}{}",
                entry.full_type(),
                match (rule.min_length, rule.max_length) {
                    (Some(a), Some(b)) => format!(" The name must be between {a} and {b} characters long."),
                    (None, Some(b)) => format!(" The name can be up to {b} characters long."),
                    _ => String::new(),
                },
                rule.pattern.as_ref().map(|p| format!(" It must match the pattern '{p}'.")).unwrap_or_default()
            ),
        )
    };
    let len = name.chars().count();
    if rule.min_length.is_some_and(|m| len < m) || rule.max_length.is_some_and(|m| len > m) {
        return Err(bad());
    }
    if let Some(pattern) = &rule.pattern {
        let re = REGEX_CACHE
            .lock()
            .entry(pattern.clone())
            .or_insert_with(|| regex::Regex::new(pattern).ok())
            .clone();
        if let Some(re) = re {
            if !re.is_match(name) {
                return Err(bad());
            }
        }
    }
    Ok(())
}

/// The id of the scope a path's resource lives in, in canonical casing.
fn canonical_scope(st: &ArmState, rp: &ResourcePath) -> Result<String, ArmError> {
    if rp.scope_segments.is_empty() {
        return Ok(String::new());
    }
    let raw = format!("/{}", rp.scope_segments.join("/"));
    if rp.scope_is_resource() {
        return st
            .get_any(&raw)
            .and_then(|v| v["id"].as_str().map(str::to_string))
            .ok_or_else(|| {
                ArmError::not_found(
                    "ResourceNotFound",
                    format!("The scope resource '{raw}' was not found. For more details please go to https://aka.ms/ARMResourceNotFoundFix"),
                )
            });
    }
    if let (Some(sub), Some(rg)) = (&rp.subscription, &rp.resource_group) {
        return st
            .resource_group(sub, rg)
            .and_then(|v| v["id"].as_str().map(str::to_string))
            .ok_or_else(|| ArmError::not_found("ResourceGroupNotFound", format!("Resource group '{rg}' could not be found.")));
    }
    if let Some(sub) = &rp.subscription {
        return Ok(format!("/subscriptions/{sub}"));
    }
    Ok(raw)
}

/// Canonical type segments (catalog casing) for the path's types.
fn canonical_types(rp: &ResourcePath) -> Vec<String> {
    (0..rp.types.len())
        .map(|i| {
            let key = format!("{}/{}", rp.namespace, rp.types[..=i].join("/")).to_ascii_lowercase();
            catalog::lookup(&key)
                .and_then(|e| e.type_path.rsplit('/').next().map(str::to_string))
                .unwrap_or_else(|| rp.types[i].clone())
        })
        .collect()
}

fn namespace_casing(rp: &ResourcePath) -> String {
    catalog::provider(&rp.namespace.to_ascii_lowercase()).map(|p| p.ns.clone()).unwrap_or_else(|| rp.namespace.clone())
}

fn build_id(scope: &str, rp: &ResourcePath, depth: usize) -> String {
    let types = canonical_types(rp);
    let mut id = format!("{scope}/providers/{}", namespace_casing(rp));
    for i in 0..depth {
        id.push_str(&format!("/{}/{}", types[i], rp.names[i]));
    }
    id
}

fn full_type(rp: &ResourcePath, depth: usize) -> String {
    let types = canonical_types(rp);
    format!("{}/{}", namespace_casing(rp), types[..depth].join("/"))
}

/// Make sure every parent of a child resource exists, creating the parents that
/// Azure creates implicitly (fixed-name singletons such as `blobServices/default`).
fn ensure_parents(st: &mut ArmState, scope: &str, rp: &ResourcePath) -> Result<(), ArmError> {
    for depth in 1..rp.types.len() {
        let id = build_id(scope, rp, depth);
        let key = id.to_ascii_lowercase();
        if st.resources.contains_key(&key) {
            continue;
        }
        let type_key = format!("{}/{}", rp.namespace, rp.types[..depth].join("/")).to_ascii_lowercase();
        let implicit = catalog::lookup(&type_key)
            .and_then(|e| e.fixed_name.as_ref())
            .is_some_and(|f| f.eq_ignore_ascii_case(&rp.names[depth - 1]))
            && depth > 1;
        if implicit {
            st.resources.insert(
                key,
                json!({ "id": id, "name": rp.names[depth - 1], "type": full_type(rp, depth), "properties": {} }),
            );
            continue;
        }
        let parent_name = &rp.names[depth - 1];
        return Err(ArmError::not_found(
            "ParentResourceNotFound",
            format!("Can not perform requested operation on nested resource. Parent resource '{parent_name}' not found."),
        ));
    }
    Ok(())
}

/// JSON merge patch (RFC 7386); `tags` is replaced wholesale, as RPs do.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    match (target.as_object_mut(), patch.as_object()) {
        (Some(t), Some(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else if k == "tags" || !v.is_object() {
                    t.insert(k.clone(), v.clone());
                } else {
                    merge_patch(t.entry(k.clone()).or_insert_with(|| json!({})), v);
                }
            }
        }
        _ => *target = patch.clone(),
    }
}

fn apply_identity(resource: &mut Value, existing: Option<&Value>) {
    let Some(identity) = resource.get_mut("identity") else { return };
    let ty = identity.get("type").and_then(Value::as_str).unwrap_or("None").to_string();
    let lower = ty.to_ascii_lowercase();
    if lower.contains("systemassigned") {
        let principal = existing
            .and_then(|e| e.pointer("/identity/principalId"))
            .cloned()
            .unwrap_or_else(|| json!(uuid::Uuid::new_v4().to_string()));
        identity["principalId"] = principal;
        identity["tenantId"] = json!(EMULATOR_TENANT_ID);
    }
    if let Some(map) = identity.get_mut("userAssignedIdentities").and_then(Value::as_object_mut) {
        for (rid, v) in map.iter_mut() {
            let seed = rid.to_ascii_lowercase();
            *v = json!({
                "principalId": uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("principal:{seed}").as_bytes()).to_string(),
                "clientId": uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("client:{seed}").as_bytes()).to_string(),
            });
        }
    }
}

/// Create or update a resource. Returns the stored resource and whether it was created.
pub fn put(ctx: &ArmContext<'_>, rp: &ResourcePath, body: Value, version: &str) -> Result<(Value, bool), ArmError> {
    let full = rp.instance_type();
    let entry = catalog::lookup(&full).ok_or_else(|| invalid_type(rp, &rp.types.join("/"), version))?;
    let body_location = body.get("location").and_then(Value::as_str).map(locations::normalize);
    check_version(entry, version, body_location.as_deref().unwrap_or(emulator_server::DEFAULT_LOCATION))?;
    let name = rp.names.last().cloned().unwrap_or_default();
    check_name(entry, &name)?;
    if !body.is_object() && !body.is_null() {
        return Err(ArmError::bad_request("InvalidRequestContent", "The request content was invalid and could not be deserialized: the body must be a JSON object."));
    }

    let (scope, existing, id) = {
        let st = state(ctx.engine);
        let mut s = st.lock();
        let scope = canonical_scope(&s, rp)?;
        ensure_parents(&mut s, &scope, rp)?;
        let id = build_id(&scope, rp, rp.types.len());
        let existing = s.resources.get(&id.to_ascii_lowercase()).cloned();
        let id = existing.as_ref().and_then(|e| e["id"].as_str().map(str::to_string)).unwrap_or(id);
        (scope, existing, id)
    };
    let _ = scope;

    let mut resource = if body.is_null() { json!({}) } else { body.clone() };
    let obj = resource.as_object_mut().expect("checked object");
    for k in ["id", "name", "type", "systemData"] {
        obj.remove(k);
    }
    if entry.location {
        let location = body_location.clone().or_else(|| existing.as_ref().and_then(|e| e["location"].as_str().map(str::to_string)));
        match location {
            None => return Err(ArmError::bad_request("LocationRequired", "The location property is required for this definition.")),
            Some(l) if !locations::is_known(&l) => {
                return Err(ArmError::bad_request(
                    "LocationNotAvailableForResourceType",
                    format!(
                        "The provided location '{l}' is not available for resource type '{}'. List of available regions for the resource type is '{}'.",
                        entry.full_type(),
                        locations::REGIONS.iter().map(|r| r.0).collect::<Vec<_>>().join(",")
                    ),
                ))
            }
            Some(l) => {
                obj.insert("location".into(), json!(l));
            }
        }
    } else if let Some(l) = body_location {
        obj.insert("location".into(), json!(l));
    }
    for field in &entry.required {
        if field != "properties" && !obj.contains_key(field) {
            return Err(ArmError::bad_request(
                "InvalidRequestContent",
                format!("The request content was invalid and could not be deserialized: 'Required property '{field}' not found in JSON. Path '', line 1, position 1.'."),
            ));
        }
    }
    let mut ordered = Map::new();
    ordered.insert("id".into(), json!(id));
    ordered.insert("name".into(), json!(name));
    ordered.insert("type".into(), json!(full_type(rp, rp.types.len())));
    for (k, v) in obj.iter() {
        ordered.insert(k.clone(), v.clone());
    }
    let mut resource = Value::Object(ordered);
    apply_identity(&mut resource, existing.as_ref());
    if entry.is_lro("PUT") || existing.as_ref().and_then(|e| e.pointer("/properties/provisioningState")).is_some() {
        emulator_server::arm::set_prop(&mut resource, "properties.provisioningState", json!("Succeeded"));
    }
    resource["systemData"] = system_data(&ctx.caller_oid(), existing.as_ref().and_then(|e| e.get("systemData")));

    for hook in hooks_for(ctx.engine, &full) {
        hook.on_put(ctx, &full, &mut resource, existing.as_ref())?;
    }
    let st = state(ctx.engine);
    st.lock().resources.insert(id.to_ascii_lowercase(), resource.clone());
    if existing.is_none() {
        for hook in hooks_for(ctx.engine, &full) {
            for mut child in hook.default_children(ctx, &full, &resource) {
                let child_type = child["type"].as_str().unwrap_or("").to_ascii_lowercase();
                let child_id = child["id"].as_str().unwrap_or("").to_ascii_lowercase();
                for h in hooks_for(ctx.engine, &child_type) {
                    h.on_put(ctx, &child_type, &mut child, None)?;
                }
                st.lock().resources.insert(child_id, child);
            }
        }
    }
    Ok((resource, existing.is_none()))
}

/// Delete resources (and run their hooks), deepest first.
pub fn delete_ids(ctx: &ArmContext<'_>, mut ids: Vec<String>) -> Result<(), ArmError> {
    ids.sort_by_key(|id| std::cmp::Reverse(id.len()));
    for key in ids {
        let removed = state(ctx.engine).lock().resources.remove(&key);
        if let Some(resource) = removed {
            let ty = resource["type"].as_str().unwrap_or("").to_ascii_lowercase();
            for hook in hooks_for(ctx.engine, &ty) {
                hook.on_delete(ctx, &ty, &resource)?;
            }
        }
    }
    Ok(())
}

fn get_existing(ctx: &ArmContext<'_>, rp: &ResourcePath) -> Result<(String, Value), ArmError> {
    let st = state(ctx.engine);
    let s = st.lock();
    let scope = canonical_scope(&s, rp)?;
    let id = build_id(&scope, rp, rp.types.len());
    s.resources
        .get(&id.to_ascii_lowercase())
        .map(|v| (id.to_ascii_lowercase(), v.clone()))
        .ok_or_else(|| resource_not_found(rp))
}

fn refreshed(ctx: &ArmContext<'_>, mut resource: Value) -> Value {
    let ty = resource["type"].as_str().unwrap_or("").to_ascii_lowercase();
    for hook in hooks_for(ctx.engine, &ty) {
        hook.on_get(ctx, &ty, &mut resource);
    }
    resource
}

/// Entry point for every path below `providers/{namespace}`.
pub fn handle(ctx: &ArmContext<'_>, rp: &ResourcePath) -> Result<Response, ArmError> {
    let req = ctx.req;
    if let Some(sub) = &rp.subscription {
        ensure_subscription(ctx.engine, sub)?;
    }
    let ns = rp.namespace.to_ascii_lowercase();
    let first_type = rp.types.first().map(|t| t.to_ascii_lowercase());
    if ns == "microsoft.resources" {
        match (first_type.as_deref(), rp.tail.as_deref().map(str::to_ascii_lowercase).as_deref()) {
            (Some("deployments"), _) | (None, Some("deployments")) => return crate::deploy::handle(ctx, rp),
            (Some("tags"), _) => return tags(ctx, rp),
            (Some("emulatoroperations"), _) if rp.names.len() == 1 => return crate::lro::get(ctx, &rp.names[0], false),
            (Some("emulatoroperationresults"), _) if rp.names.len() == 1 => return crate::lro::get(ctx, &rp.names[0], true),
            _ => {}
        }
    }
    if catalog::provider(&ns).is_none() {
        return Err(invalid_namespace(&rp.namespace));
    }

    if rp.types.is_empty() {
        return provider_level(ctx, rp);
    }
    if let Some(tail) = rp.tail.clone() {
        let collection = rp.collection_type().unwrap_or_default();
        if req.method == Method::GET && catalog::lookup(&collection).is_some() {
            return list_children(ctx, rp, &collection);
        }
        if req.method == Method::POST {
            return action(ctx, rp, &tail);
        }
        return Err(not_found_uri(ctx));
    }

    let full = rp.instance_type();
    let version = api_version(req)?;
    let entry = catalog::lookup(&full).ok_or_else(|| invalid_type(rp, &rp.types.join("/"), &version))?;
    let method = req.method.clone();
    if method != Method::PUT {
        check_version(entry, &version, emulator_server::DEFAULT_LOCATION)?;
    }
    let supported = entry.has_op(method.as_str()) || (method == Method::HEAD && entry.has_op("GET"));
    if !supported {
        return Err(method_not_allowed(&method));
    }
    match method {
        Method::PUT => {
            let body = req.body_json().map_err(|e| {
                ArmError::bad_request("InvalidRequestContent", format!("The request content was invalid and could not be deserialized: '{e}'."))
            })?;
            let (resource, created) = put(ctx, rp, body, &version)?;
            let code = if created { entry.pick_status("PUT", &[201, 200, 202]) } else { entry.pick_status("PUT", &[200, 201, 202]) };
            Ok(respond(ctx, code, Some(resource.clone()), Some(resource)))
        }
        Method::GET => {
            let (_, resource) = get_existing(ctx, rp)?;
            Ok(json_response(StatusCode::OK, &refreshed(ctx, resource)))
        }
        Method::HEAD => Ok(emulator_server::empty(if get_existing(ctx, rp).is_ok() { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND })),
        Method::PATCH => {
            let (_, existing) = get_existing(ctx, rp)?;
            let patch = req.body_json().map_err(|e| ArmError::bad_request("InvalidRequestContent", e))?;
            let mut merged = existing.clone();
            let mut patch = patch;
            if let Some(o) = patch.as_object_mut() {
                for k in ["id", "name", "type", "systemData"] {
                    o.remove(k);
                }
                if let Some(l) = o.get("location").and_then(Value::as_str).map(locations::normalize) {
                    o.insert("location".into(), json!(l));
                }
            }
            merge_patch(&mut merged, &patch);
            apply_identity(&mut merged, Some(&existing));
            merged["systemData"] = system_data(&ctx.caller_oid(), existing.get("systemData"));
            for hook in hooks_for(ctx.engine, &full) {
                hook.on_put(ctx, &full, &mut merged, Some(&existing))?;
            }
            let key = merged["id"].as_str().unwrap_or("").to_ascii_lowercase();
            state(ctx.engine).lock().resources.insert(key, merged.clone());
            Ok(respond(ctx, entry.pick_status("PATCH", &[200, 202]), Some(merged.clone()), Some(merged)))
        }
        Method::DELETE => {
            let Ok((key, _)) = get_existing(ctx, rp) else {
                return Ok(respond(ctx, entry.pick_status("DELETE", &[204, 200]), None, None));
            };
            let mut ids = state(ctx.engine).lock().descendants(&key);
            ids.push(key);
            delete_ids(ctx, ids)?;
            Ok(respond(ctx, entry.pick_status("DELETE", &[200, 202, 204]), None, None))
        }
        _ => Err(method_not_allowed(&method)),
    }
}

fn provider_level(ctx: &ArmContext<'_>, rp: &ResourcePath) -> Result<Response, ArmError> {
    let req = ctx.req;
    let ns = rp.namespace.to_ascii_lowercase();
    let sub = rp.subscription.as_deref();
    match (req.method.clone(), rp.tail.as_deref()) {
        (Method::GET, None) => Ok(json_response(StatusCode::OK, &crate::provider_json(ctx.engine, sub, &ns, false))),
        (Method::POST, Some(t)) if t.eq_ignore_ascii_case("register") || t.eq_ignore_ascii_case("unregister") => {
            if let Some(sub) = sub {
                let new_state = if t.eq_ignore_ascii_case("register") { "Registered" } else { "Unregistered" };
                state(ctx.engine).lock().registrations.insert(format!("{sub}/{ns}").to_ascii_lowercase(), new_state.into());
            }
            Ok(json_response(StatusCode::OK, &crate::provider_json(ctx.engine, sub, &ns, false)))
        }
        (Method::GET, Some(t)) if t.eq_ignore_ascii_case("operations") => Ok(json_response(StatusCode::OK, &operations(&ns))),
        (Method::GET, Some(t)) => {
            let ty = format!("{ns}/{}", t.to_ascii_lowercase());
            let entry = catalog::lookup(&ty).ok_or_else(|| invalid_type(rp, t, req.q("api-version").unwrap_or("")))?;
            let version = api_version(req)?;
            check_version(entry, &version, emulator_server::DEFAULT_LOCATION)?;
            let st = state(ctx.engine);
            let s = st.lock();
            let scope = canonical_scope(&s, rp)?.to_ascii_lowercase();
            let value: Vec<Value> = s
                .resources
                .iter()
                .filter(|(k, v)| (scope.is_empty() || k.starts_with(&format!("{scope}/"))) && v["type"].as_str().map(str::to_ascii_lowercase).as_deref() == Some(ty.as_str()))
                .map(|(_, v)| v.clone())
                .collect();
            drop(s);
            let value: Vec<Value> = value.into_iter().map(|v| refreshed(ctx, v)).collect();
            Ok(json_response(StatusCode::OK, &json!({ "value": value })))
        }
        (Method::POST, Some(action)) => {
            let body = req.body_json().unwrap_or(Value::Null);
            for hook in emulator_server::arm::all_hooks(ctx.engine) {
                if let Some(result) = hook.provider_action(ctx, &ns, action, &body) {
                    return result.map(|v| json_response(StatusCode::OK, &v));
                }
            }
            if catalog::provider(&ns).is_some_and(|p| p.actions.iter().any(|a| a.eq_ignore_ascii_case(action))) {
                return Ok(emulator_server::errors::not_implemented(&rp.namespace, action, &req.request_id));
            }
            Err(not_found_uri(ctx))
        }
        _ => Err(not_found_uri(ctx)),
    }
}

fn operations(ns: &str) -> Value {
    let mut value = Vec::new();
    for t in catalog::types_of(ns) {
        let full = t.full_type();
        for (verb, what) in [("read", "Read"), ("write", "Create or update"), ("delete", "Delete")] {
            value.push(json!({
                "name": format!("{full}/{verb}"),
                "isDataAction": false,
                "display": { "provider": t.ns, "resource": t.type_path, "operation": format!("{what} {}", t.type_path), "description": format!("{what} {}", t.type_path) },
                "origin": "user,system",
            }));
        }
        for a in &t.actions {
            value.push(json!({
                "name": format!("{full}/{a}/action"),
                "isDataAction": false,
                "display": { "provider": t.ns, "resource": t.type_path, "operation": a, "description": a },
                "origin": "user,system",
            }));
        }
    }
    json!({ "value": value })
}

fn list_children(ctx: &ArmContext<'_>, rp: &ResourcePath, collection: &str) -> Result<Response, ArmError> {
    let version = api_version(ctx.req)?;
    if let Some(entry) = catalog::lookup(collection) {
        check_version(entry, &version, emulator_server::DEFAULT_LOCATION)?;
    }
    let (parent_key, _) = get_existing(ctx, rp)?;
    let st = state(ctx.engine);
    let s = st.lock();
    let tail = rp.tail.clone().unwrap_or_default().to_ascii_lowercase();
    let prefix = format!("{parent_key}/{tail}/");
    let value: Vec<Value> = s
        .resources
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .filter(|(k, _)| !k[prefix.len()..].contains('/'))
        .map(|(_, v)| v.clone())
        .collect();
    drop(s);
    let value: Vec<Value> = value.into_iter().map(|v| refreshed(ctx, v)).collect();
    Ok(json_response(StatusCode::OK, &json!({ "value": value })))
}

/// A response with the status the spec allows; `202` goes through [`crate::lro`].
fn respond(ctx: &ArmContext<'_>, code: u16, body: Option<Value>, result: Option<Value>) -> Response {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
    match (status, body) {
        (StatusCode::ACCEPTED, b) => crate::lro::accepted(ctx, b.as_ref(), result),
        (StatusCode::NO_CONTENT, _) | (_, None) => emulator_server::empty(status),
        (s, Some(b)) => json_response(s, &b),
    }
}

fn action(ctx: &ArmContext<'_>, rp: &ResourcePath, action: &str) -> Result<Response, ArmError> {
    let full = rp.instance_type();
    let entry = catalog::lookup(&full);
    let version = api_version(ctx.req)?;
    if let Some(e) = entry {
        check_version(e, &version, emulator_server::DEFAULT_LOCATION)?;
    }
    let (_, resource) = get_existing(ctx, rp)?;
    let body = ctx.req.body_json().unwrap_or(Value::Null);
    for hook in hooks_for(ctx.engine, &full) {
        if let Some(result) = hook.on_action(ctx, &full, action, &resource, &body) {
            let code = entry.map(|e| e.pick_status(&format!("POST:{action}"), &[200, 202, 204])).unwrap_or(200);
            return result.map(|v| {
                let v = (!v.is_null()).then_some(v);
                respond(ctx, code, v.clone(), v)
            });
        }
    }
    if entry.is_some_and(|e| e.has_action(action)) {
        return Ok(emulator_server::errors::not_implemented(&format!("{} ({})", rp.namespace, rp.types.join("/")), action, &ctx.req.request_id));
    }
    Err(not_found_uri(ctx))
}

// ---------------------------------------------------------------- tags

/// `{scope}/providers/Microsoft.Resources/tags/default`: the tags of the scope
/// resource, resource group or subscription.
fn tags(ctx: &ArmContext<'_>, rp: &ResourcePath) -> Result<Response, ArmError> {
    api_version(ctx.req)?;
    let st = state(ctx.engine);
    let mut s = st.lock();
    let scope = canonical_scope(&s, rp)?;
    let key = scope.to_ascii_lowercase();
    let target = if let Some(v) = s.resources.get_mut(&key) {
        v
    } else if let Some(v) = s.resource_groups.get_mut(&key) {
        v
    } else if let Some(v) = s.subscriptions.get_mut(&key) {
        v
    } else {
        return Err(ArmError::not_found("ResourceNotFound", format!("The scope '{scope}' was not found.")));
    };
    let body = ctx.req.body_json().unwrap_or(Value::Null);
    let new_tags = body.pointer("/properties/tags").cloned().unwrap_or(json!({}));
    match ctx.req.method.clone() {
        Method::GET => {}
        Method::PUT => target["tags"] = new_tags,
        Method::PATCH => {
            let op = body.get("operation").and_then(Value::as_str).unwrap_or("Merge").to_ascii_lowercase();
            let mut current = target.get("tags").cloned().filter(Value::is_object).unwrap_or(json!({}));
            let cur = current.as_object_mut().expect("object");
            match op.as_str() {
                "replace" => target["tags"] = new_tags,
                "delete" => {
                    for (k, v) in new_tags.as_object().cloned().unwrap_or_default() {
                        if cur.get(&k) == Some(&v) {
                            cur.remove(&k);
                        }
                    }
                    target["tags"] = current;
                }
                _ => {
                    for (k, v) in new_tags.as_object().cloned().unwrap_or_default() {
                        cur.insert(k, v);
                    }
                    target["tags"] = current;
                }
            }
        }
        Method::DELETE => {
            target["tags"] = json!({});
            return Ok(emulator_server::empty(StatusCode::OK));
        }
        m => return Err(method_not_allowed(&m)),
    }
    let tags = target.get("tags").cloned().unwrap_or(json!({}));
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "id": format!("{scope}/providers/Microsoft.Resources/tags/default"),
            "name": "default",
            "type": "Microsoft.Resources/tags",
            "properties": { "tags": tags },
        }),
    ))
}

// ---------------------------------------------------------------- resource lists

/// A `$filter` on resource and resource-group lists.
#[derive(Debug, Default)]
pub struct Filter {
    clauses: Vec<(String, String)>,
    substring: Option<String>,
}

impl Filter {
    pub fn parse(raw: Option<&str>) -> Self {
        let mut f = Filter::default();
        let Some(raw) = raw else { return f };
        let eq = regex::Regex::new(r"(?i)(\w+)\s+eq\s+'((?:[^']|'')*)'").expect("static regex");
        for cap in eq.captures_iter(raw) {
            f.clauses.push((cap[1].to_ascii_lowercase(), cap[2].replace("''", "'")));
        }
        let sub = regex::Regex::new(r"(?i)substringof\(\s*'([^']*)'\s*,\s*name\s*\)").expect("static regex");
        if let Some(cap) = sub.captures(raw) {
            f.substring = Some(cap[1].to_ascii_lowercase());
        }
        f
    }

    pub fn matches(&self, v: &Value) -> bool {
        let tag_name = self.clauses.iter().find(|(k, _)| k == "tagname").map(|(_, v)| v.clone());
        for (k, want) in &self.clauses {
            let ok = match k.as_str() {
                "resourcetype" => v["type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(want)),
                "name" => v["name"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(want)),
                "location" => v["location"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(want)),
                "tagname" => v["tags"].as_object().is_some_and(|t| t.keys().any(|key| key.eq_ignore_ascii_case(want))),
                "tagvalue" => match &tag_name {
                    Some(n) => v["tags"].as_object().is_some_and(|t| t.iter().any(|(key, val)| key.eq_ignore_ascii_case(n) && val.as_str() == Some(want))),
                    None => true,
                },
                "resourcegroup" => crate::resources::rg_of(v).is_some_and(|rg| rg.eq_ignore_ascii_case(want)),
                "provisioningstate" => v.pointer("/properties/provisioningState").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case(want)),
                _ => true,
            };
            if !ok {
                return false;
            }
        }
        if let Some(s) = &self.substring {
            if !v["name"].as_str().is_some_and(|n| n.to_ascii_lowercase().contains(s)) {
                return false;
            }
        }
        true
    }
}

pub(crate) fn rg_of(v: &Value) -> Option<String> {
    emulator_server::arm::id_parts(v["id"].as_str()?).1
}

/// `GET /subscriptions/{s}[/resourceGroups/{rg}]/resources`: top-level resources.
pub fn list_resources(engine: &engine::InMemoryEngine, req: &emulator_server::ServiceRequest, sub: &str, rg: Option<&str>) -> Result<Response, ArmError> {
    api_version(req)?;
    ensure_subscription(engine, sub)?;
    let st = state(engine);
    let s = st.lock();
    let prefix = match rg {
        Some(rg) => {
            if s.resource_group(sub, rg).is_none() {
                return Err(ArmError::not_found("ResourceGroupNotFound", format!("Resource group '{rg}' could not be found.")));
            }
            format!("{}/", ArmState::rg_key(sub, rg))
        }
        None => format!("/subscriptions/{sub}/").to_ascii_lowercase(),
    };
    let filter = Filter::parse(req.q("$filter"));
    let mut value: Vec<Value> = s
        .resources
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .filter(|(k, _)| {
            // Top-level only: `.../providers/{ns}/{type}/{name}`.
            let after = k.split("/providers/").collect::<Vec<_>>();
            after.len() == 2 && after[1].split('/').count() == 3
        })
        .map(|(_, v)| v)
        .filter(|v| !v["type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("Microsoft.Resources/deployments")))
        .filter(|v| filter.matches(v))
        .map(|v| {
            let mut out = Map::new();
            for k in ["id", "name", "type", "kind", "location", "sku", "managedBy", "identity", "plan", "zones", "tags", "extendedLocation"] {
                if let Some(x) = v.get(k) {
                    out.insert(k.into(), x.clone());
                }
            }
            if req.q("$expand").is_some_and(|e| e.contains("createdTime") || e.contains("provisioningState")) {
                if let Some(sd) = v.get("systemData") {
                    out.insert("createdTime".into(), sd["createdAt"].clone());
                    out.insert("changedTime".into(), sd["lastModifiedAt"].clone());
                }
                if let Some(ps) = v.pointer("/properties/provisioningState") {
                    out.insert("provisioningState".into(), ps.clone());
                }
            }
            Value::Object(out)
        })
        .collect();
    if let Some(top) = req.q("$top").and_then(|t| t.parse::<usize>().ok()) {
        value.truncate(top);
    }
    Ok(json_response(StatusCode::OK, &json!({ "value": value })))
}

/// `GET /subscriptions/{s}/tagNames`.
pub fn tag_names(engine: &engine::InMemoryEngine, req: &emulator_server::ServiceRequest, sub: &str) -> Result<Response, ArmError> {
    api_version(req)?;
    ensure_subscription(engine, sub)?;
    let st = state(engine);
    let s = st.lock();
    let prefix = format!("/subscriptions/{sub}/").to_ascii_lowercase();
    let mut counts: std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>> = Default::default();
    for v in s.resources.iter().chain(s.resource_groups.iter()).filter(|(k, _)| k.starts_with(&prefix)).map(|(_, v)| v) {
        if let Some(tags) = v["tags"].as_object() {
            for (k, val) in tags {
                *counts.entry(k.clone()).or_default().entry(val.as_str().unwrap_or("").to_string()).or_default() += 1;
            }
        }
    }
    let value: Vec<Value> = counts
        .into_iter()
        .map(|(name, values)| {
            let total: u64 = values.values().sum();
            json!({
                "id": format!("/subscriptions/{sub}/tagNames/{name}"),
                "tagName": name,
                "count": { "type": "Total", "value": total },
                "values": values.into_iter().map(|(v, c)| json!({
                    "id": format!("/subscriptions/{sub}/tagNames/{name}/tagValues/{v}"),
                    "tagValue": v,
                    "count": { "type": "Total", "value": c },
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json_response(StatusCode::OK, &json!({ "value": value })))
}
