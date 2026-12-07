// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.AppConfiguration` resource-provider hook.
//!
//! * A configuration store created through ARM gets an endpoint that leads to
//!   this emulator and four access keys (two read-write, two read-only) the data
//!   plane accepts; store names are global.
//! * `listKeys`, `regenerateKey`, and the provider's `checkNameAvailability`.
//! * Key-values created through ARM (`configurationStores/keyValues`, named
//!   `key$label`) exist in the data plane; deleting a store deletes its data.

use crate::{new_etag, now, AppConfigState, KeyValue};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::keys::{mint_key, KeyEntry, KeyKind};
use emulator_server::util::{self, random_key};
use engine::InMemoryEngine;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const STORES: &str = "microsoft.appconfiguration/configurationstores";
const KEY_VALUES: &str = "microsoft.appconfiguration/configurationstores/keyvalues";
const KEY_NAMES: [(&str, bool); 4] = [("Primary", false), ("Secondary", false), ("Primary Read Only", true), ("Secondary Read Only", true)];

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(AppConfigHook));
}

struct AppConfigHook;

fn valid_store_name(name: &str) -> bool {
    (5..=50).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !name.starts_with('-') && !name.ends_with('-')
}

fn new_entry(display: &str, read_only: bool) -> KeyEntry {
    // Display names travel in `rights`, which App Configuration keys do not otherwise use.
    KeyEntry { name: format!("{}-l0-s0", random_key(12)), value: mint_key(), read_only, rights: vec![display.into()], scope: None }
}

fn endpoint(ctx: &ArmContext<'_>, name: &str) -> String {
    ctx.data_plane_url("azconfig", name).trim_end_matches('/').to_string()
}

fn key_json(ctx: &ArmContext<'_>, store: &str, k: &KeyEntry) -> Value {
    json!({
        "id": k.name,
        "name": k.rights.first().cloned().unwrap_or_default(),
        "value": k.value,
        "connectionString": format!("Endpoint={};Id={};Secret={}", endpoint(ctx, store), k.name, k.value),
        "lastModified": util::iso8601(util::now()),
        "readOnly": k.read_only,
    })
}

fn store_of(resource: &Value) -> String {
    let id = resource["id"].as_str().unwrap_or("");
    let parts: Vec<&str> = id.split('/').collect();
    parts.iter().position(|p| p.eq_ignore_ascii_case("configurationStores")).and_then(|i| parts.get(i + 1)).unwrap_or(&"").to_string()
}

/// `key$label` (`$` alone ends the key; no label when absent).
fn split_kv_name(name: &str) -> (String, Option<String>) {
    let name = name.replace("~2F", "/").replace("~2f", "/");
    match name.rsplit_once('$') {
        Some((k, l)) if !l.is_empty() => (k.to_string(), Some(l.to_string())),
        Some((k, _)) => (k.to_string(), None),
        None => (name, None),
    }
}

impl ResourceProviderHook for AppConfigHook {
    fn handles(&self, resource_type: &str) -> bool {
        matches!(resource_type, STORES | KEY_VALUES)
    }

    fn on_put(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        let name = resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        if resource_type == KEY_VALUES {
            let store = store_of(resource);
            let (key, label) = split_kv_name(&name);
            let p = resource["properties"].clone();
            let kv = KeyValue {
                key: key.clone(),
                label: label.clone(),
                value: p.get("value").and_then(Value::as_str).map(str::to_string),
                content_type: p.get("contentType").and_then(Value::as_str).map(str::to_string),
                tags: p.get("tags").and_then(Value::as_object).cloned().unwrap_or_else(Map::new),
                locked: false,
                etag: new_etag(),
                last_modified: now(),
                description: None,
            };
            let st = ctx.engine.state::<AppConfigState>();
            let mut st = st.lock();
            let s = st.store(&store);
            if s.kvs.get(&(key.clone(), label.clone())).is_some_and(|k| k.locked) {
                return Err(ArmError::conflict("Conflict", format!("The key-value '{key}' is locked.")));
            }
            let kv = s.put(kv);
            let p = &mut resource["properties"];
            p["key"] = json!(kv.key);
            p["label"] = json!(kv.label);
            p["eTag"] = json!(kv.etag);
            p["lastModified"] = json!(util::iso8601(kv.last_modified));
            p["locked"] = json!(false);
            return Ok(());
        }
        if !valid_store_name(&name) {
            return Err(ArmError::bad_request("InvalidResourceName", format!("The name '{name}' is invalid: configuration store names are 5-50 letters, digits and hyphens.")));
        }
        let fresh = existing.is_none();
        {
            let dir = emulator_server::router::keys(ctx.engine);
            let mut dir = dir.lock();
            if fresh {
                if dir.has_resource(KeyKind::AppConfig, &name) {
                    return Err(ArmError::conflict("NameUnavailable", format!("The specified name '{name}' is already in use.")));
                }
                for (display, ro) in KEY_NAMES {
                    dir.register(KeyKind::AppConfig, &name, new_entry(display, ro));
                }
            }
        }
        if !resource["properties"].is_object() {
            resource["properties"] = json!({});
        }
        if !resource["sku"].is_object() {
            resource["sku"] = json!({ "name": "standard" });
        }
        let created = existing.and_then(|e| e["properties"]["creationDate"].as_str().map(str::to_string)).unwrap_or_else(|| util::iso8601(util::now()));
        let ep = endpoint(ctx, &name);
        let p = &mut resource["properties"];
        p["endpoint"] = json!(ep);
        p["creationDate"] = json!(created);
        p["provisioningState"] = json!("Succeeded");
        for (k, v) in [("disableLocalAuth", json!(false)), ("publicNetworkAccess", json!(null)), ("enablePurgeProtection", json!(false)), ("softDeleteRetentionInDays", json!(7))] {
            if p.get(k).is_none() {
                p[k] = v;
            }
        }
        if !p["encryption"].is_object() {
            p["encryption"] = json!({ "keyVaultProperties": null });
        }
        ctx.engine.state::<AppConfigState>().lock().store(&name);
        Ok(())
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &Value) -> Result<(), ArmError> {
        let name = resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        if resource_type == KEY_VALUES {
            let (key, label) = split_kv_name(&name);
            let st = ctx.engine.state::<AppConfigState>();
            let mut st = st.lock();
            st.store(&store_of(resource)).delete(&key, label.as_deref());
            return Ok(());
        }
        emulator_server::router::keys(ctx.engine).lock().remove_resource(KeyKind::AppConfig, &name);
        ctx.engine.state::<AppConfigState>().lock().stores.remove(&name.to_ascii_lowercase());
        Ok(())
    }

    fn on_get(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &mut Value) {
        if resource_type != KEY_VALUES {
            return;
        }
        let name = resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        let (key, label) = split_kv_name(&name);
        let st = ctx.engine.state::<AppConfigState>();
        let mut st = st.lock();
        if let Some(kv) = st.store(&store_of(resource)).kvs.get(&(key, label)) {
            let p = &mut resource["properties"];
            p["value"] = json!(kv.value);
            p["contentType"] = json!(kv.content_type);
            p["tags"] = json!(kv.tags);
            p["eTag"] = json!(kv.etag);
            p["locked"] = json!(kv.locked);
            p["lastModified"] = json!(util::iso8601(kv.last_modified));
        }
    }

    fn on_action(&self, ctx: &ArmContext<'_>, resource_type: &str, action: &str, resource: &Value, body: &Value) -> Option<Result<Value, ArmError>> {
        if resource_type != STORES {
            return None;
        }
        let name = resource["name"].as_str().unwrap_or("").to_string();
        match action.to_ascii_lowercase().as_str() {
            "listkeys" => {
                let keys = emulator_server::router::keys(ctx.engine).lock().keys(KeyKind::AppConfig, &name);
                Some(Ok(json!({ "value": keys.iter().map(|k| key_json(ctx, &name, k)).collect::<Vec<_>>() })))
            }
            "regeneratekey" => {
                let id = body.get("id").and_then(Value::as_str).unwrap_or("");
                let dir = emulator_server::router::keys(ctx.engine);
                let mut dir = dir.lock();
                let Some(old) = dir.keys(KeyKind::AppConfig, &name).into_iter().find(|k| k.name == id) else {
                    return Some(Err(ArmError::bad_request("InvalidRequestParameter", format!("'{id}' is not a key of this store."))));
                };
                dir.remove_key(KeyKind::AppConfig, &name, id, None);
                let fresh = new_entry(old.rights.first().map(String::as_str).unwrap_or("Primary"), old.read_only);
                dir.register(KeyKind::AppConfig, &name, fresh.clone());
                drop(dir);
                Some(Ok(key_json(ctx, &name, &fresh)))
            }
            _ => None,
        }
    }

    fn provider_action(&self, ctx: &ArmContext<'_>, namespace: &str, action: &str, body: &Value) -> Option<Result<Value, ArmError>> {
        if namespace != "microsoft.appconfiguration" || !action.eq_ignore_ascii_case("checkNameAvailability") {
            return None;
        }
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_store_name(name) {
            return Some(Ok(json!({ "nameAvailable": false, "reason": "Invalid", "message": "The specified name is invalid." })));
        }
        let taken = emulator_server::router::keys(ctx.engine).lock().has_resource(KeyKind::AppConfig, name);
        Some(Ok(if taken {
            json!({ "nameAvailable": false, "reason": "AlreadyExists", "message": "The specified name is already in use." })
        } else {
            json!({ "nameAvailable": true, "message": "The specified name is available." })
        }))
    }
}
