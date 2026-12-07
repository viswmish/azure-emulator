// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.DocumentDB` resource-provider hook.
//!
//! * A database account created through ARM gets a document endpoint that leads
//!   to this emulator and four master keys (two read-write, two read-only) the
//!   data plane accepts; account names are global.
//! * `listKeys`, `readonlykeys`, `listConnectionStrings`, `regenerateKey`.
//! * SQL databases and containers created through ARM (with throughput or
//!   autoscale options) exist in the data plane; deleting them, or the account,
//!   deletes their data.

use crate::{ensure_container, ensure_database, CosmosState};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::keys::{mint_key, KeyEntry, KeyKind};
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::sync::Arc;

const ACCOUNTS: &str = "microsoft.documentdb/databaseaccounts";
const SQL_DBS: &str = "microsoft.documentdb/databaseaccounts/sqldatabases";
const SQL_CONTAINERS: &str = "microsoft.documentdb/databaseaccounts/sqldatabases/containers";
const KEY_NAMES: [(&str, bool); 4] = [("primaryMasterKey", false), ("secondaryMasterKey", false), ("primaryReadonlyMasterKey", true), ("secondaryReadonlyMasterKey", true)];

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(CosmosHook));
}

struct CosmosHook;

fn valid_account_name(name: &str) -> bool {
    (3..=44).contains(&name.len()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && !name.starts_with('-') && !name.ends_with('-')
}

/// The segment after `key` in a resource id.
fn id_part(resource: &Value, key: &str) -> String {
    let id = resource["id"].as_str().unwrap_or("");
    let parts: Vec<&str> = id.split('/').collect();
    parts.iter().position(|p| p.eq_ignore_ascii_case(key)).and_then(|i| parts.get(i + 1)).unwrap_or(&"").to_string()
}

fn endpoint(ctx: &ArmContext<'_>, name: &str) -> String {
    ctx.data_plane_url("documents", name)
}

fn keys_of(ctx: &ArmContext<'_>, account: &str) -> Vec<KeyEntry> {
    emulator_server::router::keys(ctx.engine).lock().keys(KeyKind::Cosmos, account)
}

fn key_value(keys: &[KeyEntry], name: &str) -> String {
    keys.iter().find(|k| k.name == name).map(|k| k.value.clone()).unwrap_or_default()
}

fn throughput_options(resource: &Value) -> (Option<i64>, Option<i64>) {
    let o = &resource["properties"]["options"];
    (o.get("throughput").and_then(|t| t.as_i64().or_else(|| t.as_str().and_then(|s| s.parse().ok()))), o["autoscaleSettings"]["maxThroughput"].as_i64())
}

impl ResourceProviderHook for CosmosHook {
    fn handles(&self, resource_type: &str) -> bool {
        matches!(resource_type, ACCOUNTS | SQL_DBS | SQL_CONTAINERS)
    }

    fn on_put(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        let name = resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        match resource_type {
            ACCOUNTS => {
                if !valid_account_name(&name) {
                    return Err(ArmError::bad_request("InvalidResourceName", format!("Database account name '{name}' is invalid: use 3-44 lowercase letters, digits and hyphens.")));
                }
                if existing.is_none() {
                    let dir = emulator_server::router::keys(ctx.engine);
                    let mut dir = dir.lock();
                    if dir.has_resource(KeyKind::Cosmos, &name) {
                        return Err(ArmError::conflict("Conflict", format!("Database account '{name}' already exists.")));
                    }
                    for (k, ro) in KEY_NAMES {
                        dir.register(KeyKind::Cosmos, &name, KeyEntry { name: k.into(), value: mint_key(), read_only: ro, rights: vec![], scope: None });
                    }
                }
                let ep = endpoint(ctx, &name);
                let location = resource["location"].as_str().unwrap_or(emulator_server::DEFAULT_LOCATION).to_string();
                if !resource["properties"].is_object() {
                    resource["properties"] = json!({});
                }
                if resource.get("kind").is_none_or(Value::is_null) {
                    resource["kind"] = json!("GlobalDocumentDB");
                }
                let p = &mut resource["properties"];
                let loc = json!({ "id": format!("{name}-{location}"), "locationName": location, "documentEndpoint": ep, "provisioningState": "Succeeded", "failoverPriority": 0, "isZoneRedundant": false });
                p["documentEndpoint"] = json!(ep);
                p["provisioningState"] = json!("Succeeded");
                p["databaseAccountOfferType"] = json!("Standard");
                p["writeLocations"] = json!([loc.clone()]);
                p["readLocations"] = json!([loc.clone()]);
                if !p["locations"].is_array() || p["locations"].as_array().is_some_and(Vec::is_empty) {
                    p["locations"] = json!([loc.clone()]);
                } else if let Some(ls) = p["locations"].as_array_mut() {
                    for l in ls.iter_mut() {
                        l["documentEndpoint"] = json!(ep);
                        l["provisioningState"] = json!("Succeeded");
                    }
                }
                p["failoverPolicies"] = json!([{ "id": format!("{name}-{location}"), "locationName": location, "failoverPriority": 0 }]);
                if !p["consistencyPolicy"].is_object() {
                    p["consistencyPolicy"] = json!({ "defaultConsistencyLevel": "Session", "maxIntervalInSeconds": 5, "maxStalenessPrefix": 100 });
                }
                for (k, v) in [("capabilities", json!([])), ("enableAutomaticFailover", json!(false)), ("enableMultipleWriteLocations", json!(false)), ("isVirtualNetworkFilterEnabled", json!(false)), ("disableLocalAuth", json!(false)), ("publicNetworkAccess", json!("Enabled"))] {
                    if p.get(k).is_none_or(Value::is_null) {
                        p[k] = v;
                    }
                }
                ctx.engine.state::<CosmosState>().lock().account(&name);
                Ok(())
            }
            SQL_DBS => {
                let account = id_part(resource, "databaseAccounts");
                let db = resource["properties"]["resource"]["id"].as_str().unwrap_or(&name).to_string();
                let (t, a) = throughput_options(resource);
                let st = ctx.engine.state::<CosmosState>();
                let r = ensure_database(st.lock().account(&account), &db, t, a);
                resource["properties"]["resource"] = r;
                Ok(())
            }
            SQL_CONTAINERS => {
                let account = id_part(resource, "databaseAccounts");
                let db = id_part(resource, "sqlDatabases");
                let mut body = resource["properties"]["resource"].clone();
                if body.get("id").is_none() {
                    body["id"] = json!(name);
                }
                let (t, a) = throughput_options(resource);
                let st = ctx.engine.state::<CosmosState>();
                let r = ensure_container(st.lock().account(&account), &db, &body, t, a).map_err(|e| ArmError::bad_request("BadRequest", e))?;
                resource["properties"]["resource"] = r;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &Value) -> Result<(), ArmError> {
        let name = resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
        let st = ctx.engine.state::<CosmosState>();
        let mut st = st.lock();
        match resource_type {
            ACCOUNTS => {
                emulator_server::router::keys(ctx.engine).lock().remove_resource(KeyKind::Cosmos, &name);
                st.accounts.remove(&name.to_ascii_lowercase());
            }
            SQL_DBS => {
                let acct = st.account(&id_part(resource, "databaseAccounts"));
                acct.dbs.retain(|d| d.id != name);
            }
            SQL_CONTAINERS => {
                let acct = st.account(&id_part(resource, "databaseAccounts"));
                let db = id_part(resource, "sqlDatabases");
                if let Some(d) = acct.dbs.iter_mut().find(|d| d.id == db) {
                    d.colls.retain(|c| c.id != name);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_action(&self, ctx: &ArmContext<'_>, resource_type: &str, action: &str, resource: &Value, body: &Value) -> Option<Result<Value, ArmError>> {
        if resource_type != ACCOUNTS {
            return None;
        }
        let name = resource["name"].as_str().unwrap_or("").to_string();
        let keys = keys_of(ctx, &name);
        match action.to_ascii_lowercase().as_str() {
            "listkeys" => Some(Ok(json!(KEY_NAMES.iter().map(|(k, _)| (k.to_string(), json!(key_value(&keys, k)))).collect::<serde_json::Map<_, _>>()))),
            "readonlykeys" | "listreadonlykeys" => Some(Ok(json!({ "primaryReadonlyMasterKey": key_value(&keys, "primaryReadonlyMasterKey"), "secondaryReadonlyMasterKey": key_value(&keys, "secondaryReadonlyMasterKey") }))),
            "listconnectionstrings" => {
                let ep = endpoint(ctx, &name);
                let cs = |k: &str, desc: &str, kind: &str| json!({ "connectionString": format!("AccountEndpoint={ep};AccountKey={};", key_value(&keys, k)), "description": desc, "keyKind": kind, "type": "Sql" });
                Some(Ok(json!({ "connectionStrings": [
                    cs("primaryMasterKey", "Primary SQL Connection String", "Primary"),
                    cs("secondaryMasterKey", "Secondary SQL Connection String", "Secondary"),
                    cs("primaryReadonlyMasterKey", "Primary Read-Only SQL Connection String", "PrimaryReadonly"),
                    cs("secondaryReadonlyMasterKey", "Secondary Read-Only SQL Connection String", "SecondaryReadonly"),
                ] })))
            }
            "regeneratekey" => {
                let kind = body.get("keyKind").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
                let (key, ro) = match kind.as_str() {
                    "primary" => ("primaryMasterKey", false),
                    "secondary" => ("secondaryMasterKey", false),
                    "primaryreadonly" => ("primaryReadonlyMasterKey", true),
                    "secondaryreadonly" => ("secondaryReadonlyMasterKey", true),
                    _ => return Some(Err(ArmError::bad_request("BadRequest", "keyKind must be primary, secondary, primaryReadonly or secondaryReadonly."))),
                };
                let dir = emulator_server::router::keys(ctx.engine);
                let mut dir = dir.lock();
                dir.remove_key(KeyKind::Cosmos, &name, key, None);
                dir.register(KeyKind::Cosmos, &name, KeyEntry { name: key.into(), value: mint_key(), read_only: ro, rights: vec![], scope: None });
                Some(Ok(Value::Null))
            }
            _ => None,
        }
    }
}
