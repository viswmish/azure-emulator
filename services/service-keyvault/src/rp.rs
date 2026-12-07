// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.KeyVault` resource-provider hook.
//!
//! * A vault created through ARM gets a `vaultUri` that leads to this emulator and
//!   the read-only properties the service fills in; vault names are global.
//! * Secrets and keys created through ARM (`vaults/secrets`, `vaults/keys`) exist
//!   in the data plane; ARM never returns a secret's value.
//! * Deleting a vault deletes its contents; the provider's `checkNameAvailability`.

use crate::crypto::Material;
use crate::keys::{self, KeyVersion};
use crate::secrets::SecretVersion;
use crate::{new_version, Attrs, Kind, VaultState};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const VAULTS: &str = "microsoft.keyvault/vaults";
const SECRETS: &str = "microsoft.keyvault/vaults/secrets";
const KEYS: &str = "microsoft.keyvault/vaults/keys";

/// Vault names in use, globally, to the resource id that holds each.
#[derive(Default)]
struct VaultNames {
    names: HashMap<String, String>,
}

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(KeyVaultHook));
}

struct KeyVaultHook;

fn valid_vault_name(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && !name.ends_with('-')
        && !name.contains("--")
}

fn name_of(resource: &Value) -> String {
    resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string()
}

/// The vault name in a child resource id (`.../vaults/{vault}/secrets/{name}`).
fn vault_of(resource: &Value) -> String {
    let id = resource["id"].as_str().unwrap_or("");
    let parts: Vec<&str> = id.split('/').collect();
    parts.iter().position(|p| p.eq_ignore_ascii_case("vaults")).and_then(|i| parts.get(i + 1)).unwrap_or(&"").to_string()
}

fn vault_base(ctx: &ArmContext<'_>, vault: &str) -> String {
    ctx.data_plane_url("vault", vault).trim_end_matches('/').to_string()
}

fn attrs_from(props: &Value) -> Attrs {
    let mut a = Attrs::new();
    if let Some(at) = props.get("attributes") {
        a.apply(Some(at));
    }
    a
}

impl ResourceProviderHook for KeyVaultHook {
    fn handles(&self, resource_type: &str) -> bool {
        matches!(resource_type, VAULTS | SECRETS | KEYS)
    }

    fn on_put(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        match resource_type {
            VAULTS => {
                let name = name_of(resource);
                if !valid_vault_name(&name) {
                    return Err(ArmError::bad_request(
                        "VaultNameNotValid",
                        format!("The vault name '{name}' is invalid. A vault's name must be between 3-24 alphanumeric characters. The name must begin with a letter, end with a letter or digit, and not contain consecutive hyphens."),
                    ));
                }
                let id = resource["id"].as_str().unwrap_or("").to_ascii_lowercase();
                {
                    let st = ctx.engine.state::<VaultNames>();
                    let mut st = st.lock();
                    match st.names.get(&name.to_ascii_lowercase()) {
                        Some(owner) if *owner != id => {
                            return Err(ArmError::conflict("VaultAlreadyExists", format!("The vault name '{name}' is already in use. Vault names are globally unique.")));
                        }
                        _ => {
                            st.names.insert(name.to_ascii_lowercase(), id);
                        }
                    }
                }
                if !resource["properties"].is_object() {
                    resource["properties"] = json!({});
                }
                let p = &mut resource["properties"];
                if p.get("tenantId").and_then(Value::as_str).is_none() {
                    p["tenantId"] = json!(emulator_server::EMULATOR_TENANT_ID);
                }
                if !p["sku"].is_object() {
                    p["sku"] = json!({ "family": "A", "name": "standard" });
                } else if p["sku"].get("family").is_none() {
                    p["sku"]["family"] = json!("A");
                }
                if !p["accessPolicies"].is_array() {
                    p["accessPolicies"] = existing.map(|e| e["properties"]["accessPolicies"].clone()).filter(Value::is_array).unwrap_or(json!([]));
                }
                for (k, v) in [("enableSoftDelete", json!(true)), ("softDeleteRetentionInDays", json!(90)), ("enableRbacAuthorization", json!(false)), ("publicNetworkAccess", json!("Enabled"))] {
                    if p.get(k).is_none_or(Value::is_null) {
                        p[k] = v;
                    }
                }
                p["vaultUri"] = json!(ctx.data_plane_url("vault", &name));
                p["provisioningState"] = json!("Succeeded");
                // Make sure the data plane has the vault.
                ctx.engine.state::<VaultState>().lock().vault(&name);
                Ok(())
            }
            SECRETS => {
                let vault = vault_of(resource);
                let name = name_of(resource);
                if !crate::valid_name(&name) {
                    return Err(ArmError::bad_request("BadRequest", format!("The secret name '{name}' is invalid.")));
                }
                let props = resource["properties"].clone();
                let value = props.get("value").and_then(Value::as_str);
                let base = vault_base(ctx, &vault);
                let st = ctx.engine.state::<VaultState>();
                let mut st = st.lock();
                let v = st.vault(&vault);
                let version = match value {
                    Some(value) => {
                        let s = SecretVersion {
                            version: new_version(),
                            value: value.to_string(),
                            content_type: props.get("contentType").and_then(Value::as_str).map(str::to_string),
                            attrs: attrs_from(&props),
                            tags: resource.get("tags").and_then(Value::as_object).cloned(),
                            kid: None,
                            managed: false,
                        };
                        v.secrets.push(Kind::Secret, &name, s).map_err(|e| ArmError::new(e.status, &e.code, e.message))?.version.clone()
                    }
                    None => {
                        // An update without a value changes attributes only.
                        let cur = v.secrets.get_mut(Kind::Secret, &name, None).map_err(|_| ArmError::bad_request("BadRequest", "The secret value is required."))?;
                        if let Some(at) = props.get("attributes") {
                            cur.attrs.apply(Some(at));
                        }
                        if let Some(ct) = props.get("contentType").and_then(Value::as_str) {
                            cur.content_type = Some(ct.to_string());
                        }
                        cur.version.clone()
                    }
                };
                let s = v.secrets.get(Kind::Secret, &name, Some(&version)).map_err(|e| ArmError::new(e.status, &e.code, e.message))?.clone();
                let p = &mut resource["properties"];
                if let Some(o) = p.as_object_mut() {
                    o.remove("value");
                }
                p["attributes"] = s.attrs.to_json();
                p["secretUri"] = json!(format!("{base}/secrets/{name}"));
                p["secretUriWithVersion"] = json!(format!("{base}/secrets/{name}/{version}"));
                Ok(())
            }
            KEYS => {
                let vault = vault_of(resource);
                let name = name_of(resource);
                if !crate::valid_name(&name) {
                    return Err(ArmError::bad_request("BadRequest", format!("The key name '{name}' is invalid.")));
                }
                let props = resource["properties"].clone();
                let base = vault_base(ctx, &vault);
                let st = ctx.engine.state::<VaultState>();
                let mut st = st.lock();
                let v = st.vault(&vault);
                let current = v.keys.get(Kind::Key, &name, None).ok().cloned();
                let k = match current {
                    // ARM updates keep the key material: only attributes and ops change.
                    Some(cur) if existing.is_some() => {
                        let k = v.keys.get_mut(Kind::Key, &name, None).map_err(|e| ArmError::new(e.status, &e.code, e.message))?;
                        if let Some(at) = props.get("attributes") {
                            k.attrs.apply(Some(at));
                        }
                        if let Some(ops) = props.get("keyOps").and_then(Value::as_array) {
                            k.key_ops = ops.iter().filter_map(Value::as_str).map(str::to_string).collect();
                        }
                        let _ = cur;
                        k.clone()
                    }
                    _ => {
                        let kty = props.get("kty").and_then(Value::as_str).unwrap_or("RSA");
                        let crv = props.get("curveName").and_then(Value::as_str);
                        let (material, hsm) = keys::generate(kty, props.get("keySize").and_then(Value::as_u64), crv).map_err(|e| ArmError::bad_request("BadRequest", e.message))?;
                        let ops = props.get("keyOps").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect());
                        let kv = KeyVersion::new(material, hsm, ops, attrs_from(&props), resource.get("tags").and_then(Value::as_object).cloned());
                        v.keys.push(Kind::Key, &name, kv).map_err(|e| ArmError::new(e.status, &e.code, e.message))?.clone()
                    }
                };
                let p = &mut resource["properties"];
                p["kty"] = json!(k.material.kty(k.hsm));
                p["keyOps"] = json!(k.key_ops);
                if let Some(size) = k.material.key_size().filter(|_| matches!(k.material, Material::Rsa(_))) {
                    p["keySize"] = json!(size);
                }
                if let Some(c) = k.material.curve() {
                    p["curveName"] = json!(c.name());
                }
                p["attributes"] = k.attrs.to_json();
                p["keyUri"] = json!(format!("{base}/keys/{name}"));
                p["keyUriWithVersion"] = json!(format!("{base}/keys/{name}/{}", k.version));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, resource_type: &str, resource: &Value) -> Result<(), ArmError> {
        match resource_type {
            VAULTS => {
                let name = name_of(resource).to_ascii_lowercase();
                ctx.engine.state::<VaultNames>().lock().names.remove(&name);
                ctx.engine.state::<VaultState>().lock().vaults.remove(&name);
            }
            SECRETS => {
                let st = ctx.engine.state::<VaultState>();
                let mut st = st.lock();
                let _ = st.vault(&vault_of(resource)).secrets.delete(Kind::Secret, &name_of(resource));
            }
            KEYS => {
                let st = ctx.engine.state::<VaultState>();
                let mut st = st.lock();
                let _ = st.vault(&vault_of(resource)).keys.delete(Kind::Key, &name_of(resource));
            }
            _ => {}
        }
        Ok(())
    }

    fn provider_action(&self, ctx: &ArmContext<'_>, namespace: &str, action: &str, body: &Value) -> Option<Result<Value, ArmError>> {
        if namespace != "microsoft.keyvault" || !action.eq_ignore_ascii_case("checkNameAvailability") {
            return None;
        }
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_vault_name(name) {
            return Some(Ok(json!({ "nameAvailable": false, "reason": "AccountNameInvalid", "message": format!("Vault name '{name}' is invalid.") })));
        }
        let taken = ctx.engine.state::<VaultNames>().lock().names.contains_key(&name.to_ascii_lowercase());
        Some(Ok(if taken {
            json!({ "nameAvailable": false, "reason": "AlreadyExists", "message": format!("The vault name '{name}' is already in use.") })
        } else {
            json!({ "nameAvailable": true })
        }))
    }
}
