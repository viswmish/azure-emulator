// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.Storage` resource-provider hook.
//!
//! * A storage account created through ARM gets two keys the data plane accepts
//!   (SharedKey and SAS), endpoints that lead to this emulator, and the read-only
//!   properties the service fills in.
//! * `listKeys`, `regenerateKey`, `listAccountSas`, `revokeUserDelegationKeys`,
//!   and the provider's `checkNameAvailability`.
//! * Blob containers created through ARM exist in the data plane, and deleting an
//!   account or container through ARM deletes its data.

use crate::model::{BlobState, Container};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::keys::{mint_key, KeyEntry, KeyKind};
use emulator_server::util::{self, b64, b64_decode, hmac_sha256};
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use storage_common::{AccountInfo, Accounts};

const ACCOUNTS: &str = "microsoft.storage/storageaccounts";
const CONTAINERS: &str = "microsoft.storage/storageaccounts/blobservices/containers";

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(StorageHook));
}

struct StorageHook;

fn valid_account_name(name: &str) -> bool {
    (3..=24).contains(&name.len()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn key_list(ctx: &ArmContext<'_>, account: &str) -> Value {
    let dir = emulator_server::router::keys(ctx.engine);
    let dir = dir.lock();
    let created = util::iso8601(util::now());
    let keys: Vec<Value> = dir
        .keys(KeyKind::Storage, account)
        .into_iter()
        .map(|k| json!({ "keyName": k.name, "value": k.value, "permissions": "FULL", "creationTime": created }))
        .collect();
    json!({ "keys": keys })
}

fn register_keys(engine: &InMemoryEngine, account: &str) {
    let dir = emulator_server::router::keys(engine);
    let mut dir = dir.lock();
    for name in ["key1", "key2"] {
        dir.register(KeyKind::Storage, account, KeyEntry { name: name.into(), value: mint_key(), read_only: false, rights: vec![], scope: None });
    }
}

/// The account SAS token `listAccountSas` returns (service version 2019-02-02).
fn account_sas(account: &str, key: &str, body: &Value) -> Result<String, ArmError> {
    let g = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let services = g("signedServices");
    let types = g("signedResourceTypes");
    let perms = g("signedPermission");
    let expiry = g("signedExpiry");
    if services.is_empty() || types.is_empty() || perms.is_empty() || expiry.is_empty() {
        return Err(ArmError::bad_request("InvalidValuesForRequestParameters", "signedServices, signedResourceTypes, signedPermission and signedExpiry are required."));
    }
    let norm_time = |t: &str| util::parse_iso8601(t).map(util::iso8601_secs).unwrap_or_else(|| t.to_string());
    let start = body.get("signedStart").and_then(Value::as_str).map(norm_time).unwrap_or_default();
    let expiry = norm_time(&expiry);
    let ip = g("signedIp");
    let proto = g("signedProtocol");
    let version = "2019-02-02";
    let to_sign = format!("{account}\n{perms}\n{services}\n{types}\n{start}\n{expiry}\n{ip}\n{proto}\n{version}\n");
    let key_bytes = b64_decode(key).unwrap_or_default();
    let sig = b64(hmac_sha256(&key_bytes, to_sign.as_bytes()));
    let mut q = form_urlencoded::Serializer::new(String::new());
    q.append_pair("sv", version).append_pair("ss", &services).append_pair("srt", &types).append_pair("sp", &perms).append_pair("se", &expiry);
    if !start.is_empty() {
        q.append_pair("st", &start);
    }
    if !ip.is_empty() {
        q.append_pair("sip", &ip);
    }
    if !proto.is_empty() {
        q.append_pair("spr", &proto);
    }
    q.append_pair("sig", &sig);
    Ok(q.finish())
}

impl ResourceProviderHook for StorageHook {
    fn handles(&self, t: &str) -> bool {
        t == ACCOUNTS || t == CONTAINERS
    }

    fn on_put(&self, ctx: &ArmContext<'_>, t: &str, r: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        let name = r["name"].as_str().unwrap_or("").to_string();
        if t == CONTAINERS {
            let account = r["id"].as_str().and_then(|id| id.split('/').skip_while(|s| !s.eq_ignore_ascii_case("storageAccounts")).nth(1)).unwrap_or("").to_string();
            if !crate::valid_container_name(&name) {
                return Err(ArmError::bad_request("ContainerOperationFailure", "The specified resource name contains invalid characters."));
            }
            let public = match r.pointer("/properties/publicAccess").and_then(Value::as_str) {
                Some("Container") => Some("container".to_string()),
                Some("Blob") => Some("blob".to_string()),
                _ => None,
            };
            let meta: BTreeMap<String, String> = r
                .pointer("/properties/metadata")
                .and_then(Value::as_object)
                .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect())
                .unwrap_or_default();
            let st = ctx.engine.state::<BlobState>();
            let mut s = st.lock();
            let acct = s.account(&account);
            let c = acct.containers.entry(name.clone()).or_insert_with(|| Container::new(&name, BTreeMap::new(), None));
            c.public = public.clone();
            c.meta = meta;
            c.touch();
            let props = r.get_mut("properties").and_then(Value::as_object_mut);
            if let Some(p) = props {
                p.entry("publicAccess").or_insert(json!("None"));
                p.insert("lastModifiedTime".into(), json!(util::iso8601(c.last_modified)));
                p.insert("leaseStatus".into(), json!("Unlocked"));
                p.insert("leaseState".into(), json!("Available"));
                p.insert("hasImmutabilityPolicy".into(), json!(false));
                p.insert("hasLegalHold".into(), json!(false));
                p.insert("defaultEncryptionScope".into(), json!("$account-encryption-key"));
                p.insert("denyEncryptionScopeOverride".into(), json!(false));
                p.insert("deleted".into(), json!(false));
                p.insert("remainingRetentionDays".into(), json!(0));
            }
            if r.get("etag").is_none() {
                r["etag"] = json!(format!("\"{}\"", c.etag));
            }
            return Ok(());
        }
        // Storage account.
        if !valid_account_name(&name) {
            return Err(ArmError::bad_request("AccountNameInvalid", format!("{name} is not a valid storage account name. Storage account name must be between 3 and 24 characters in length and use numbers and lower-case letters only.")));
        }
        if existing.is_none() {
            let taken = emulator_server::router::keys(ctx.engine).lock().has_resource(KeyKind::Storage, &name);
            if taken {
                return Err(ArmError::conflict("StorageAccountAlreadyTaken", format!("The storage account named {name} is already taken.")));
            }
        }
        if r.get("sku").and_then(|s| s.get("name")).is_none() {
            return Err(ArmError::bad_request("MissingRequiredProperty", "The sku property is required."));
        }
        let sku = r["sku"]["name"].as_str().unwrap_or("Standard_LRS").to_string();
        let kind = r["kind"].as_str().unwrap_or("StorageV2").to_string();
        if r.get("kind").is_none() {
            r["kind"] = json!("StorageV2");
        }
        let tier = if sku.starts_with("Premium") { "Premium" } else { "Standard" };
        r["sku"]["tier"] = json!(tier);
        let hns = r.pointer("/properties/isHnsEnabled").and_then(Value::as_bool).unwrap_or(false);
        let location = r["location"].as_str().unwrap_or(emulator_server::DEFAULT_LOCATION).to_string();
        let created = existing.and_then(|e| e.pointer("/properties/creationTime").cloned()).unwrap_or_else(|| json!(util::iso8601(util::now())));
        let ep = |label: &str| ctx.data_plane_url(label, &name);
        let mut primary = json!({
            "blob": ep("blob"), "queue": ep("queue"), "table": ep("table"),
            "file": ep("file"), "dfs": ep("dfs"), "web": ep("web"),
        });
        if !kind.eq_ignore_ascii_case("StorageV2") && !kind.eq_ignore_ascii_case("BlockBlobStorage") {
            primary.as_object_mut().map(|o| {
                o.remove("dfs");
                o.remove("web");
            });
        }
        let props = r.as_object_mut().and_then(|o| {
            o.entry("properties").or_insert(json!({}));
            o.get_mut("properties")
        });
        let Some(p) = props.and_then(Value::as_object_mut) else { return Ok(()) };
        p.insert("provisioningState".into(), json!("Succeeded"));
        p.insert("primaryEndpoints".into(), primary);
        p.insert("primaryLocation".into(), json!(location));
        p.insert("statusOfPrimary".into(), json!("available"));
        p.insert("creationTime".into(), created.clone());
        if sku.contains("GRS") || sku.contains("GZRS") {
            let secondary = if ctx.via_azure_hosts() {
                json!({ "blob": format!("https://{name}-secondary.blob.core.windows.net/"), "queue": format!("https://{name}-secondary.queue.core.windows.net/"), "table": format!("https://{name}-secondary.table.core.windows.net/") })
            } else {
                json!({})
            };
            p.insert("secondaryEndpoints".into(), secondary);
            p.insert("secondaryLocation".into(), json!(crate::rp::paired_region(&location)));
            p.insert("statusOfSecondary".into(), json!("available"));
        }
        if kind.eq_ignore_ascii_case("StorageV2") || kind.eq_ignore_ascii_case("BlobStorage") {
            p.entry("accessTier").or_insert(json!("Hot"));
        }
        p.entry("supportsHttpsTrafficOnly").or_insert(json!(true));
        p.entry("minimumTlsVersion").or_insert(json!("TLS1_2"));
        p.entry("allowBlobPublicAccess").or_insert(json!(false));
        p.entry("allowSharedKeyAccess").or_insert(json!(true));
        p.entry("networkAcls").or_insert(json!({ "bypass": "AzureServices", "virtualNetworkRules": [], "ipRules": [], "defaultAction": "Allow" }));
        p.entry("encryption").or_insert(json!({
            "services": { "blob": { "keyType": "Account", "enabled": true, "lastEnabledTime": created }, "file": { "keyType": "Account", "enabled": true, "lastEnabledTime": created } },
            "keySource": "Microsoft.Storage", "requireInfrastructureEncryption": false
        }));
        p.insert("keyCreationTime".into(), json!({ "key1": created, "key2": created }));
        if existing.is_none() {
            register_keys(ctx.engine, &name);
        }
        ctx.engine.state::<Accounts>().lock().accounts.insert(name.to_ascii_lowercase(), AccountInfo { sku, kind, hns });
        Ok(())
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, t: &str, r: &Value) -> Result<(), ArmError> {
        let name = r["name"].as_str().unwrap_or("").to_string();
        if t == CONTAINERS {
            let account = r["id"].as_str().and_then(|id| id.split('/').skip_while(|s| !s.eq_ignore_ascii_case("storageAccounts")).nth(1)).unwrap_or("").to_string();
            ctx.engine.state::<BlobState>().lock().account(&account).containers.remove(&name);
            return Ok(());
        }
        emulator_server::router::keys(ctx.engine).lock().remove_resource(KeyKind::Storage, &name);
        ctx.engine.state::<Accounts>().lock().accounts.remove(&name.to_ascii_lowercase());
        ctx.engine.state::<BlobState>().lock().accounts.remove(&name.to_ascii_lowercase());
        Ok(())
    }

    fn on_action(&self, ctx: &ArmContext<'_>, t: &str, action: &str, r: &Value, body: &Value) -> Option<Result<Value, ArmError>> {
        if t != ACCOUNTS {
            return None;
        }
        let name = r["name"].as_str().unwrap_or("").to_string();
        match action.to_ascii_lowercase().as_str() {
            "listkeys" => Some(Ok(key_list(ctx, &name))),
            "regeneratekey" => {
                let key_name = body.get("keyName").and_then(Value::as_str).unwrap_or("");
                if !matches!(key_name, "key1" | "key2") {
                    return Some(Err(ArmError::bad_request("InvalidValuesForRequestParameters", "keyName must be key1 or key2 (Kerberos keys are not emulated).")));
                }
                {
                    let dir = emulator_server::router::keys(ctx.engine);
                    let mut dir = dir.lock();
                    dir.remove_key(KeyKind::Storage, &name, key_name, None);
                    dir.register(KeyKind::Storage, &name, KeyEntry { name: key_name.into(), value: mint_key(), read_only: false, rights: vec![], scope: None });
                }
                Some(Ok(key_list(ctx, &name)))
            }
            "listaccountsas" => {
                let key_name = body.get("keyToSign").and_then(Value::as_str).unwrap_or("key1");
                let key = emulator_server::router::keys(ctx.engine).lock().keys(KeyKind::Storage, &name).into_iter().find(|k| k.name == key_name).map(|k| k.value);
                Some(match key {
                    Some(k) => account_sas(&name, &k, body).map(|token| json!({ "accountSasToken": token })),
                    None => Err(ArmError::bad_request("InvalidValuesForRequestParameters", "keyToSign is not a key of this account.")),
                })
            }
            "revokeuserdelegationkeys" => Some(Ok(Value::Null)),
            _ => None,
        }
    }

    fn provider_action(&self, ctx: &ArmContext<'_>, ns: &str, action: &str, body: &Value) -> Option<Result<Value, ArmError>> {
        if ns != "microsoft.storage" || !action.eq_ignore_ascii_case("checkNameAvailability") {
            return None;
        }
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_account_name(name) {
            return Some(Ok(json!({
                "nameAvailable": false, "reason": "AccountNameInvalid",
                "message": format!("{name} is not a valid storage account name. Storage account name must be between 3 and 24 characters in length and use numbers and lower-case letters only.")
            })));
        }
        let taken = emulator_server::router::keys(ctx.engine).lock().has_resource(KeyKind::Storage, name);
        Some(Ok(if taken {
            json!({ "nameAvailable": false, "reason": "AlreadyExists", "message": format!("The storage account named {name} is already taken.") })
        } else {
            json!({ "nameAvailable": true })
        }))
    }
}

/// The paired region ARM reports as an account's secondary location.
pub fn paired_region(location: &str) -> &'static str {
    match location {
        "eastus" => "westus",
        "westus" => "eastus",
        "eastus2" => "centralus",
        "centralus" => "eastus2",
        "westus2" => "westcentralus",
        "westus3" => "eastus",
        "northeurope" => "westeurope",
        "westeurope" => "northeurope",
        "uksouth" => "ukwest",
        "ukwest" => "uksouth",
        "southeastasia" => "eastasia",
        "eastasia" => "southeastasia",
        "japaneast" => "japanwest",
        "japanwest" => "japaneast",
        "australiaeast" => "australiasoutheast",
        "canadacentral" => "canadaeast",
        "francecentral" => "francesouth",
        "germanywestcentral" => "germanynorth",
        "centralindia" => "southindia",
        "koreacentral" => "koreasouth",
        "brazilsouth" => "southcentralus",
        _ => "westus",
    }
}
