// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.EventGrid` resource-provider hook.
//!
//! * Topics and domains get an `endpoint` that leads to the emulator and two
//!   access keys (`listKeys`, `regenerateKey`); names are global.
//! * Event subscriptions (on topics, domains, domain topics, system topics, or
//!   directly on a storage account) are checked as Azure checks them: supported
//!   destinations, filters, and for webhooks the validation handshake (the
//!   endpoint must echo the `validationCode`, or for CloudEvents answer the
//!   `OPTIONS` abuse-protection request). The webhook URL is write-only:
//!   reads return `endpointBaseUrl`; `getFullUrl` returns the full URL.
//! * System topics bind a source (a storage account) to subscriptions.
//! * Namespaces, namespace topics and queue (pull) event subscriptions.

use crate::model::Schema;
use crate::state::{scope_of, EgState, Namespace, NsSubscription, NsTopic, Subscription, Topic};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::keys::{mint_key, KeyEntry, KeyKind};
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::sync::Arc;

const TOPICS: &str = "microsoft.eventgrid/topics";
const DOMAINS: &str = "microsoft.eventgrid/domains";
const DOMAIN_TOPICS: &str = "microsoft.eventgrid/domains/topics";
const SYSTEM_TOPICS: &str = "microsoft.eventgrid/systemtopics";
const NAMESPACES: &str = "microsoft.eventgrid/namespaces";
const NS_TOPICS: &str = "microsoft.eventgrid/namespaces/topics";
const NS_SUBS: &str = "microsoft.eventgrid/namespaces/topics/eventsubscriptions";
const PUSH_SUBS: &[&str] = &[
    "microsoft.eventgrid/eventsubscriptions",
    "microsoft.eventgrid/topics/eventsubscriptions",
    "microsoft.eventgrid/domains/eventsubscriptions",
    "microsoft.eventgrid/domains/topics/eventsubscriptions",
    "microsoft.eventgrid/systemtopics/eventsubscriptions",
];

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(EgHook));
}

struct EgHook;

fn leaf(resource: &Value) -> String {
    resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string()
}

fn id_part(resource: &Value, key: &str) -> String {
    let id = resource["id"].as_str().unwrap_or("");
    let parts: Vec<&str> = id.split('/').collect();
    parts.iter().rposition(|p| p.eq_ignore_ascii_case(key)).and_then(|i| parts.get(i + 1)).unwrap_or(&"").to_string()
}

fn valid_name(name: &str) -> bool {
    (3..=50).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn ensure_keys(ctx: &ArmContext<'_>, name: &str, creating: bool) -> Result<(), ArmError> {
    let dir = emulator_server::router::keys(ctx.engine);
    let mut dir = dir.lock();
    if dir.has_resource(KeyKind::EventGrid, name) {
        return if creating { Err(ArmError::conflict("Conflict", format!("The name '{name}' is already in use."))) } else { Ok(()) };
    }
    for k in ["key1", "key2"] {
        dir.register(KeyKind::EventGrid, name, KeyEntry { name: k.into(), value: mint_key(), read_only: false, rights: vec![], scope: None });
    }
    Ok(())
}

fn keys_json(ctx: &ArmContext<'_>, name: &str) -> Value {
    let keys = emulator_server::router::keys(ctx.engine).lock().keys(KeyKind::EventGrid, name);
    let get = |n: &str| keys.iter().find(|k| k.name == n).map(|k| k.value.clone()).unwrap_or_default();
    json!({ "key1": get("key1"), "key2": get("key2") })
}

fn defaults(p: &mut Value, pairs: &[(&str, Value)]) {
    for (k, v) in pairs {
        if p.get(*k).is_none_or(Value::is_null) {
            p[*k] = v.clone();
        }
    }
}

const SUPPORTED_DESTINATIONS: &[&str] = &["WebHook", "StorageQueue", "ServiceBusQueue", "ServiceBusTopic"];

/// The webhook validation handshake, as Event Grid performs it.
fn validate_webhook(url: &str, schema: Schema) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("The webhook URL '{url}' is not valid: {e}"))?;
    let host = parsed.host_str().unwrap_or("").to_string();
    if emulator_server::routing::is_emulated_host(&host) && !emulator_server::routing::is_bare_host(&host) {
        // An emulated Azure endpoint: nothing to hand-shake with.
        return Ok(());
    }
    let url = url.to_string();
    let base = format!("{}://{}{}", parsed.scheme(), parsed.host_str().unwrap_or(""), parsed.port().map(|p| format!(":{p}")).unwrap_or_default());
    std::thread::spawn(move || -> Result<(), String> {
        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).no_proxy().timeout(std::time::Duration::from_secs(30)).build().map_err(|e| e.to_string())?;
        let fail = |why: String| format!("Webhook validation handshake failed for {base}. {why}");
        if schema == Schema::CloudEvents {
            let r = client
                .request(reqwest::Method::OPTIONS, &url)
                .header("WebHook-Request-Origin", "eventgrid.azure.net")
                .header("WebHook-Request-Rate", "120")
                .send()
                .map_err(|e| fail(format!("The endpoint could not be reached: {e}")))?;
            let allowed = r.headers().get("WebHook-Allowed-Origin").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            if r.status().is_success() && (allowed == "*" || allowed.eq_ignore_ascii_case("eventgrid.azure.net")) {
                return Ok(());
            }
            return Err(fail(format!("The OPTIONS request returned {} with WebHook-Allowed-Origin '{allowed}'.", r.status().as_u16())));
        }
        let code = uuid::Uuid::new_v4().to_string().to_uppercase();
        let event = json!([{
            "id": uuid::Uuid::new_v4().to_string(),
            "topic": "",
            "subject": "",
            "data": { "validationCode": code, "validationUrl": "" },
            "eventType": "Microsoft.EventGrid.SubscriptionValidationEvent",
            "eventTime": emulator_server::util::iso8601(chrono::Utc::now()),
            "metadataVersion": "1",
            "dataVersion": "2"
        }]);
        let r = client
            .post(&url)
            .header("content-type", "application/json")
            .header("aeg-event-type", "SubscriptionValidation")
            .body(event.to_string())
            .send()
            .map_err(|e| fail(format!("The endpoint could not be reached: {e}")))?;
        let status = r.status().as_u16();
        let body: Value = r.bytes().ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        let echoed = body.as_object().and_then(|o| o.iter().find(|(k, _)| k.eq_ignore_ascii_case("validationResponse")).map(|(_, v)| v.clone()));
        if (200..300).contains(&status) && echoed.as_ref().and_then(Value::as_str).is_some_and(|c| c.eq_ignore_ascii_case(&code)) {
            Ok(())
        } else {
            Err(fail(format!("Http POST request returned {status} without the validation code in a 'validationResponse' field.")))
        }
    })
    .join()
    .unwrap_or_else(|_| Err("The webhook validation handshake failed.".into()))
}

impl ResourceProviderHook for EgHook {
    fn handles(&self, t: &str) -> bool {
        matches!(t, TOPICS | DOMAINS | DOMAIN_TOPICS | SYSTEM_TOPICS | NAMESPACES | NS_TOPICS | NS_SUBS) || PUSH_SUBS.contains(&t)
    }

    fn on_put(&self, ctx: &ArmContext<'_>, t: &str, resource: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        let name = leaf(resource);
        if !resource["properties"].is_object() {
            resource["properties"] = json!({});
        }
        let id = resource["id"].as_str().unwrap_or("").to_string();
        let st = ctx.engine.state::<EgState>();
        match t {
            TOPICS | DOMAINS => {
                if !valid_name(&name) {
                    return Err(ArmError::bad_request("InvalidResourceName", format!("'{name}' is not a valid name: use 3-50 letters, digits and hyphens.")));
                }
                ensure_keys(ctx, &name, existing.is_none())?;
                let p = &mut resource["properties"];
                let schema = Schema::parse(p["inputSchema"].as_str().unwrap_or("EventGridSchema"));
                if schema == Schema::Custom && !p["inputSchemaMapping"].is_object() {
                    return Err(ArmError::bad_request("BadRequest", "A topic with the CustomEventSchema input schema needs an inputSchemaMapping."));
                }
                p["inputSchema"] = json!(schema.as_str());
                p["endpoint"] = json!(format!("{}api/events", ctx.data_plane_url("eventgrid", &name)));
                p["provisioningState"] = json!("Succeeded");
                defaults(p, &[("publicNetworkAccess", json!("Enabled")), ("disableLocalAuth", json!(false)), ("metricResourceId", json!(uuid::Uuid::new_v4().to_string())), ("minimumTlsVersionAllowed", json!("1.2"))]);
                if t == DOMAINS {
                    defaults(p, &[("autoCreateTopicWithFirstSubscription", json!(true)), ("autoDeleteTopicWithLastSubscription", json!(true))]);
                }
                let mapping = p["inputSchemaMapping"].is_object().then(|| p["inputSchemaMapping"].clone());
                st.lock().topics.insert(name.to_ascii_lowercase(), Topic { name: name.clone(), id, domain: t == DOMAINS, schema, mapping });
                Ok(())
            }
            DOMAIN_TOPICS => {
                resource["properties"]["provisioningState"] = json!("Succeeded");
                Ok(())
            }
            SYSTEM_TOPICS => {
                let p = &mut resource["properties"];
                let source = p["source"].as_str().unwrap_or("").to_string();
                if !source.to_ascii_lowercase().contains("/providers/microsoft.storage/storageaccounts/") {
                    return Err(ArmError::bad_request("BadRequest", "The emulator raises system events for storage accounts only; 'source' must be a storage account id."));
                }
                defaults(p, &[("topicType", json!("Microsoft.Storage.StorageAccounts"))]);
                p["provisioningState"] = json!("Succeeded");
                p["metricResourceId"] = json!(uuid::Uuid::new_v4().to_string());
                st.lock().system_topics.insert(id.to_ascii_lowercase(), source);
                Ok(())
            }
            NAMESPACES => {
                if !valid_name(&name) {
                    return Err(ArmError::bad_request("InvalidResourceName", format!("'{name}' is not a valid namespace name.")));
                }
                ensure_keys(ctx, &name, existing.is_none())?;
                let host = ctx.data_plane_url("eventgrid", &name);
                let p = &mut resource["properties"];
                p["provisioningState"] = json!("Succeeded");
                p["topicsConfiguration"] = json!({ "hostname": host.trim_end_matches('/').split("://").nth(1).unwrap_or("") });
                defaults(p, &[("publicNetworkAccess", json!("Enabled")), ("isZoneRedundant", json!(false)), ("minimumTlsVersionAllowed", json!("1.2"))]);
                if resource.get("sku").is_none_or(Value::is_null) {
                    resource["sku"] = json!({ "name": "Standard", "capacity": 1 });
                }
                st.lock().namespaces.entry(name.to_ascii_lowercase()).or_insert_with(|| Namespace { name: name.clone(), id, topics: Default::default() });
                Ok(())
            }
            NS_TOPICS => {
                let ns = id_part(resource, "namespaces").to_ascii_lowercase();
                let p = &mut resource["properties"];
                if p["inputSchema"].as_str().is_some_and(|s| !s.eq_ignore_ascii_case("CloudEventSchemaV1_0")) {
                    return Err(ArmError::bad_request("BadRequest", "Namespace topics accept CloudEventSchemaV1_0 only."));
                }
                p["inputSchema"] = json!("CloudEventSchemaV1_0");
                defaults(p, &[("publisherType", json!("Custom")), ("eventRetentionInDays", json!(1))]);
                p["provisioningState"] = json!("Succeeded");
                let mut st = st.lock();
                let n = st.namespaces.get_mut(&ns).ok_or_else(|| ArmError::not_found("ParentResourceNotFound", "The namespace does not exist."))?;
                n.topics.entry(name.to_ascii_lowercase()).or_insert_with(|| NsTopic { name: name.clone(), subs: Default::default() });
                Ok(())
            }
            NS_SUBS => {
                let (ns, topic) = (id_part(resource, "namespaces").to_ascii_lowercase(), id_part(resource, "topics").to_ascii_lowercase());
                let p = &mut resource["properties"];
                let mode = p["deliveryConfiguration"]["deliveryMode"].as_str().unwrap_or("Queue").to_string();
                if !mode.eq_ignore_ascii_case("Queue") {
                    return Err(ArmError::bad_request("BadRequest", format!("Delivery mode '{mode}' is not supported by the emulator; use Queue (pull delivery).")));
                }
                if !p["deliveryConfiguration"].is_object() {
                    p["deliveryConfiguration"] = json!({});
                }
                p["deliveryConfiguration"]["deliveryMode"] = json!("Queue");
                if !p["deliveryConfiguration"]["queue"].is_object() {
                    p["deliveryConfiguration"]["queue"] = json!({});
                }
                defaults(&mut p["deliveryConfiguration"]["queue"], &[("receiveLockDurationInSeconds", json!(60)), ("maxDeliveryCount", json!(10)), ("eventTimeToLive", json!("P7D"))]);
                crate::filter::validate(&p["filtersConfiguration"]).map_err(|e| ArmError::bad_request("BadRequest", e))?;
                defaults(p, &[("eventDeliverySchema", json!("CloudEventSchemaV1_0"))]);
                p["provisioningState"] = json!("Succeeded");
                let props = p.clone();
                let mut st = st.lock();
                let tp = st
                    .namespaces
                    .get_mut(&ns)
                    .and_then(|n| n.topics.get_mut(&topic))
                    .ok_or_else(|| ArmError::not_found("ParentResourceNotFound", "The namespace topic does not exist."))?;
                let entry = tp.subs.entry(name.to_ascii_lowercase()).or_insert_with(|| NsSubscription { name: name.clone(), ..Default::default() });
                entry.props = props;
                Ok(())
            }
            t if PUSH_SUBS.contains(&t) => {
                let scope = scope_of(&id);
                let topic_schema = {
                    let st = st.lock();
                    st.topics.values().find(|tp| scope == tp.id.to_ascii_lowercase() || scope.starts_with(&format!("{}/topics/", tp.id.to_ascii_lowercase()))).map(|tp| tp.schema)
                };
                let p = &mut resource["properties"];
                if p["destination"].is_null() && p["deliveryWithResourceIdentity"].is_null() {
                    return Err(ArmError::bad_request("BadRequest", "An event subscription needs a destination."));
                }
                let dest = crate::deliver::destination(p).clone();
                let kind = dest["endpointType"].as_str().unwrap_or("").to_string();
                if !SUPPORTED_DESTINATIONS.iter().any(|d| d.eq_ignore_ascii_case(&kind)) {
                    return Err(ArmError::bad_request("BadRequest", format!("The '{kind}' destination is not supported by the emulator; use WebHook, StorageQueue, ServiceBusQueue or ServiceBusTopic.")));
                }
                if !p["filter"].is_object() {
                    p["filter"] = json!({});
                }
                crate::filter::validate(&p["filter"]).map_err(|e| ArmError::bad_request("BadRequest", e))?;
                defaults(&mut p["filter"], &[("subjectBeginsWith", json!("")), ("subjectEndsWith", json!("")), ("isSubjectCaseSensitive", json!(false))]);
                let schema = p["eventDeliverySchema"].as_str().map(Schema::parse).unwrap_or_else(|| topic_schema.map(|s| if s == Schema::Custom { Schema::EventGrid } else { s }).unwrap_or(Schema::EventGrid));
                p["eventDeliverySchema"] = json!(schema.as_str());
                defaults(p, &[("retryPolicy", json!({ "maxDeliveryAttempts": 30, "eventTimeToLiveInMinutes": 1440 })), ("labels", json!([]))]);
                let retry = &p["retryPolicy"];
                if retry["maxDeliveryAttempts"].as_i64().is_some_and(|n| !(1..=30).contains(&n)) || retry["eventTimeToLiveInMinutes"].as_i64().is_some_and(|n| !(1..=1440).contains(&n)) {
                    return Err(ArmError::bad_request("BadRequest", "maxDeliveryAttempts must be 1-30 and eventTimeToLiveInMinutes 1-1440."));
                }
                // Webhooks: handshake, then keep the URL out of reads.
                let previous_url = existing.and_then(|_| st.lock().subs.get(&id.to_ascii_lowercase()).and_then(|s| s.endpoint_url.clone()));
                let mut endpoint_url = None;
                if kind.eq_ignore_ascii_case("WebHook") {
                    let url = dest["properties"]["endpointUrl"].as_str().map(str::to_string).or(previous_url).ok_or_else(|| ArmError::bad_request("BadRequest", "A WebHook destination needs an endpointUrl."))?;
                    if existing.is_none() || dest["properties"]["endpointUrl"].is_string() {
                        validate_webhook(&url, schema).map_err(|e| ArmError::bad_request("Url validation", e))?;
                    }
                    let base = url.split('?').next().unwrap_or(&url).to_string();
                    let dp = if p["destination"].is_object() { &mut p["destination"]["properties"] } else { &mut p["deliveryWithResourceIdentity"]["destination"]["properties"] };
                    if let Some(o) = dp.as_object_mut() {
                        o.remove("endpointUrl");
                    }
                    dp["endpointBaseUrl"] = json!(base);
                    defaults(dp, &[("maxEventsPerBatch", json!(1)), ("preferredBatchSizeInKilobytes", json!(64))]);
                    endpoint_url = Some(url);
                }
                p["topic"] = json!(id[..scope.len().min(id.len())].to_string());
                p["provisioningState"] = json!("Succeeded");
                let props = p.clone();
                st.lock().subs.insert(id.to_ascii_lowercase(), Subscription { name, id: id.clone(), scope, props, endpoint_url });
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, t: &str, resource: &Value) -> Result<(), ArmError> {
        let name = leaf(resource);
        let id = resource["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let st = ctx.engine.state::<EgState>();
        let mut st = st.lock();
        match t {
            TOPICS | DOMAINS | NAMESPACES => {
                emulator_server::router::keys(ctx.engine).lock().remove_resource(KeyKind::EventGrid, &name);
                st.topics.remove(&name.to_ascii_lowercase());
                st.namespaces.remove(&name.to_ascii_lowercase());
                st.subs.retain(|_, s| !s.scope.starts_with(&id));
            }
            DOMAIN_TOPICS => st.subs.retain(|_, s| !s.scope.starts_with(&id)),
            SYSTEM_TOPICS => {
                st.system_topics.remove(&id);
                st.subs.retain(|_, s| !s.scope.starts_with(&id));
            }
            NS_TOPICS => {
                if let Some(n) = st.namespaces.get_mut(&id_part(resource, "namespaces").to_ascii_lowercase()) {
                    n.topics.remove(&name.to_ascii_lowercase());
                }
            }
            NS_SUBS => {
                if let Some(tp) = st.namespaces.get_mut(&id_part(resource, "namespaces").to_ascii_lowercase()).and_then(|n| n.topics.get_mut(&id_part(resource, "topics").to_ascii_lowercase())) {
                    tp.subs.remove(&name.to_ascii_lowercase());
                }
            }
            t if PUSH_SUBS.contains(&t) => {
                st.subs.remove(&id);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_action(&self, ctx: &ArmContext<'_>, t: &str, action: &str, resource: &Value, body: &Value) -> Option<Result<Value, ArmError>> {
        let name = leaf(resource);
        match (t, action.to_ascii_lowercase().as_str()) {
            (TOPICS | DOMAINS | NAMESPACES, "listkeys") => Some(Ok(keys_json(ctx, &name))),
            (TOPICS | DOMAINS | NAMESPACES, "regeneratekey") => {
                let key = body["keyName"].as_str().unwrap_or("");
                if key != "key1" && key != "key2" {
                    return Some(Err(ArmError::bad_request("BadRequest", "keyName must be key1 or key2.")));
                }
                emulator_server::router::keys(ctx.engine).lock().register(KeyKind::EventGrid, &name, KeyEntry { name: key.into(), value: mint_key(), read_only: false, rights: vec![], scope: None });
                Some(Ok(keys_json(ctx, &name)))
            }
            (t, "getfullurl") if PUSH_SUBS.contains(&t) => {
                let id = resource["id"].as_str().unwrap_or("").to_ascii_lowercase();
                let url = ctx.engine.state::<EgState>().lock().subs.get(&id).and_then(|s| s.endpoint_url.clone());
                Some(match url {
                    Some(u) => Ok(json!({ "endpointUrl": u })),
                    None => Err(ArmError::bad_request("BadRequest", "The event subscription does not deliver to a webhook.")),
                })
            }
            (t, "getdeliveryattributes") if PUSH_SUBS.contains(&t) => {
                let attrs = crate::deliver::destination(&resource["properties"])["properties"]["deliveryAttributeMappings"].clone();
                Some(Ok(json!({ "value": if attrs.is_array() { attrs } else { json!([]) } })))
            }
            _ => None,
        }
    }
}
