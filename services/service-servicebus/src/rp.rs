// SPDX-License-Identifier: CC0-1.0

//! The `Microsoft.ServiceBus` resource-provider hook.
//!
//! * Namespaces get a `serviceBusEndpoint` and a `RootManageSharedAccessKey`
//!   whose keys the data plane accepts; names are global.
//! * Queues, topics, subscriptions and rules created through ARM exist in the
//!   data plane (their settings map to the entity's), and report live counts.
//! * Authorization rules on the namespace, a queue or a topic: `listKeys`
//!   (keys and connection strings) and `regenerateKeys`; entity-level rules
//!   only grant access to their entity.
//! * `checkNameAvailability`.

use crate::filter::{Correlation, Filter, Rule};
use crate::store::{now, Desc, Entity, Kind, SbState, Topic};
use amqp::Value as AValue;
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::keys::{mint_key, KeyEntry, KeyKind};
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const NAMESPACES: &str = "microsoft.servicebus/namespaces";
const NS_RULES: &str = "microsoft.servicebus/namespaces/authorizationrules";
const QUEUES: &str = "microsoft.servicebus/namespaces/queues";
const QUEUE_RULES: &str = "microsoft.servicebus/namespaces/queues/authorizationrules";
const TOPICS: &str = "microsoft.servicebus/namespaces/topics";
const TOPIC_RULES: &str = "microsoft.servicebus/namespaces/topics/authorizationrules";
const SUBS: &str = "microsoft.servicebus/namespaces/topics/subscriptions";
const SUB_RULES: &str = "microsoft.servicebus/namespaces/topics/subscriptions/rules";
const ROOT_RULE: &str = "RootManageSharedAccessKey";

pub fn register(engine: &Arc<InMemoryEngine>) {
    register_hook(engine, Arc::new(SbHook));
}

/// Primary and secondary keys of each authorization rule: (namespace, scope, rule).
#[derive(Default)]
struct RuleKeys(HashMap<(String, String, String), (String, String)>);

struct SbHook;

fn id_part(resource: &Value, key: &str) -> String {
    let id = resource["id"].as_str().unwrap_or("");
    let parts: Vec<&str> = id.split('/').collect();
    // The last match: `subscriptions` is also the ARM subscription segment.
    parts.iter().rposition(|p| p.eq_ignore_ascii_case(key)).and_then(|i| parts.get(i + 1)).unwrap_or(&"").to_string()
}

fn leaf(resource: &Value) -> String {
    resource["name"].as_str().unwrap_or("").rsplit('/').next().unwrap_or("").to_string()
}

fn valid_namespace(name: &str) -> bool {
    (6..=50).contains(&name.len())
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.ends_with('-')
        && !name.ends_with("-sb")
        && !name.ends_with("-mgmt")
}

/// The scope a rule's keys are limited to: `None` for the namespace, or the entity.
fn scope_of(resource_type: &str, resource: &Value) -> Option<String> {
    match resource_type {
        QUEUE_RULES => Some(id_part(resource, "queues")),
        TOPIC_RULES => Some(id_part(resource, "topics")),
        _ => None,
    }
}

fn set_rule_keys(ctx: &ArmContext<'_>, ns: &str, scope: Option<&str>, rule: &str, rights: Vec<String>, keys: (String, String)) {
    let dir = emulator_server::router::keys(ctx.engine);
    let mut dir = dir.lock();
    dir.remove_key(KeyKind::ServiceBus, ns, rule, scope);
    for v in [&keys.0, &keys.1] {
        dir.add(KeyKind::ServiceBus, ns, KeyEntry { name: rule.into(), value: v.clone(), read_only: false, rights: rights.clone(), scope: scope.map(str::to_string) });
    }
    ctx.engine.state::<RuleKeys>().lock().0.insert((ns.to_ascii_lowercase(), scope.unwrap_or("").to_ascii_lowercase(), rule.to_string()), keys);
}

fn rule_keys(ctx: &ArmContext<'_>, ns: &str, scope: Option<&str>, rule: &str) -> Option<(String, String)> {
    ctx.engine.state::<RuleKeys>().lock().0.get(&(ns.to_ascii_lowercase(), scope.unwrap_or("").to_ascii_lowercase(), rule.to_string())).cloned()
}

fn rights_of(resource: &Value) -> Vec<String> {
    resource["properties"]["rights"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// ARM `camelCase` settings → the entity's settings.
fn settings_from(props: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(m) = props.as_object() {
        for (k, v) in m {
            let mut name = k.clone();
            if let Some(f) = name.get_mut(0..1) {
                f.make_ascii_uppercase();
            }
            let text = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                _ => continue,
            };
            out.insert(name, text);
        }
    }
    out
}

/// The entity's settings → ARM properties (booleans and numbers typed).
fn settings_to(desc: &Desc, props: &mut Value) {
    for (k, v) in &desc.0 {
        let mut name = k.clone();
        if let Some(f) = name.get_mut(0..1) {
            f.make_ascii_lowercase();
        }
        if matches!(name.as_str(), "isAnonymousAccessible" | "supportOrdering" | "filteringMessagesBeforePublishing" | "enableSubscriptionPartitioning") && props.get(&name).is_none() {
            continue;
        }
        let value = if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
            json!(v.eq_ignore_ascii_case("true"))
        } else if let Ok(n) = v.parse::<i64>() {
            json!(n)
        } else if v.is_empty() {
            continue;
        } else {
            json!(v)
        };
        props[name] = value;
    }
}

fn counts(e: &Entity, props: &mut Value) {
    props["messageCount"] = json!(e.store.active.len() + e.store.dlq.len());
    props["sizeInBytes"] = json!(e.store.size_bytes());
    props["countDetails"] = json!({
        "activeMessageCount": e.store.active_count(),
        "deadLetterMessageCount": e.store.dlq.len(),
        "scheduledMessageCount": e.store.scheduled_count(),
        "transferMessageCount": 0,
        "transferDeadLetterMessageCount": 0,
    });
    props["createdAt"] = json!(crate::atom::time(e.created));
    props["updatedAt"] = json!(crate::atom::time(e.updated));
    props["accessedAt"] = json!(crate::atom::time(e.accessed));
}

fn rule_from_arm(name: &str, props: &Value) -> Result<Rule, ArmError> {
    let ft = props["filterType"].as_str().unwrap_or("SqlFilter");
    let filter = if ft.eq_ignore_ascii_case("CorrelationFilter") {
        let c = &props["correlationFilter"];
        let s = |k: &str| c[k].as_str().map(str::to_string);
        Filter::Correlation(Correlation {
            correlation_id: s("correlationId"),
            message_id: s("messageId"),
            to: s("to"),
            reply_to: s("replyTo"),
            subject: s("label"),
            session_id: s("sessionId"),
            reply_to_session_id: s("replyToSessionId"),
            content_type: s("contentType"),
            properties: c["properties"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().map(|s| AValue::String(s.into())).or_else(|| v.as_i64().map(AValue::Long)).or_else(|| v.as_bool().map(AValue::Bool)).unwrap_or(AValue::Null))).collect())
                .unwrap_or_default(),
        })
    } else {
        match props["sqlFilter"]["sqlExpression"].as_str() {
            None | Some("1=1") => Filter::True,
            Some(e) => Filter::Sql(e.to_string()),
        }
    };
    let action = props["action"]["sqlExpression"].as_str().map(str::to_string).filter(|s| !s.is_empty());
    let rule = Rule { name: name.to_string(), filter, action, created: now() };
    rule.validate().map_err(|e| ArmError::bad_request("BadRequest", e))?;
    Ok(rule)
}

fn err(e: crate::store::SbError) -> ArmError {
    ArmError::bad_request("BadRequest", e.message)
}

impl ResourceProviderHook for SbHook {
    fn handles(&self, t: &str) -> bool {
        matches!(t, NAMESPACES | NS_RULES | QUEUES | QUEUE_RULES | TOPICS | TOPIC_RULES | SUBS | SUB_RULES)
    }

    fn on_put(&self, ctx: &ArmContext<'_>, t: &str, resource: &mut Value, existing: Option<&Value>) -> Result<(), ArmError> {
        let name = leaf(resource);
        if !resource["properties"].is_object() {
            resource["properties"] = json!({});
        }
        let st = ctx.engine.state::<SbState>();
        match t {
            NAMESPACES => {
                if !valid_namespace(&name) {
                    return Err(ArmError::bad_request("InvalidResourceName", format!("The namespace name '{name}' is invalid: 6-50 letters, digits and hyphens, starting with a letter.")));
                }
                if existing.is_none() {
                    if emulator_server::router::keys(ctx.engine).lock().has_resource(KeyKind::ServiceBus, &name) {
                        return Err(ArmError::conflict("Conflict", format!("The namespace '{name}' already exists.")));
                    }
                    set_rule_keys(ctx, &name, None, ROOT_RULE, vec!["Listen".into(), "Manage".into(), "Send".into()], (mint_key(), mint_key()));
                }
                st.lock().ns(&name);
                let t = crate::atom::time(now());
                let p = &mut resource["properties"];
                p["serviceBusEndpoint"] = json!(format!("https://{name}.servicebus.windows.net:443/"));
                p["provisioningState"] = json!("Succeeded");
                p["status"] = json!("Active");
                p["metricId"] = json!(format!("{}:{name}", emulator_server::EMULATOR_SUBSCRIPTION_ID));
                if existing.is_none() {
                    p["createdAt"] = json!(t);
                }
                p["updatedAt"] = json!(t);
                for (k, v) in [("disableLocalAuth", json!(false)), ("zoneRedundant", json!(false)), ("minimumTlsVersion", json!("1.2")), ("publicNetworkAccess", json!("Enabled"))] {
                    if p.get(k).is_none_or(Value::is_null) {
                        p[k] = v;
                    }
                }
                if resource.get("sku").is_none_or(Value::is_null) {
                    resource["sku"] = json!({ "name": "Standard", "tier": "Standard" });
                }
                Ok(())
            }
            NS_RULES | QUEUE_RULES | TOPIC_RULES => {
                let ns = id_part(resource, "namespaces");
                let rights = rights_of(resource);
                if rights.is_empty() || rights.iter().any(|r| !["Listen", "Send", "Manage"].contains(&r.as_str())) {
                    return Err(ArmError::bad_request("BadRequest", "Rights must be a non-empty list of Listen, Send and Manage."));
                }
                if rights.iter().any(|r| r == "Manage") && !(rights.contains(&"Listen".to_string()) && rights.contains(&"Send".to_string())) {
                    return Err(ArmError::bad_request("BadRequest", "Manage rights require Listen and Send."));
                }
                let scope = scope_of(t, resource);
                let keys = rule_keys(ctx, &ns, scope.as_deref(), &name).unwrap_or_else(|| (mint_key(), mint_key()));
                set_rule_keys(ctx, &ns, scope.as_deref(), &name, rights, keys);
                Ok(())
            }
            QUEUES | TOPICS => {
                let ns_name = id_part(resource, "namespaces");
                let kind = if t == QUEUES { Kind::Queue } else { Kind::Topic };
                let incoming = settings_from(&resource["properties"]);
                let mut st = st.lock();
                let ns = st.ns(&ns_name);
                let k = name.to_ascii_lowercase();
                let other_kind_exists = if kind == Kind::Queue { ns.topics.contains_key(&k) } else { ns.queues.contains_key(&k) };
                if other_kind_exists {
                    return Err(ArmError::conflict("Conflict", format!("An entity named '{name}' already exists in namespace '{ns_name}'.")));
                }
                let e = if kind == Kind::Queue {
                    ns.queues.entry(k.clone()).or_insert_with(|| Entity::new(&name, Kind::Queue))
                } else {
                    &mut ns.topics.entry(k.clone()).or_insert_with(|| Topic { entity: Entity::new(&name, Kind::Topic), subs: BTreeMap::new() }).entity
                };
                let creating = existing.is_none();
                e.desc.merge(kind, &incoming, creating).map_err(err)?;
                e.updated = now();
                settings_to(&e.desc, &mut resource["properties"]);
                counts(e, &mut resource["properties"]);
                if kind == Kind::Topic {
                    resource["properties"]["subscriptionCount"] = json!(ns.topics[&k].subs.len());
                }
                Ok(())
            }
            SUBS => {
                let ns_name = id_part(resource, "namespaces");
                let topic = id_part(resource, "topics");
                let incoming = settings_from(&resource["properties"]);
                let mut st = st.lock();
                let t = st.ns(&ns_name).topics.get_mut(&topic.to_ascii_lowercase()).ok_or_else(|| ArmError::not_found("ParentResourceNotFound", format!("The topic '{topic}' was not found.")))?;
                let e = t.subs.entry(name.to_ascii_lowercase()).or_insert_with(|| Entity::new(&name, Kind::Subscription));
                e.desc.merge(Kind::Subscription, &incoming, existing.is_none()).map_err(err)?;
                e.updated = now();
                settings_to(&e.desc, &mut resource["properties"]);
                counts(e, &mut resource["properties"]);
                Ok(())
            }
            SUB_RULES => {
                let rule = rule_from_arm(&name, &resource["properties"])?;
                let ns_name = id_part(resource, "namespaces");
                let (topic, sub) = (id_part(resource, "topics"), id_part(resource, "subscriptions"));
                let mut st = st.lock();
                let s = st
                    .ns(&ns_name)
                    .topics
                    .get_mut(&topic.to_ascii_lowercase())
                    .and_then(|t| t.subs.get_mut(&sub.to_ascii_lowercase()))
                    .ok_or_else(|| ArmError::not_found("ParentResourceNotFound", format!("The subscription '{topic}/{sub}' was not found.")))?;
                s.rules.retain(|r| !r.name.eq_ignore_ascii_case(&name));
                s.rules.push(rule);
                let p = &mut resource["properties"];
                if p.get("filterType").is_none_or(Value::is_null) {
                    p["filterType"] = json!("SqlFilter");
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn default_children(&self, _ctx: &ArmContext<'_>, t: &str, resource: &Value) -> Vec<Value> {
        if t != NAMESPACES {
            return vec![];
        }
        let id = resource["id"].as_str().unwrap_or("");
        vec![json!({
            "id": format!("{id}/authorizationRules/{ROOT_RULE}"),
            "name": ROOT_RULE,
            "type": "Microsoft.ServiceBus/namespaces/authorizationRules",
            "location": resource["location"].clone(),
            "properties": { "rights": ["Listen", "Manage", "Send"] },
        })]
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, t: &str, resource: &Value) -> Result<(), ArmError> {
        let name = leaf(resource);
        let ns_name = id_part(resource, "namespaces");
        let st = ctx.engine.state::<SbState>();
        let mut st = st.lock();
        match t {
            NAMESPACES => {
                emulator_server::router::keys(ctx.engine).lock().remove_resource(KeyKind::ServiceBus, &name);
                st.namespaces.remove(&name.to_ascii_lowercase());
                ctx.engine.state::<RuleKeys>().lock().0.retain(|(ns, _, _), _| !ns.eq_ignore_ascii_case(&name));
            }
            NS_RULES | QUEUE_RULES | TOPIC_RULES => {
                let scope = scope_of(t, resource);
                emulator_server::router::keys(ctx.engine).lock().remove_key(KeyKind::ServiceBus, &ns_name, &name, scope.as_deref());
                ctx.engine.state::<RuleKeys>().lock().0.remove(&(ns_name.to_ascii_lowercase(), scope.unwrap_or_default().to_ascii_lowercase(), name));
            }
            QUEUES => {
                st.ns(&ns_name).queues.remove(&name.to_ascii_lowercase());
            }
            TOPICS => {
                st.ns(&ns_name).topics.remove(&name.to_ascii_lowercase());
            }
            SUBS => {
                if let Some(t) = st.ns(&ns_name).topics.get_mut(&id_part(resource, "topics").to_ascii_lowercase()) {
                    t.subs.remove(&name.to_ascii_lowercase());
                }
            }
            SUB_RULES => {
                if let Some(s) = st.ns(&ns_name).topics.get_mut(&id_part(resource, "topics").to_ascii_lowercase()).and_then(|t| t.subs.get_mut(&id_part(resource, "subscriptions").to_ascii_lowercase())) {
                    s.rules.retain(|r| !r.name.eq_ignore_ascii_case(&name));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_get(&self, ctx: &ArmContext<'_>, t: &str, resource: &mut Value) {
        let name = leaf(resource).to_ascii_lowercase();
        let ns_name = id_part(resource, "namespaces");
        let st = ctx.engine.state::<SbState>();
        let mut st = st.lock();
        let ns = st.ns(&ns_name);
        ns.maintain();
        match t {
            QUEUES => {
                if let Some(e) = ns.queues.get(&name) {
                    counts(e, &mut resource["properties"]);
                }
            }
            TOPICS => {
                if let Some(tp) = ns.topics.get(&name) {
                    counts(&tp.entity, &mut resource["properties"]);
                    resource["properties"]["subscriptionCount"] = json!(tp.subs.len());
                }
            }
            SUBS => {
                if let Some(e) = ns.topics.get(&id_part(resource, "topics").to_ascii_lowercase()).and_then(|tp| tp.subs.get(&name)) {
                    counts(e, &mut resource["properties"]);
                }
            }
            _ => {}
        }
    }

    fn on_action(&self, ctx: &ArmContext<'_>, t: &str, action: &str, resource: &Value, body: &Value) -> Option<Result<Value, ArmError>> {
        if !matches!(t, NS_RULES | QUEUE_RULES | TOPIC_RULES) {
            return None;
        }
        let ns = id_part(resource, "namespaces");
        let rule = leaf(resource);
        let scope = scope_of(t, resource);
        let rights = rights_of(resource);
        let (mut primary, mut secondary) = rule_keys(ctx, &ns, scope.as_deref(), &rule).unwrap_or_else(|| (mint_key(), mint_key()));
        match action.to_ascii_lowercase().as_str() {
            "listkeys" => {}
            "regeneratekeys" => {
                let which = body["keyType"].as_str().unwrap_or("");
                let new = body["key"].as_str().map(str::to_string).unwrap_or_else(mint_key);
                match which.to_ascii_lowercase().as_str() {
                    "primarykey" => primary = new,
                    "secondarykey" => secondary = new,
                    _ => return Some(Err(ArmError::bad_request("BadRequest", "keyType must be PrimaryKey or SecondaryKey."))),
                }
                set_rule_keys(ctx, &ns, scope.as_deref(), &rule, rights, (primary.clone(), secondary.clone()));
            }
            _ => return None,
        }
        let entity = scope.as_ref().map(|s| format!("EntityPath={s};")).unwrap_or_default();
        let cs = |k: &str| format!("Endpoint=sb://{ns}.servicebus.windows.net/;SharedAccessKeyName={rule};SharedAccessKey={k};{entity}").trim_end_matches(';').to_string();
        Some(Ok(json!({
            "primaryConnectionString": cs(&primary),
            "secondaryConnectionString": cs(&secondary),
            "primaryKey": primary,
            "secondaryKey": secondary,
            "keyName": rule,
        })))
    }

    fn provider_action(&self, ctx: &ArmContext<'_>, namespace: &str, action: &str, body: &Value) -> Option<Result<Value, ArmError>> {
        if namespace != "microsoft.servicebus" || !action.eq_ignore_ascii_case("checkNameAvailability") {
            return None;
        }
        let name = body["name"].as_str().unwrap_or("");
        if !valid_namespace(name) {
            return Some(Ok(json!({ "nameAvailable": false, "reason": "InvalidName", "message": "The specified name is not valid." })));
        }
        let taken = emulator_server::router::keys(ctx.engine).lock().has_resource(KeyKind::ServiceBus, name);
        Some(Ok(if taken {
            json!({ "nameAvailable": false, "reason": "NameInUse", "message": "The specified name is already in use." })
        } else {
            json!({ "nameAvailable": true, "reason": "None", "message": "" })
        }))
    }
}
