// SPDX-License-Identifier: CC0-1.0

//! Azure Event Grid.
//!
//! * **Topics and domains** (`POST /api/events`): events in the Event Grid
//!   schema, CloudEvents 1.0 (structured, single or batch) or a custom schema
//!   with an input mapping, validated as the service does. Domain events name
//!   their domain topic (`topic` / `source`).
//! * **System topics**: Blob Storage raises `Microsoft.Storage.BlobCreated` and
//!   `BlobDeleted`; subscriptions on a storage account (directly or through a
//!   system topic) receive them.
//! * **Push delivery** ([`deliver`]) to webhooks, Storage queues and Service Bus
//!   queues and topics, after the subscription's filters ([`filter`]), with
//!   retries, event time-to-live and dead-lettering to blobs.
//! * **Namespace topics** (`/topics/{t}:publish`, `.../eventsubscriptions/{s}:receive`,
//!   `:acknowledge`, `:release`, `:reject`, `:renewLock`): pull delivery with locks.
//! * **ARM** ([`rp`]): `Microsoft.EventGrid` topics, domains, system topics,
//!   namespaces and event subscriptions, with keys and the webhook validation
//!   handshake.
//!
//! Endpoints: `https://{topic}.{region}-1.eventgrid.azure.net/api/events` through
//! the proxy mode, or `https://127.0.0.1:9298/eventgrid/{topic}/api/events`.

pub mod deliver;
pub mod filter;
pub mod model;
pub mod outbound;
pub mod rp;
pub mod state;

use async_trait::async_trait;
use emulator_server::auth::AuthRequirement;
use emulator_server::routing::RouteKey;
use emulator_server::{json_response, EmulatedService, Response, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use model::{Event, Schema};
use serde_json::{json, Value};
use state::{EgState, Pending};
use std::sync::Arc;

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        rp::register(&engine);
        emulator_server::internal::register_event_sink(&engine, Arc::new(Sink { engine: engine.clone() }));
        Service { engine }
    }
}

fn error(status: u16, code: &str, message: impl Into<String>) -> Response {
    json_response(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST), &json!({ "error": { "code": code, "message": message.into() } }))
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "eventgrid"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::EventGrid]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let segs = req.segments();
        let s: Vec<&str> = segs.iter().map(String::as_str).collect();
        let name = req.resource();
        match (s.as_slice(), &req.method) {
            (["api", "events"], &Method::POST) => self.publish(&req, &name),
            (["topics", op], &Method::POST) if op.ends_with(":publish") => self.ns_publish(&req, &name, &op[..op.len() - 8]),
            (["topics", topic, "eventsubscriptions", op], &Method::POST) if op.contains(':') => {
                let (sub, action) = op.split_once(':').expect("checked");
                self.ns_action(&req, &name, topic, sub, action).await
            }
            _ => error(404, "NotFound", format!("The requested resource '{} {}' does not exist.", req.method, req.path)),
        }
    }
}

/// Fan events out to the push subscriptions whose scope and filters match.
/// `scopes` are the lowercase ids subscriptions may hang off; `topic_id` is what
/// delivered events name as their topic.
fn fan_out(engine: &Arc<InMemoryEngine>, scopes: &[String], topic_id: &str, topic_name: &str, default_schema: Schema, events: &[Event]) -> usize {
    let subs: Vec<state::Subscription> = engine.state::<EgState>().lock().subs.values().filter(|s| scopes.contains(&s.scope)).cloned().collect();
    let published = chrono::Utc::now();
    let mut jobs = 0;
    for sub in subs {
        let out = sub.props["eventDeliverySchema"].as_str().map(Schema::parse).unwrap_or(default_schema);
        let out = if out == Schema::Custom { Schema::EventGrid } else { out };
        let matched: Vec<Value> = events.iter().filter(|e| filter::matches(&sub.props["filter"], e)).map(|e| model::for_delivery(e, out, topic_id)).collect();
        if matched.is_empty() {
            continue;
        }
        let dest = deliver::destination(&sub.props);
        let batch = if dest["endpointType"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("WebHook")) {
            dest["properties"]["maxEventsPerBatch"].as_u64().unwrap_or(1).clamp(1, 5000) as usize
        } else {
            1
        };
        for chunk in matched.chunks(batch) {
            deliver::spawn(engine.clone(), deliver::Job { sub: sub.clone(), topic_name: topic_name.to_string(), schema: out, events: chunk.to_vec(), published });
            jobs += 1;
        }
    }
    jobs
}

impl Service {
    fn publish(&self, req: &ServiceRequest, name: &str) -> Response {
        let topic = self.engine.state::<EgState>().lock().topics.get(&name.to_ascii_lowercase()).cloned();
        let Some(topic) = topic else {
            return error(404, "NotFound", format!("The topic or domain '{name}' does not exist."));
        };
        let ct = req.h("content-type").unwrap_or("application/json");
        if topic.schema == Schema::CloudEvents && !ct.to_ascii_lowercase().contains("cloudevents") && !ct.to_ascii_lowercase().contains("json") {
            return error(400, "BadRequest", format!("The content type '{ct}' is not supported for CloudEvents."));
        }
        let events = match model::parse(&req.body, ct, topic.schema, topic.mapping.as_ref()) {
            Ok(e) => e,
            Err(model::Rejected(status, code, msg)) => return error(status, code, msg),
        };
        let lower_id = topic.id.to_ascii_lowercase();
        if topic.domain {
            // Each event goes to its domain topic's subscriptions and the domain's.
            for e in &events {
                let Some(dt) = e.domain_topic.clone().filter(|t| !t.is_empty()) else {
                    return error(400, "BadRequest", "Events published to a domain must name a domain topic ('topic' or 'source').");
                };
                let dt_id = format!("{}/topics/{dt}", topic.id);
                let scopes = [lower_id.clone(), dt_id.to_ascii_lowercase()];
                fan_out(&self.engine, &scopes, &dt_id, &dt, topic.schema, std::slice::from_ref(e));
            }
        } else {
            fan_out(&self.engine, &[lower_id], &topic.id, &topic.name, topic.schema, &events);
        }
        emulator_server::empty(StatusCode::OK)
    }

    fn ns_publish(&self, req: &ServiceRequest, ns: &str, topic: &str) -> Response {
        let ct = req.h("content-type").unwrap_or("");
        let events = match model::parse(&req.body, ct, Schema::CloudEvents, None) {
            Ok(e) => e,
            Err(model::Rejected(status, code, msg)) => return error(status, code, msg),
        };
        let st = self.engine.state::<EgState>();
        let mut st = st.lock();
        let Some(t) = st.namespaces.get_mut(&ns.to_ascii_lowercase()).and_then(|n| n.topics.get_mut(&topic.to_ascii_lowercase())) else {
            return error(404, "NotFound", format!("The namespace topic '{ns}/{topic}' does not exist."));
        };
        let now = chrono::Utc::now().timestamp_millis();
        for sub in t.subs.values_mut() {
            let f = &sub.props["filtersConfiguration"];
            for e in events.iter().filter(|e| filter::matches(f, e)) {
                sub.queue.push_back(Pending { event: e.json.clone(), enqueued: now, visible_at: now, delivery_count: 0, lock: None });
            }
        }
        json_response(StatusCode::OK, &json!({}))
    }

    async fn ns_action(&self, req: &ServiceRequest, ns: &str, topic: &str, sub: &str, action: &str) -> Response {
        let key = (ns.to_ascii_lowercase(), topic.to_ascii_lowercase(), sub.to_ascii_lowercase());
        let exists = {
            let st = self.engine.state::<EgState>();
            let st = st.lock();
            st.namespaces.get(&key.0).and_then(|n| n.topics.get(&key.1)).and_then(|t| t.subs.get(&key.2)).is_some()
        };
        if !exists {
            return error(404, "NotFound", format!("The event subscription '{ns}/{topic}/{sub}' does not exist."));
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let tokens: Vec<String> = body["lockTokens"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
        match action.to_ascii_lowercase().as_str() {
            "receive" => {
                let max = req.q("maxEvents").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).clamp(1, 100);
                let wait = req.q("maxWaitTime").and_then(|v| v.parse::<u64>().ok()).unwrap_or(60).clamp(0, 120);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
                loop {
                    let got = self.ns_receive(&key, max).await;
                    if !got.is_empty() || std::time::Instant::now() >= deadline {
                        return json_response(StatusCode::OK, &json!({ "value": got }));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            "acknowledge" | "release" | "reject" | "renewlock" => {
                let delay_ms = req.q("releaseDelayInSeconds").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0).max(0) * 1000;
                let (ok, failed, dead) = self.ns_settle(&key, action, &tokens, delay_ms);
                for (props, events) in dead {
                    ns_dead_letter(&self.engine, ns, topic, sub, &props, events, "Rejected").await;
                }
                let failed: Vec<Value> = failed.into_iter().map(|t| json!({ "lockToken": t, "error": { "code": "TokenLost", "message": "The lock token was not found or has expired." } })).collect();
                json_response(StatusCode::OK, &json!({ "failedLockTokens": failed, "succeededLockTokens": ok }))
            }
            other => error(400, "BadRequest", format!("'{other}' is not an event subscription operation.")),
        }
    }

    /// Lock up to `max` available events; expire locks and dead-letter what ran out of attempts.
    async fn ns_receive(&self, key: &(String, String, String), max: usize) -> Vec<Value> {
        let now = chrono::Utc::now().timestamp_millis();
        let (out, dead, props) = {
            let st = self.engine.state::<EgState>();
            let mut st = st.lock();
            let Some(s) = st.namespaces.get_mut(&key.0).and_then(|n| n.topics.get_mut(&key.1)).and_then(|t| t.subs.get_mut(&key.2)) else { return vec![] };
            let q = &s.props["deliveryConfiguration"]["queue"];
            let lock_ms = q["receiveLockDurationInSeconds"].as_i64().unwrap_or(60).clamp(60, 300) * 1000;
            let max_count = q["maxDeliveryCount"].as_u64().unwrap_or(10).clamp(1, 10) as u32;
            let ttl_ms = q["eventTimeToLive"].as_str().and_then(iso_duration_ms).unwrap_or(7 * 86_400_000);
            for p in s.queue.iter_mut() {
                if p.lock.as_ref().is_some_and(|(_, until)| *until < now) {
                    p.lock = None;
                }
            }
            let mut dead = vec![];
            s.queue.retain(|p| {
                let expired = p.lock.is_none() && (p.delivery_count >= max_count || p.enqueued + ttl_ms < now);
                if expired {
                    dead.push(p.event.clone());
                }
                !expired
            });
            let mut out = vec![];
            for p in s.queue.iter_mut().filter(|p| p.lock.is_none() && p.visible_at <= now).take(max) {
                let token = uuid::Uuid::new_v4().simple().to_string();
                p.delivery_count += 1;
                p.lock = Some((token.clone(), now + lock_ms));
                out.push(json!({ "brokerProperties": { "lockToken": token, "deliveryCount": p.delivery_count }, "event": p.event }));
            }
            (out, dead, s.props.clone())
        };
        if !dead.is_empty() {
            ns_dead_letter(&self.engine, &key.0, &key.1, &key.2, &props, dead, "MaxDeliveryCountExceededOrTimeToLiveExceeded").await;
        }
        out
    }

    /// Apply a lock-token operation; succeeded and failed tokens, and events to dead-letter.
    #[allow(clippy::type_complexity)]
    fn ns_settle(&self, key: &(String, String, String), action: &str, tokens: &[String], delay_ms: i64) -> (Vec<String>, Vec<String>, Vec<(Value, Vec<Value>)>) {
        let now = chrono::Utc::now().timestamp_millis();
        let st = self.engine.state::<EgState>();
        let mut st = st.lock();
        let Some(s) = st.namespaces.get_mut(&key.0).and_then(|n| n.topics.get_mut(&key.1)).and_then(|t| t.subs.get_mut(&key.2)) else {
            return (vec![], tokens.to_vec(), vec![]);
        };
        let lock_ms = s.props["deliveryConfiguration"]["queue"]["receiveLockDurationInSeconds"].as_i64().unwrap_or(60).clamp(60, 300) * 1000;
        let (mut ok, mut failed, mut rejected) = (vec![], vec![], vec![]);
        for t in tokens {
            let pos = s.queue.iter().position(|p| p.lock.as_ref().is_some_and(|(lt, until)| lt == t && *until >= now));
            let Some(i) = pos else {
                failed.push(t.clone());
                continue;
            };
            match action.to_ascii_lowercase().as_str() {
                "acknowledge" => {
                    s.queue.remove(i);
                }
                "reject" => {
                    rejected.push(s.queue.remove(i).expect("found").event);
                }
                "release" => {
                    let p = &mut s.queue[i];
                    p.lock = None;
                    p.visible_at = now + delay_ms;
                }
                _ => {
                    s.queue[i].lock = Some((t.clone(), now + lock_ms));
                }
            }
            ok.push(t.clone());
        }
        let dead = if rejected.is_empty() { vec![] } else { vec![(s.props.clone(), rejected)] };
        (ok, failed, dead)
    }
}

/// `PT1H`, `P7D` → milliseconds.
fn iso_duration_ms(s: &str) -> Option<i64> {
    let rest = s.strip_prefix('P')?;
    let (date, time) = rest.split_once('T').unwrap_or((rest, ""));
    let mut total = 0f64;
    for (part, units) in [(date, [('D', 86_400_000.0), ('W', 604_800_000.0), ('Y', 0.0)]), (time, [('H', 3_600_000.0), ('M', 60_000.0), ('S', 1000.0)])] {
        let mut num = String::new();
        for c in part.chars() {
            if c.is_ascii_digit() || c == '.' {
                num.push(c);
            } else {
                let mult = units.iter().find(|(u, _)| *u == c).map(|(_, m)| *m)?;
                total += num.parse::<f64>().ok()? * mult;
                num.clear();
            }
        }
    }
    Some(total as i64)
}

/// Write rejected or expired namespace events to the subscription's dead-letter blob container.
async fn ns_dead_letter(engine: &Arc<InMemoryEngine>, ns: &str, topic: &str, sub: &str, props: &Value, events: Vec<Value>, reason: &str) {
    let dl = &props["deliveryConfiguration"]["queue"]["deadLetterDestinationWithResourceIdentity"]["deadLetterDestination"];
    let dl = if dl.is_object() { dl } else { &props["deliveryConfiguration"]["queue"]["deadLetterDestination"] };
    let rid = dl["properties"]["resourceId"].as_str().unwrap_or("");
    let container = dl["properties"]["blobContainerName"].as_str().unwrap_or("");
    let account = rid.split('/').collect::<Vec<_>>().iter().rposition(|p| p.eq_ignore_ascii_case("storageAccounts")).and_then(|i| rid.split('/').nth(i + 1)).map(str::to_string);
    let Some(account) = account.filter(|_| !container.is_empty()) else { return };
    let now = chrono::Utc::now();
    let wrapped: Vec<Value> = events.into_iter().map(|e| json!({ "deadLetterReason": reason, "deliveryAttempts": 0, "publishTime": emulator_server::util::iso8601(now), "event": e })).collect();
    let url = format!(
        "https://{account}.blob.core.windows.net/{container}/{ns}/{topic}/{sub}/{}/{}/{}/{}/{}.json",
        now.format("%Y"),
        now.format("%-m"),
        now.format("%-d"),
        now.format("%-H"),
        uuid::Uuid::new_v4()
    );
    let _ = emulator_server::internal::call(
        engine,
        Method::PUT,
        &url,
        &[("x-ms-blob-type", "BlockBlob"), ("content-type", "application/json"), ("x-ms-version", "2021-08-06")],
        bytes::Bytes::from(serde_json::to_vec(&wrapped).unwrap_or_default()),
        Some("https://storage.azure.com/"),
    )
    .await;
}

/// Receives Blob Storage events and delivers them to storage-account subscriptions.
struct Sink {
    engine: Arc<InMemoryEngine>,
}

impl emulator_server::internal::SystemEventSink for Sink {
    fn publish(&self, provider_type: &str, resource: &str, event: Value) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let suffix = format!("/providers/{provider_type}/{}", resource.to_ascii_lowercase());
        let (scopes, source) = {
            let st = self.engine.state::<EgState>();
            let st = st.lock();
            let mut scopes: Vec<String> = vec![];
            let mut source = None;
            for (id, src) in &st.system_topics {
                if src.to_ascii_lowercase().ends_with(&suffix) {
                    scopes.push(id.clone());
                    source = Some(src.clone());
                }
            }
            for s in st.subs.values() {
                if s.scope.ends_with(&suffix) {
                    scopes.push(s.scope.clone());
                    source.get_or_insert_with(|| s.id[..s.scope.len()].to_string());
                }
            }
            (scopes, source)
        };
        let Some(source) = source else { return };
        let e = Event { schema: Schema::EventGrid, json: event, domain_topic: None };
        fan_out(&self.engine, &scopes, &source, resource, Schema::EventGrid, &[e]);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn durations() {
        assert_eq!(super::iso_duration_ms("P7D"), Some(7 * 86_400_000));
        assert_eq!(super::iso_duration_ms("PT1H30M"), Some(5_400_000));
    }
}
