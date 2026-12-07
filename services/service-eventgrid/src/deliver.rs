// SPDX-License-Identifier: CC0-1.0

//! Push delivery: webhooks, Storage queues, Service Bus queues and topics, with
//! Event Grid's retry schedule, event time-to-live, and dead-lettering to a blob
//! container.
//!
//! Deliveries to emulated Azure services go through the emulator's own router,
//! authenticated as the emulator's managed identity. Webhooks on other hosts are
//! called over the network; plain `http://` and self-signed certificates are
//! accepted, unlike in Azure, so local test servers work.

use crate::model::Schema;
use crate::state::{EgState, Outcome, Subscription};
use base64::Engine as _;
use bytes::Bytes;
use engine::InMemoryEngine;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Event Grid's schedule between attempts; every 12 hours after the last entry.
const SCHEDULE_SECS: &[u64] = &[10, 30, 60, 300, 600, 1800, 3600, 10_800, 21_600];

/// `EMULATOR_EVENTGRID_RETRY_SECONDS` replaces the schedule with a fixed delay
/// (handy in tests).
fn delay(attempt: u32) -> Duration {
    if let Some(s) = std::env::var("EMULATOR_EVENTGRID_RETRY_SECONDS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_secs(s);
    }
    Duration::from_secs(*SCHEDULE_SECS.get(attempt.saturating_sub(1) as usize).unwrap_or(&43_200))
}

/// A batch of events (already in the subscription's delivery schema) for one subscription.
#[derive(Debug, Clone)]
pub struct Job {
    pub sub: Subscription,
    /// The name of the publishing topic, for dead-letter paths.
    pub topic_name: String,
    pub schema: Schema,
    pub events: Vec<Value>,
    pub published: chrono::DateTime<chrono::Utc>,
}

/// A failed attempt; the string is the `lastDeliveryOutcome` (`BadRequest`, `NotFound`, ...).
enum Failure {
    /// Retry later.
    Retry(String, Option<u16>),
    /// Dead-letter now (client errors Event Grid does not retry, an unusable destination).
    Final(String, Option<u16>),
}

/// Event Grid's name for an HTTP outcome.
fn outcome_name(status: u16) -> &'static str {
    match status {
        400 => "BadRequest",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "NotFound",
        408 => "TimedOut",
        413 => "PayloadTooLarge",
        503 => "Busy",
        _ => "GenericError",
    }
}

pub fn spawn(engine: Arc<InMemoryEngine>, job: Job) {
    tokio::spawn(run(engine, job));
}

async fn run(engine: Arc<InMemoryEngine>, job: Job) {
    let retry = &job.sub.props["retryPolicy"];
    let max_attempts = retry["maxDeliveryAttempts"].as_u64().unwrap_or(30).clamp(1, 30) as u32;
    let ttl_minutes = retry["eventTimeToLiveInMinutes"].as_i64().unwrap_or(1440).clamp(1, 1440);
    let deadline = job.published + chrono::Duration::minutes(ttl_minutes);
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let reason = match attempt(&engine, &job, attempts).await {
            Ok(()) => {
                finish(&engine, &job, attempts, "Delivered".into());
                return;
            }
            Err(Failure::Final(outcome, s)) => ("UndeliverableDueToClientError", outcome, s),
            Err(Failure::Retry(outcome, s)) => {
                if attempts < max_attempts && chrono::Utc::now() + chrono::Duration::from_std(delay(attempts)).unwrap_or_default() < deadline {
                    tracing::info!(subscription = %job.sub.name, attempts, outcome = %outcome, "Event Grid delivery failed; retrying");
                    tokio::time::sleep(delay(attempts)).await;
                    continue;
                }
                (if attempts >= max_attempts { "MaxDeliveryAttemptsExceeded" } else { "TimeToLiveExceeded" }, outcome, s)
            }
        };
        let (reason, outcome, status) = reason;
        tracing::warn!(subscription = %job.sub.name, attempts, reason, outcome = %outcome, "Event Grid delivery failed; dead-lettering");
        dead_letter(&engine, &job, attempts, reason, &outcome, status).await;
        finish(&engine, &job, attempts, format!("{reason}: {outcome}"));
        return;
    }
}

fn finish(engine: &InMemoryEngine, job: &Job, attempts: u32, result: String) {
    let ids = job.events.iter().map(|e| e["id"].as_str().unwrap_or("").to_string()).collect();
    engine.state::<EgState>().lock().record(Outcome { subscription: job.sub.id.clone(), event_ids: ids, attempts, result });
}

/// The destination object, wherever the subscription keeps it.
pub fn destination(props: &Value) -> &Value {
    if props["destination"].is_object() {
        &props["destination"]
    } else {
        &props["deliveryWithResourceIdentity"]["destination"]
    }
}

fn dead_letter_destination(props: &Value) -> &Value {
    if props["deadLetterDestination"].is_object() {
        &props["deadLetterDestination"]
    } else {
        &props["deadLetterWithResourceIdentity"]["deadLetterDestination"]
    }
}

/// `.../providers/{ns}/{type}/{name}/...` → the segment after `key`.
fn id_part(id: &str, key: &str) -> Option<String> {
    let parts: Vec<&str> = id.split('/').collect();
    parts.iter().rposition(|p| p.eq_ignore_ascii_case(key)).and_then(|i| parts.get(i + 1)).map(|s| s.to_string())
}

/// Webhooks are not retried on 400, 401, 403 and 413; Azure destinations on 400, 403 and 413.
fn status_failure(status: u16, webhook: bool) -> Failure {
    let outcome = outcome_name(status).to_string();
    if matches!(status, 400 | 403 | 413) || (webhook && status == 401) {
        Failure::Final(outcome, Some(status))
    } else {
        Failure::Retry(outcome, Some(status))
    }
}

async fn internal(engine: &InMemoryEngine, method: http::Method, url: &str, headers: &[(&str, &str)], body: Vec<u8>, audience: Option<&str>) -> Result<u16, String> {
    emulator_server::internal::call(engine, method, url, headers, Bytes::from(body), audience).await.map(|r| r.status().as_u16())
}

fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder().danger_accept_invalid_certs(true).timeout(Duration::from_secs(30)).no_proxy().build().expect("HTTP client")
    })
}

/// POST to a webhook; emulated Azure hosts are served in-process.
pub async fn post_webhook(engine: &InMemoryEngine, url: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Result<(u16, Vec<u8>), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("'{url}' is not a valid URL: {e}"))?;
    let host = parsed.host_str().unwrap_or("").to_string();
    if emulator_server::routing::is_emulated_host(&host) && !emulator_server::routing::is_bare_host(&host) {
        let r = emulator_server::internal::call(engine, http::Method::POST, url, headers, Bytes::from(body), None).await?;
        return Ok((r.status().as_u16(), r.body().to_vec()));
    }
    let mut req = http_client().post(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.body(body).send().await.map_err(|e| format!("the webhook could not be reached: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
    Ok((status, body))
}

async fn attempt(engine: &InMemoryEngine, job: &Job, attempt_no: u32) -> Result<(), Failure> {
    let dest = destination(&job.sub.props);
    let kind = dest["endpointType"].as_str().unwrap_or("").to_ascii_lowercase();
    let props = &dest["properties"];
    let count = attempt_no.to_string();
    let sub_name = job.sub.name.to_ascii_uppercase();
    match kind.as_str() {
        "webhook" => {
            let url = job.sub.endpoint_url.clone().or_else(|| props["endpointUrl"].as_str().map(str::to_string)).ok_or_else(|| { tracing::warn!("The subscription has no webhook URL."); Failure::Final("NotFound".into(), None) })?;
            let (ct, body) = match job.schema {
                Schema::CloudEvents if job.events.len() == 1 => ("application/cloudevents+json; charset=utf-8", serde_json::to_vec(&job.events[0]).unwrap_or_default()),
                Schema::CloudEvents => ("application/cloudevents-batch+json; charset=utf-8", serde_json::to_vec(&job.events).unwrap_or_default()),
                _ => ("application/json", serde_json::to_vec(&job.events).unwrap_or_default()),
            };
            let headers = [("content-type", ct), ("aeg-event-type", "Notification"), ("aeg-subscription-name", sub_name.as_str()), ("aeg-delivery-count", count.as_str()), ("aeg-metadata-version", "1")];
            match post_webhook(engine, &url, &headers, body).await {
                Ok((s, _)) if (200..300).contains(&s) => Ok(()),
                Ok((s, _)) => Err(status_failure(s, true)),
                Err(e) => {
                    tracing::info!(error = %e, "webhook unreachable");
                    Err(Failure::Retry("SocketError".into(), None))
                }
            }
        }
        "storagequeue" => {
            let rid = props["resourceId"].as_str().unwrap_or("");
            let account = id_part(rid, "storageAccounts").ok_or_else(|| { tracing::warn!("The Storage queue destination has no storage account."); Failure::Final("NotFound".into(), None) })?;
            let queue = props["queueName"].as_str().unwrap_or("");
            let ttl = props["queueMessageTimeToLiveInSeconds"].as_i64();
            let url = match ttl {
                Some(t) => format!("https://{account}.queue.core.windows.net/{queue}/messages?messagettl={t}"),
                None => format!("https://{account}.queue.core.windows.net/{queue}/messages"),
            };
            for e in &job.events {
                let text = base64::engine::general_purpose::STANDARD.encode(e.to_string());
                let body = format!("<QueueMessage><MessageText>{text}</MessageText></QueueMessage>");
                let s = internal(engine, http::Method::POST, &url, &[("content-type", "application/xml"), ("x-ms-version", "2021-08-06")], body.into_bytes(), Some("https://storage.azure.com/"))
                    .await
                    .map_err(|_| Failure::Retry("NotFound".into(), None))?;
                if !(200..300).contains(&s) {
                    return Err(status_failure(s, false));
                }
            }
            Ok(())
        }
        "servicebusqueue" | "servicebustopic" => {
            let rid = props["resourceId"].as_str().unwrap_or("");
            let ns = id_part(rid, "namespaces").ok_or_else(|| { tracing::warn!("The Service Bus destination has no namespace."); Failure::Final("NotFound".into(), None) })?;
            let entity = id_part(rid, if kind == "servicebusqueue" { "queues" } else { "topics" }).ok_or_else(|| { tracing::warn!("The Service Bus destination has no entity."); Failure::Final("NotFound".into(), None) })?;
            let url = format!("https://{ns}.servicebus.windows.net/{entity}/messages");
            for e in &job.events {
                let bp = json!({ "MessageId": e["id"] }).to_string();
                let headers = [
                    ("content-type", "application/json"),
                    ("brokerproperties", bp.as_str()),
                    ("aeg-subscription-name", sub_name.as_str()),
                    ("aeg-delivery-count", count.as_str()),
                    ("aeg-event-type", "Notification"),
                    ("aeg-metadata-version", "1"),
                ];
                let s = internal(engine, http::Method::POST, &url, &headers, e.to_string().into_bytes(), Some("https://servicebus.azure.net")).await.map_err(|_| Failure::Retry("NotFound".into(), None))?;
                if !(200..300).contains(&s) {
                    return Err(status_failure(s, false));
                }
            }
            Ok(())
        }
        other => {
            tracing::warn!("the '{other}' destination is not supported by the emulator");
            Err(Failure::Final("NotFound".into(), None))
        }
    }
}

async fn dead_letter(engine: &InMemoryEngine, job: &Job, attempts: u32, reason: &str, outcome: &str, status: Option<u16>) {
    let dl = dead_letter_destination(&job.sub.props);
    let rid = dl["properties"]["resourceId"].as_str().unwrap_or("");
    let container = dl["properties"]["blobContainerName"].as_str().unwrap_or("");
    let Some(account) = id_part(rid, "storageAccounts").filter(|_| !container.is_empty()) else {
        tracing::warn!(subscription = %job.sub.name, "no dead-letter destination; the events are dropped");
        return;
    };
    let now = chrono::Utc::now();
    let path = format!(
        "{}/{}/{}/{}/{}/{}/{}.json",
        job.topic_name.to_ascii_uppercase(),
        job.sub.name.to_ascii_uppercase(),
        now.format("%Y"),
        now.format("%-m"),
        now.format("%-d"),
        now.format("%-H"),
        uuid::Uuid::new_v4()
    );
    let events: Vec<Value> = job
        .events
        .iter()
        .map(|e| {
            let mut v = e.clone();
            v["deadLetterReason"] = json!(reason);
            v["deliveryAttempts"] = json!(attempts);
            v["lastDeliveryOutcome"] = json!(outcome);
            v["publishTime"] = json!(emulator_server::util::iso8601(job.published));
            v["lastDeliveryAttemptTime"] = json!(emulator_server::util::iso8601(now));
            if let Some(s) = status {
                v["lastHttpStatusCode"] = json!(s);
            }
            v
        })
        .collect();
    let url = format!("https://{account}.blob.core.windows.net/{container}/{path}");
    let body = serde_json::to_vec(&events).unwrap_or_default();
    match internal(engine, http::Method::PUT, &url, &[("x-ms-blob-type", "BlockBlob"), ("content-type", "application/json"), ("x-ms-version", "2021-08-06")], body, Some("https://storage.azure.com/")).await {
        Ok(s) if (200..300).contains(&s) => {}
        Ok(s) => tracing::warn!(status = s, url = %url, "writing the dead-letter blob failed"),
        Err(e) => tracing::warn!(error = %e, "writing the dead-letter blob failed"),
    }
}
