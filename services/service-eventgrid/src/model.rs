// SPDX-License-Identifier: CC0-1.0

//! Events: parsing and validating what publishers send, in the Event Grid
//! schema, CloudEvents 1.0 or a custom schema (with an input mapping), and
//! converting between the delivery schemas.

use serde_json::{json, Map, Value};

pub const MAX_EVENT_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schema {
    EventGrid,
    CloudEvents,
    Custom,
}

impl Schema {
    pub fn parse(s: &str) -> Schema {
        match s.to_ascii_lowercase().as_str() {
            "cloudeventschemav1_0" => Schema::CloudEvents,
            "customeventschema" => Schema::Custom,
            _ => Schema::EventGrid,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Schema::EventGrid => "EventGridSchema",
            Schema::CloudEvents => "CloudEventSchemaV1_0",
            Schema::Custom => "CustomEventSchema",
        }
    }
}

/// A publish rejected: HTTP status, error code, message.
#[derive(Debug, Clone)]
pub struct Rejected(pub u16, pub &'static str, pub String);

fn bad(msg: impl Into<String>) -> Rejected {
    Rejected(400, "BadRequest", msg.into())
}

/// An accepted event, in the schema it was published in.
#[derive(Debug, Clone)]
pub struct Event {
    pub schema: Schema,
    pub json: Value,
    /// For domains: the domain topic it was published to.
    pub domain_topic: Option<String>,
}

impl Event {
    pub fn event_type(&self) -> &str {
        let k = if self.schema == Schema::CloudEvents { "type" } else { "eventType" };
        self.json[k].as_str().unwrap_or("")
    }
    pub fn subject(&self) -> &str {
        self.json["subject"].as_str().unwrap_or("")
    }
    pub fn id(&self) -> &str {
        self.json["id"].as_str().unwrap_or("")
    }
    /// A field by dotted path (`data.order.total`, `subject`), with CloudEvents
    /// and Event Grid names both accepted for the envelope.
    pub fn field(&self, path: &str) -> Option<&Value> {
        let mut parts = path.split('.');
        let first = parts.next()?;
        let alias = match (first.to_ascii_lowercase().as_str(), self.schema) {
            ("eventtype", Schema::CloudEvents) => "type",
            ("type", Schema::EventGrid) => "eventType",
            ("source", Schema::EventGrid) => "topic",
            ("topic", Schema::CloudEvents) => "source",
            _ => first,
        };
        let obj = self.json.as_object()?;
        let mut cur = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(alias)).map(|(_, v)| v)?;
        for p in parts {
            cur = cur.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(p)).map(|(_, v)| v)?;
        }
        Some(cur)
    }
}

fn check_size(v: &Value) -> Result<(), Rejected> {
    let n = v.to_string().len();
    if n > MAX_EVENT_BYTES {
        return Err(Rejected(413, "PayloadTooLarge", format!("The size of the event ({n} bytes) exceeds the maximum allowed size of {MAX_EVENT_BYTES} bytes.")));
    }
    Ok(())
}

fn require_str<'a>(o: &'a Map<String, Value>, k: &str, i: usize) -> Result<&'a str, Rejected> {
    match o.get(k) {
        Some(Value::String(s)) if !s.is_empty() || k == "subject" || k == "dataVersion" => Ok(s),
        Some(Value::String(_)) => Err(bad(format!("Required property '{k}' was not set for event at index {i}."))),
        Some(_) => Err(bad(format!("Property '{k}' of the event at index {i} must be a string."))),
        None => Err(bad(format!("Required property '{k}' was not set for event at index {i}."))),
    }
}

fn valid_time(s: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

/// Parse a publish request body for a topic of `schema`.
pub fn parse(body: &[u8], content_type: &str, schema: Schema, mapping: Option<&Value>) -> Result<Vec<Event>, Rejected> {
    if body.len() > MAX_BATCH_BYTES {
        return Err(Rejected(413, "PayloadTooLarge", format!("The size of the request ({} bytes) exceeds the maximum allowed size of {MAX_BATCH_BYTES} bytes.", body.len())));
    }
    let v: Value = serde_json::from_slice(body).map_err(|e| bad(format!("The request body is not valid JSON: {e}")))?;
    let ct = content_type.to_ascii_lowercase();
    let items = match v {
        Value::Array(a) => a,
        // A single CloudEvent in structured mode.
        Value::Object(_) if schema == Schema::CloudEvents || ct.starts_with("application/cloudevents+json") => vec![v],
        Value::Object(_) if schema == Schema::Custom => vec![v],
        _ => return Err(bad("The request body must be a JSON array of events.")),
    };
    if items.is_empty() {
        return Err(bad("The request contains no events."));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        check_size(&item)?;
        let Value::Object(o) = &item else { return Err(bad(format!("The event at index {i} is not a JSON object."))) };
        match schema {
            Schema::EventGrid => {
                require_str(o, "id", i)?;
                require_str(o, "subject", i)?;
                require_str(o, "eventType", i)?;
                let t = require_str(o, "eventTime", i)?;
                if !valid_time(t) {
                    return Err(bad(format!("Property 'eventTime' of the event at index {i} is not a valid date-time.")));
                }
                if !o.contains_key("data") {
                    return Err(bad(format!("Required property 'data' was not set for event at index {i}.")));
                }
                if !o.contains_key("dataVersion") {
                    return Err(bad(format!("Required property 'dataVersion' was not set for event at index {i}.")));
                }
                let domain_topic = o.get("topic").and_then(Value::as_str).map(str::to_string);
                let mut json = item.clone();
                json["metadataVersion"] = json!("1");
                out.push(Event { schema, json, domain_topic });
            }
            Schema::CloudEvents => {
                require_str(o, "id", i)?;
                require_str(o, "source", i)?;
                require_str(o, "type", i)?;
                if require_str(o, "specversion", i)? != "1.0" {
                    return Err(bad(format!("The event at index {i} has specversion '{}'; only 1.0 is supported.", o["specversion"].as_str().unwrap_or(""))));
                }
                if let Some(t) = o.get("time").and_then(Value::as_str) {
                    if !valid_time(t) {
                        return Err(bad(format!("Property 'time' of the event at index {i} is not a valid date-time.")));
                    }
                }
                let domain_topic = o.get("source").and_then(Value::as_str).map(str::to_string);
                out.push(Event { schema, json: item, domain_topic });
            }
            Schema::Custom => out.push(Event { schema: Schema::EventGrid, json: map_custom(&item, mapping), domain_topic: None }),
        }
    }
    Ok(out)
}

/// A custom-schema event mapped into the Event Grid schema (`inputSchemaMapping`).
fn map_custom(item: &Value, mapping: Option<&Value>) -> Value {
    let props = mapping.map(|m| &m["properties"]).cloned().unwrap_or(Value::Null);
    let pick = |name: &str, default: Option<&str>| -> Value {
        let spec = &props[name];
        if let Some(src) = spec["sourceField"].as_str() {
            if let Some(v) = item.get(src) {
                return v.clone();
            }
        }
        if let Some(d) = spec["defaultValue"].as_str() {
            return json!(d);
        }
        default.map(|d| json!(d)).unwrap_or(Value::Null)
    };
    let now = emulator_server::util::iso8601(chrono::Utc::now());
    let id = pick("id", None);
    let id = if id.is_null() { json!(uuid::Uuid::new_v4().to_string()) } else { id };
    let time = pick("eventTime", None);
    let time = if time.is_null() { json!(now) } else { time };
    json!({
        "id": id,
        "subject": pick("subject", Some("")),
        "eventType": pick("eventType", Some("")),
        "eventTime": time,
        "dataVersion": pick("dataVersion", Some("")),
        "metadataVersion": "1",
        "data": item.clone(),
    })
}

/// The event as delivered in `out` schema, with `topic` the publishing topic's id.
pub fn for_delivery(e: &Event, out: Schema, topic_id: &str) -> Value {
    match (e.schema, out) {
        (Schema::CloudEvents, Schema::CloudEvents) => e.json.clone(),
        (Schema::CloudEvents, _) => json!({
            "id": e.json["id"],
            "topic": topic_id,
            "subject": e.json.get("subject").cloned().unwrap_or(json!("")),
            "eventType": e.json["type"],
            "eventTime": e.json.get("time").cloned().unwrap_or_else(|| json!(emulator_server::util::iso8601(chrono::Utc::now()))),
            "data": e.json.get("data").cloned().unwrap_or(Value::Null),
            "dataVersion": e.json.get("dataschema").cloned().unwrap_or(json!("")),
            "metadataVersion": "1",
        }),
        (_, Schema::CloudEvents) => {
            let mut ce = json!({
                "specversion": "1.0",
                "id": e.json["id"],
                "source": topic_id,
                "type": e.json["eventType"],
                "time": e.json["eventTime"],
                "data": e.json.get("data").cloned().unwrap_or(Value::Null),
            });
            if let Some(s) = e.json["subject"].as_str().filter(|s| !s.is_empty()) {
                ce["subject"] = json!(s);
            }
            if let Some(v) = e.json["dataVersion"].as_str().filter(|s| !s.is_empty()) {
                ce["dataschema"] = json!(v);
            }
            ce
        }
        _ => {
            let mut v = e.json.clone();
            v["topic"] = json!(topic_id);
            v
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eventgrid_validation() {
        let ok = br#"[{"id":"1","subject":"s","eventType":"t","eventTime":"2026-01-01T00:00:00Z","data":{"a":1},"dataVersion":"1.0"}]"#;
        let e = parse(ok, "application/json", Schema::EventGrid, None).unwrap();
        assert_eq!(e[0].field("data.a"), Some(&json!(1)));
        let missing = br#"[{"id":"1","subject":"s","eventTime":"2026-01-01T00:00:00Z","data":{},"dataVersion":""}]"#;
        assert!(parse(missing, "application/json", Schema::EventGrid, None).unwrap_err().2.contains("eventType"));
        let ce = br#"{"specversion":"1.0","id":"1","source":"/s","type":"t","data":{"x":true}}"#;
        let e = parse(ce, "application/cloudevents+json", Schema::CloudEvents, None).unwrap();
        assert_eq!(e[0].event_type(), "t");
        let back = for_delivery(&e[0], Schema::EventGrid, "/topic");
        assert_eq!(back["eventType"], json!("t"));
    }
}
