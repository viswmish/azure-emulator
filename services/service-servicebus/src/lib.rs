// SPDX-License-Identifier: CC0-1.0

//! Azure Service Bus.
//!
//! * **AMQP 1.0** ([`broker`]): what the SDKs send and receive with. Port `5672`
//!   (plain; `Endpoint=sb://localhost;...;UseDevelopmentEmulator=true`), `5671`
//!   (TLS), the main port, and WebSocket at `/$servicebus/websocket` (which also
//!   works through the proxy mode).
//! * **HTTP** (this module): the ATOM management API the administration clients
//!   use (queues, topics, subscriptions, rules, namespace info), and the REST
//!   messaging API (send, peek-lock, receive-and-delete, complete / unlock / renew).
//! * **ARM** ([`rp`]): `Microsoft.ServiceBus/namespaces` and their entities and
//!   authorization rules.

pub mod atom;
pub mod broker;
pub mod duration;
pub mod filter;
pub mod rp;
pub mod store;

use amqp::{Body, Header, Message, Value};
use async_trait::async_trait;
use bytes::Bytes;
use emulator_server::auth::{AuthRequirement, Identity};
use emulator_server::routing::RouteKey;
use emulator_server::{set_header, EmulatedService, Response, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use std::sync::Arc;
use store::{now, Addr, Entity, ErrKind, Kind, ReceiveMode, SbError, SbState, Settle, Topic};
use uuid::Uuid;

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        emulator_server::streams::register_amqp(&engine, Arc::new(broker::SbBroker { engine: engine.clone() }));
        rp::register(&engine);
        Service { engine }
    }
}

fn xml(status: StatusCode, body: String) -> Response {
    let mut r = http::Response::builder().status(status).body(Bytes::from(body)).expect("response");
    set_header(&mut r, "content-type", "application/atom+xml;type=entry;charset=utf-8");
    r
}

fn sb_error(e: &SbError) -> Response {
    let mut r = xml(StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST), atom::error(e.status(), &e.message));
    set_header(&mut r, "content-type", "application/xml; charset=utf-8");
    r
}

fn err(status: u16, msg: impl Into<String>) -> Response {
    let kind = match status {
        404 => ErrKind::NotFound,
        409 => ErrKind::Conflict,
        401 => ErrKind::Unauthorized,
        _ => ErrKind::Argument,
    };
    sb_error(&SbError { kind, message: msg.into() })
}

/// Whether entity `path` lies within `scope`: the scope itself or an entity
/// below it (`orders` covers `orders/subscriptions/s1`, not `orders-archive`).
/// An empty scope is the whole namespace.
pub(crate) fn within(path: &str, scope: &str) -> bool {
    let path = path.trim_matches('/').to_ascii_lowercase();
    let scope = scope.trim_matches('/').to_ascii_lowercase();
    scope.is_empty() || path == scope || path.starts_with(&format!("{scope}/"))
}

fn check_right(req: &ServiceRequest, path: &str, right: &str) -> Result<(), Response> {
    // Not a SAS request: not limited here.
    let Identity::ServiceBusSas(g) = &req.identity else { return Ok(()) };
    // Both the key's own scope (an entity-level rule) and the resource the token
    // was signed for (`sr`) bound what it reaches.
    let in_scope = g.scope.as_deref().is_none_or(|s| within(path, s)) && within(path, &broker::granted_path(&g.resource));
    let has = g.rights.is_empty() || g.rights.iter().any(|r| r.eq_ignore_ascii_case(right) || r.eq_ignore_ascii_case("Manage"));
    if in_scope && has {
        Ok(())
    } else {
        Err(err(401, format!("Unauthorized access. '{right}' claim(s) are required to perform this operation. Resource: '{path}'.")))
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "servicebus"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::ServiceBus]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let segs: Vec<String> = req.segments();
        let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
        // `<entity>/messages/...`, where the entity may be a subscription or a
        // dead-letter queue (`queue/$DeadLetterQueue`, `topic/subscriptions/s/$DeadLetterQueue`).
        let at = (1..lower.len()).find(|&i| lower[i] == "messages" && store::Addr::parse(&segs[..i].join("/")).is_some());
        if let Some(i) = at {
            return self.messaging(&req, &segs, i).await;
        }
        let st = self.engine.state::<SbState>();
        let mut st = st.lock();
        let ns_name = req.resource();
        let base = req.base_url.trim_end_matches('/').to_string();
        let ns = st.ns(&ns_name);
        ns.maintain();
        let s: Vec<&str> = segs.iter().map(String::as_str).collect();
        let l: Vec<&str> = lower.iter().map(String::as_str).collect();
        let resp = match (l.as_slice(), &req.method) {
            (["$namespaceinfo"], &Method::GET) => Ok(xml(StatusCode::OK, atom::entry(&base, "$namespaceinfo", &ns.name, ns.created, ns.updated, &ns.name, &atom::namespace_info(ns)))),
            (["$resources", "queues" | "topics"], &Method::GET) => {
                let topics = l[1] == "topics";
                let (skip, top) = paging(&req);
                let entries: Vec<String> = if topics {
                    ns.topics.values().skip(skip).take(top).map(|t| atom::entry(&base, &t.entity.name, &t.entity.name, t.entity.created, t.entity.updated, &ns.name, &atom::description(&t.entity, t.subs.len()))).collect()
                } else {
                    ns.queues.values().skip(skip).take(top).map(|q| atom::entry(&base, &q.name, &q.name, q.created, q.updated, &ns.name, &atom::description(q, 0))).collect()
                };
                Ok(xml(StatusCode::OK, atom::feed(&base, &format!("$Resources/{}", s[1]), s[1], &entries)))
            }
            ([_], _) => entity(&req, ns, &base, s[0]),
            ([_, "subscriptions"], &Method::GET) => {
                let (skip, top) = paging(&req);
                match ns.topics.get(l[0]) {
                    None => Ok(xml(StatusCode::OK, atom::empty_feed())),
                    Some(t) => {
                        let entries: Vec<String> = t
                            .subs
                            .values()
                            .skip(skip)
                            .take(top)
                            .map(|sub| atom::entry(&base, &format!("{}/Subscriptions/{}", t.entity.name, sub.name), &sub.name, sub.created, sub.updated, &ns.name, &atom::description(sub, 0)))
                            .collect();
                        Ok(xml(StatusCode::OK, atom::feed(&base, &format!("{}/Subscriptions", t.entity.name), "Subscriptions", &entries)))
                    }
                }
            }
            ([_, "subscriptions", _], _) => subscription(&req, ns, &base, s[0], s[2]),
            ([_, "subscriptions", _, "rules"], &Method::GET) => {
                let (skip, top) = paging(&req);
                match ns.topics.get(l[0]).and_then(|t| t.subs.get(l[2])) {
                    None => Ok(xml(StatusCode::OK, atom::empty_feed())),
                    Some(sub) => {
                        let path = format!("{}/Subscriptions/{}/Rules", s[0], sub.name);
                        let entries: Vec<String> = sub.rules.iter().skip(skip).take(top).map(|r| atom::entry(&base, &format!("{path}/{}", r.name), &r.name, r.created, r.created, &ns.name, &atom::rule_description(r))).collect();
                        Ok(xml(StatusCode::OK, atom::feed(&base, &path, "Rules", &entries)))
                    }
                }
            }
            ([_, "subscriptions", _, "rules", _], _) => rule(&req, ns, &base, s[0], s[2], s[4]),
            _ => Err(err(400, format!("The request '{} {}' is not a Service Bus operation.", req.method, req.path))),
        };
        st.wake_all();
        resp.unwrap_or_else(|r| r)
    }
}

fn paging(req: &ServiceRequest) -> (usize, usize) {
    let skip = req.q("$skip").and_then(|v| v.parse().ok()).unwrap_or(0);
    let top = req.q("$top").and_then(|v| v.parse().ok()).unwrap_or(100);
    (skip, top)
}

fn parse_body(req: &ServiceRequest) -> Result<emulator_server::xml::XmlNode, Response> {
    emulator_server::xml::parse(&req.body_str()).map_err(|e| err(400, format!("The request body is not valid XML: {e}")))
}

fn updating(req: &ServiceRequest) -> bool {
    req.h("if-match").is_some()
}

type HttpResult = Result<Response, Response>;

fn entity(req: &ServiceRequest, ns: &mut store::Namespace, base: &str, name: &str) -> HttpResult {
    let k = name.to_ascii_lowercase();
    match req.method {
        Method::GET => {
            if let Some(q) = ns.queues.get(&k) {
                return Ok(xml(StatusCode::OK, atom::entry(base, &q.name, &q.name, q.created, q.updated, &ns.name, &atom::description(q, 0))));
            }
            if let Some(t) = ns.topics.get(&k) {
                return Ok(xml(StatusCode::OK, atom::entry(base, &t.entity.name, &t.entity.name, t.entity.created, t.entity.updated, &ns.name, &atom::description(&t.entity, t.subs.len()))));
            }
            Ok(xml(StatusCode::OK, atom::empty_feed()))
        }
        Method::PUT => {
            check_right(req, name, "Manage")?;
            let doc = parse_body(req)?;
            let (kind, node) = if let Some(n) = atom::find_description(&doc, "QueueDescription") {
                (Kind::Queue, n)
            } else if let Some(n) = atom::find_description(&doc, "TopicDescription") {
                (Kind::Topic, n)
            } else {
                return Err(err(400, "The request body must contain a QueueDescription or TopicDescription."));
            };
            if !valid_name(name) {
                return Err(err(400, format!("The entity name '{name}' is not valid.")));
            }
            let exists_q = ns.queues.contains_key(&k);
            let exists_t = ns.topics.contains_key(&k);
            if updating(req) {
                let e = match kind {
                    Kind::Queue if exists_q => ns.queues.get_mut(&k).expect("present"),
                    Kind::Topic if exists_t => &mut ns.topics.get_mut(&k).expect("present").entity,
                    _ => return Err(err(404, format!("Entity '{}/{name}' was not found.", ns.name))),
                };
                atom::merge_desc(&mut e.desc, kind, node, false).map_err(|e| sb_error(&e))?;
                e.updated = now();
                let subs = ns.topics.get(&k).map(|t| t.subs.len()).unwrap_or(0);
                let e = if kind == Kind::Queue { &ns.queues[&k] } else { &ns.topics[&k].entity };
                return Ok(xml(StatusCode::OK, atom::entry(base, &e.name, &e.name, e.created, e.updated, &ns.name, &atom::description(e, subs))));
            }
            if exists_q || exists_t {
                return Err(err(409, format!("The messaging entity '{}/{name}' already exists.", ns.name)));
            }
            let mut e = Entity::new(name, kind);
            atom::merge_desc(&mut e.desc, kind, node, true).map_err(|e| sb_error(&e))?;
            let body = atom::entry(base, name, name, e.created, e.updated, &ns.name, &atom::description(&e, 0));
            match kind {
                Kind::Queue => {
                    ns.queues.insert(k, e);
                }
                _ => {
                    ns.topics.insert(k, Topic { entity: e, subs: Default::default() });
                }
            }
            Ok(xml(StatusCode::CREATED, body))
        }
        Method::DELETE => {
            check_right(req, name, "Manage")?;
            if ns.queues.remove(&k).is_none() && ns.topics.remove(&k).is_none() {
                return Err(err(404, format!("Entity '{}/{name}' was not found.", ns.name)));
            }
            Ok(emulator_server::empty(StatusCode::OK))
        }
        _ => Err(err(405, "Method not allowed.")),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 260 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~')) && !name.starts_with(['.', '-'])
}

fn subscription(req: &ServiceRequest, ns: &mut store::Namespace, base: &str, topic: &str, name: &str) -> HttpResult {
    let ns_name = ns.name.clone();
    let path = format!("{topic}/Subscriptions/{name}");
    let Some(t) = ns.topics.get_mut(&topic.to_ascii_lowercase()) else {
        return match req.method {
            Method::GET => Ok(xml(StatusCode::OK, atom::empty_feed())),
            _ => Err(err(404, format!("Entity '{ns_name}/{topic}' was not found."))),
        };
    };
    let k = name.to_ascii_lowercase();
    let topic_name = t.entity.name.clone();
    let path_out = format!("{topic_name}/Subscriptions/{name}");
    match req.method {
        Method::GET => match t.subs.get(&k) {
            Some(s) => Ok(xml(StatusCode::OK, atom::entry(base, &path_out, &s.name, s.created, s.updated, &ns_name, &atom::description(s, 0)))),
            None => Ok(xml(StatusCode::OK, atom::empty_feed())),
        },
        Method::PUT => {
            check_right(req, &path, "Manage")?;
            let doc = parse_body(req)?;
            let node = atom::find_description(&doc, "SubscriptionDescription").ok_or_else(|| err(400, "The request body must contain a SubscriptionDescription."))?;
            if updating(req) {
                let s = t.subs.get_mut(&k).ok_or_else(|| err(404, format!("Entity '{ns_name}/{path}' was not found.")))?;
                atom::merge_desc(&mut s.desc, Kind::Subscription, node, false).map_err(|e| sb_error(&e))?;
                s.updated = now();
                return Ok(xml(StatusCode::OK, atom::entry(base, &path_out, &s.name, s.created, s.updated, &ns_name, &atom::description(s, 0))));
            }
            if t.subs.contains_key(&k) {
                return Err(err(409, format!("The messaging entity '{ns_name}/{path}' already exists.")));
            }
            if !valid_name(name) || name.len() > 50 {
                return Err(err(400, format!("The subscription name '{name}' is not valid.")));
            }
            let mut s = Entity::new(name, Kind::Subscription);
            atom::merge_desc(&mut s.desc, Kind::Subscription, node, true).map_err(|e| sb_error(&e))?;
            if let Some(rd) = node.child("DefaultRuleDescription") {
                s.rules = vec![atom::rule_from_xml(rd, "$Default").map_err(|e| err(400, e))?];
            }
            let body = atom::entry(base, &path_out, name, s.created, s.updated, &ns_name, &atom::description(&s, 0));
            t.subs.insert(k, s);
            Ok(xml(StatusCode::CREATED, body))
        }
        Method::DELETE => {
            check_right(req, &path, "Manage")?;
            t.subs.remove(&k).ok_or_else(|| err(404, format!("Entity '{ns_name}/{path}' was not found.")))?;
            Ok(emulator_server::empty(StatusCode::OK))
        }
        _ => Err(err(405, "Method not allowed.")),
    }
}

fn rule(req: &ServiceRequest, ns: &mut store::Namespace, base: &str, topic: &str, sub: &str, name: &str) -> HttpResult {
    let ns_name = ns.name.clone();
    let path = format!("{topic}/Subscriptions/{sub}/Rules/{name}");
    let Some(s) = ns.topics.get_mut(&topic.to_ascii_lowercase()).and_then(|t| t.subs.get_mut(&sub.to_ascii_lowercase())) else {
        return match req.method {
            Method::GET => Ok(xml(StatusCode::OK, atom::empty_feed())),
            _ => Err(err(404, format!("Entity '{ns_name}/{topic}/Subscriptions/{sub}' was not found."))),
        };
    };
    let pos = s.rules.iter().position(|r| r.name.eq_ignore_ascii_case(name));
    match req.method {
        Method::GET => match pos {
            Some(i) => {
                let r = &s.rules[i];
                Ok(xml(StatusCode::OK, atom::entry(base, &path, &r.name, r.created, r.created, &ns_name, &atom::rule_description(r))))
            }
            None => Ok(xml(StatusCode::OK, atom::empty_feed())),
        },
        Method::PUT => {
            check_right(req, &path, "Manage")?;
            let doc = parse_body(req)?;
            let node = atom::find_description(&doc, "RuleDescription").ok_or_else(|| err(400, "The request body must contain a RuleDescription."))?;
            let mut r = atom::rule_from_xml(node, name).map_err(|e| err(400, e))?;
            r.name = name.to_string();
            let status = match (pos, updating(req)) {
                (Some(_), false) => return Err(err(409, format!("The messaging entity '{ns_name}/{path}' already exists."))),
                (None, true) => return Err(err(404, format!("Entity '{ns_name}/{path}' was not found."))),
                (Some(i), true) => {
                    r.created = s.rules[i].created;
                    s.rules[i] = r.clone();
                    StatusCode::OK
                }
                (None, false) => {
                    s.rules.push(r.clone());
                    StatusCode::CREATED
                }
            };
            Ok(xml(status, atom::entry(base, &path, &r.name, r.created, now(), &ns_name, &atom::rule_description(&r))))
        }
        Method::DELETE => {
            check_right(req, &path, "Manage")?;
            let i = pos.ok_or_else(|| err(404, format!("Entity '{ns_name}/{path}' was not found.")))?;
            s.rules.remove(i);
            Ok(emulator_server::empty(StatusCode::OK))
        }
        _ => Err(err(405, "Method not allowed.")),
    }
}

// ---------------------------------------------------------------------------
// REST messaging.

/// A message from an HTTP send: the body plus `BrokerProperties` and custom headers.
fn http_message(body: Vec<u8>, broker: &serde_json::Value, user: impl Iterator<Item = (String, Value)>, content_type: Option<&str>) -> Message {
    let mut m = Message { body: Body::Data(vec![body]), ..Default::default() };
    let s = |k: &str| broker.get(k).and_then(serde_json::Value::as_str).map(str::to_string);
    if let Some(v) = s("MessageId") {
        m.properties.set_message_id(Value::String(v));
    } else {
        m.properties.set_message_id(Value::String(Uuid::new_v4().simple().to_string()));
    }
    for (k, set) in [
        ("CorrelationId", amqp::message::Properties::set_correlation_id as fn(&mut amqp::message::Properties, Value)),
        ("Label", amqp::message::Properties::set_subject),
        ("To", amqp::message::Properties::set_to),
        ("ReplyTo", amqp::message::Properties::set_reply_to),
        ("SessionId", amqp::message::Properties::set_group_id),
        ("ReplyToSessionId", amqp::message::Properties::set_reply_to_group_id),
    ] {
        if let Some(v) = s(k) {
            set(&mut m.properties, Value::String(v));
        }
    }
    if let Some(ct) = content_type.or(s("ContentType").as_deref()).map(str::to_string) {
        m.properties.set_content_type(Value::Symbol(ct));
    }
    if let Some(ttl) = broker.get("TimeToLive").and_then(serde_json::Value::as_f64) {
        m.header = Some(Header { ttl: Some((ttl * 1000.0).min(u32::MAX as f64) as u32), ..Default::default() });
    }
    if let Some(t) = s("ScheduledEnqueueTimeUtc").and_then(|t| emulator_server::util::parse_rfc1123(&t).or_else(|| emulator_server::util::parse_iso8601(&t))) {
        m.set_annotation("x-opt-scheduled-enqueue-time", Value::Timestamp(t.timestamp_millis()));
    }
    if let Some(pk) = s("PartitionKey") {
        m.set_annotation("x-opt-partition-key", Value::String(pk));
    }
    for (k, v) in user {
        m.set_app_property(&k, v);
    }
    m
}

fn header_value(v: &str) -> Value {
    let t = v.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return Value::String(inner.to_string());
    }
    if let Ok(i) = t.parse::<i64>() {
        return Value::Long(i);
    }
    if let Ok(f) = t.parse::<f64>() {
        return Value::Double(f);
    }
    match t.to_ascii_lowercase().as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => Value::String(t.to_string()),
    }
}

const STANDARD_HEADERS: &[&str] = &[
    "authorization", "content-type", "content-length", "host", "brokerproperties", "user-agent", "accept", "accept-encoding", "connection", "expect", "date", "x-ms-version",
    "x-ms-client-request-id", "x-ms-date", "x-ms-return-client-request-id", "transfer-encoding", "servicebussupplementaryauthorization", "servicebusdlqsupplementaryauthorization",
];

fn received_response(status: StatusCode, d: &store::Delivered, entity_url: &str) -> Response {
    let m = &d.message;
    let body = match &m.body {
        Body::Data(parts) => parts.concat(),
        Body::Value(v) => v.as_str().map(|s| s.as_bytes().to_vec()).or_else(|| v.as_bytes().map(<[u8]>::to_vec)).unwrap_or_default(),
        _ => vec![],
    };
    let mut bp = serde_json::Map::new();
    let p = &m.properties;
    let mut put = |k: &str, v: &Value| {
        if let Some(s) = store::message_id_string(v) {
            bp.insert(k.into(), serde_json::Value::String(s));
        }
    };
    put("MessageId", p.message_id());
    put("CorrelationId", p.correlation_id());
    put("Label", p.subject());
    put("To", p.to());
    put("ReplyTo", p.reply_to());
    put("SessionId", p.group_id());
    put("ReplyToSessionId", p.reply_to_group_id());
    bp.insert("SequenceNumber".into(), serde_json::json!(d.seq));
    bp.insert("DeliveryCount".into(), serde_json::json!(m.header.as_ref().and_then(|h| h.delivery_count).unwrap_or(0) + 1));
    if let Some(t) = m.annotation("x-opt-enqueued-time").and_then(Value::as_i64) {
        bp.insert("EnqueuedTimeUtc".into(), serde_json::json!(rfc1123(t)));
    }
    if let Some(t) = d.token {
        bp.insert("LockToken".into(), serde_json::json!(t.to_string()));
        if let Some(u) = m.annotation("x-opt-locked-until").and_then(Value::as_i64) {
            bp.insert("LockedUntilUtc".into(), serde_json::json!(rfc1123(u)));
        }
    }
    if let Some(ttl) = m.header.as_ref().and_then(|h| h.ttl) {
        bp.insert("TimeToLive".into(), serde_json::json!(ttl as f64 / 1000.0));
    }
    bp.insert("State".into(), serde_json::json!("Active"));
    let mut r = http::Response::builder().status(status).body(Bytes::from(body)).expect("response");
    set_header(&mut r, "brokerproperties", serde_json::Value::Object(bp).to_string());
    if let Some(ct) = p.content_type().as_str() {
        set_header(&mut r, "content-type", ct);
    }
    for (k, v) in &m.application_properties {
        if let Some(k) = k.as_str() {
            let text = match v {
                Value::String(s) => format!("\"{s}\""),
                other => other.as_f64().map(|f| if f.fract() == 0.0 { format!("{}", f as i64) } else { f.to_string() }).or_else(|| other.as_bool().map(|b| b.to_string())).unwrap_or_default(),
            };
            if let (Ok(name), Ok(val)) = (http::HeaderName::from_bytes(k.as_bytes()), http::HeaderValue::from_str(&text)) {
                r.headers_mut().insert(name, val);
            }
        }
    }
    if let Some(t) = d.token {
        set_header(&mut r, "location", format!("{entity_url}/messages/{}/{t}", d.seq));
    }
    r
}

fn rfc1123(ms: i64) -> String {
    emulator_server::util::rfc1123(chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default())
}

impl Service {
    async fn messaging(&self, req: &ServiceRequest, segs: &[String], at: usize) -> Response {
        let entity_path = segs[..at].join("/");
        let Some(addr) = Addr::parse(&entity_path) else { return err(400, "Not a messaging entity.") };
        let rest: Vec<&str> = segs[at + 1..].iter().map(String::as_str).collect();
        let ns_name = req.resource();
        let entity_url = format!("{}/{}", req.base_url.trim_end_matches('/'), entity_path);
        let st = self.engine.state::<SbState>();
        match (rest.as_slice(), &req.method) {
            ([], &Method::POST) => {
                let Addr::Entity { name, dlq: false } = &addr else { return err(400, "Messages are sent to a queue or topic.") };
                if let Err(r) = check_right(req, name, "Send") {
                    return r;
                }
                let ct = req.h("content-type").unwrap_or("").to_string();
                let msgs: Vec<Message> = if ct.starts_with("application/vnd.microsoft.servicebus.json") {
                    let Ok(serde_json::Value::Array(items)) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                        return err(400, "A batch is a JSON array of messages.");
                    };
                    items
                        .iter()
                        .map(|i| {
                            let body = i.get("Body").and_then(serde_json::Value::as_str).unwrap_or("").as_bytes().to_vec();
                            let user = i.get("UserProperties").and_then(serde_json::Value::as_object).cloned().unwrap_or_default();
                            let user = user.into_iter().map(|(k, v)| {
                                let v = match v {
                                    serde_json::Value::String(s) => Value::String(s),
                                    serde_json::Value::Bool(b) => Value::Bool(b),
                                    serde_json::Value::Number(n) => n.as_i64().map(Value::Long).unwrap_or_else(|| Value::Double(n.as_f64().unwrap_or(0.0))),
                                    other => Value::String(other.to_string()),
                                };
                                (k, v)
                            });
                            http_message(body, i.get("BrokerProperties").unwrap_or(&serde_json::Value::Null), user, None)
                        })
                        .collect()
                } else {
                    let broker: serde_json::Value = req.h("brokerproperties").and_then(|b| serde_json::from_str(b).ok()).unwrap_or(serde_json::Value::Null);
                    let user = req.headers.iter().filter(|(k, _)| !STANDARD_HEADERS.contains(&k.as_str()) && !k.as_str().starts_with("x-ms-")).map(|(k, v)| (k.as_str().to_string(), header_value(v.to_str().unwrap_or(""))));
                    vec![http_message(req.body.to_vec(), &broker, user, (!ct.is_empty()).then_some(ct.as_str()))]
                };
                let mut st = st.lock();
                let ns = st.ns(&ns_name);
                for m in msgs {
                    if let Err(e) = ns.send(name, m, 0) {
                        return sb_error(&e);
                    }
                }
                st.wake_all();
                emulator_server::empty(StatusCode::CREATED)
            }
            (["head"], &Method::POST) | (["head"], &Method::DELETE) => {
                if let Err(r) = check_right(req, &addr.path(), "Listen") {
                    return r;
                }
                let mode = if req.method == Method::POST { ReceiveMode::PeekLock } else { ReceiveMode::ReceiveAndDelete };
                let timeout = req.q("timeout").and_then(|t| t.parse::<u64>().ok()).unwrap_or(60).min(60);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
                loop {
                    let got = {
                        let mut st = st.lock();
                        let owner = st.owner();
                        let ns = st.ns(&ns_name);
                        ns.maintain();
                        match ns.store_entity(&addr) {
                            Ok(e) => e.store.receive(&e.desc, owner, 1, mode, None, addr.dlq()),
                            Err(e) => return sb_error(&e),
                        }
                    };
                    if let Some(d) = got.first() {
                        let status = if mode == ReceiveMode::PeekLock { StatusCode::CREATED } else { StatusCode::OK };
                        return received_response(status, d, &entity_url);
                    }
                    if std::time::Instant::now() >= deadline {
                        return emulator_server::empty(StatusCode::NO_CONTENT);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            ([_id, token], m) if m == Method::DELETE || m == Method::PUT || m == Method::POST => {
                if let Err(r) = check_right(req, &addr.path(), "Listen") {
                    return r;
                }
                let Ok(token) = Uuid::parse_str(token) else { return err(400, "The lock token is not a GUID.") };
                let mut st = st.lock();
                let ns = st.ns(&ns_name);
                let path = addr.path();
                let result = ns.store_entity(&addr).and_then(|e| match req.method {
                    Method::DELETE => e.store.settle(&e.desc, token, Settle::Complete, &path),
                    Method::PUT => e.store.settle(&e.desc, token, Settle::Abandon(vec![]), &path),
                    _ => e.store.renew(&e.desc, token).map(|_| ()),
                });
                st.wake_all();
                match result {
                    Ok(()) => emulator_server::empty(StatusCode::OK),
                    Err(e) => sb_error(&e),
                }
            }
            _ => err(400, "Not a Service Bus messaging operation."),
        }
    }
}

#[cfg(test)]
mod scope_tests {
    use super::within;

    #[test]
    fn scopes_stop_at_entity_boundaries() {
        assert!(within("orders", "orders"));
        assert!(within("Orders/Subscriptions/s1", "orders"));
        assert!(within("orders/$DeadLetterQueue", "/orders/"));
        assert!(!within("orders-archive", "orders"));
        assert!(!within("orders2", "orders"));
        assert!(within("anything", ""));
    }

    #[test]
    fn signed_resources_name_entities() {
        use crate::broker::granted_path;
        assert_eq!(granted_path("https://ns.servicebus.windows.net/orders?api-version=2021-05"), "orders");
        assert_eq!(granted_path("sb://ns.servicebus.windows.net/"), "");
        assert!(within("orders", &granted_path("https://ns.servicebus.windows.net/")));
        assert!(!within("orders-archive", &granted_path("https://ns.servicebus.windows.net/orders")));
    }
}
