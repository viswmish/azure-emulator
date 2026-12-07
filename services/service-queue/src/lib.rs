// SPDX-License-Identifier: CC0-1.0

//! Azure Queue Storage.
//!
//! Queues with metadata and stored access policies; messages with visibility
//! timeouts, pop receipts, dequeue counts and time-to-live, evaluated against the
//! clock on every access. Service properties (CORS included) and service stats on
//! the secondary endpoint. Queues created through ARM
//! (`Microsoft.Storage/storageAccounts/queueServices/queues`) exist here too.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::auth::{AuthFailure, AuthRequirement};
use emulator_server::util::{self, rfc1123};
use emulator_server::xml::XmlWriter;
use emulator_server::{set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use storage_common::{self as sc, AccessPolicy, Denied, Need, ServiceProperties};

const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_VISIBILITY_SECS: i64 = 7 * 24 * 3600;
const DEFAULT_TTL_SECS: i64 = 7 * 24 * 3600;

type Result<T> = std::result::Result<T, Denied>;

#[derive(Debug, Clone)]
pub struct Message {
    pub id: String,
    pub text: String,
    pub inserted: DateTime<Utc>,
    /// `None` = never expires (`messagettl=-1`).
    pub expires: Option<DateTime<Utc>>,
    pub visible_at: DateTime<Utc>,
    pub pop_receipt: String,
    pub dequeue_count: u32,
}

#[derive(Debug, Clone)]
pub struct Queue {
    pub name: String,
    pub meta: BTreeMap<String, String>,
    pub acl: Vec<AccessPolicy>,
    pub messages: VecDeque<Message>,
}

impl Queue {
    fn new(name: &str, meta: BTreeMap<String, String>) -> Self {
        Queue { name: name.into(), meta, acl: vec![], messages: VecDeque::new() }
    }

    fn purge_expired(&mut self, now: DateTime<Utc>) {
        self.messages.retain(|m| m.expires.is_none_or(|e| e > now));
    }
}

#[derive(Debug)]
pub struct Account {
    pub props: ServiceProperties,
    pub queues: BTreeMap<String, Queue>,
}

#[derive(Debug, Default)]
pub struct QueueState {
    pub accounts: HashMap<String, Account>,
}

impl QueueState {
    pub fn account(&mut self, name: &str) -> &mut Account {
        self.accounts
            .entry(name.to_ascii_lowercase())
            .or_insert_with(|| Account { props: ServiceProperties::new(RouteKey::Queue), queues: BTreeMap::new() })
    }
}

pub fn valid_queue_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && !name.ends_with('-')
        && !name.contains("--")
}

fn queue_not_found() -> Denied {
    Denied::new(StatusCode::NOT_FOUND, "QueueNotFound", "The specified queue does not exist.")
}

fn message_not_found() -> Denied {
    Denied::new(StatusCode::NOT_FOUND, "MessageNotFound", "The specified message does not exist.")
}

fn out_of_range(name: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "OutOfRangeQueryParameterValue", format!("One of the query parameters specified in the request URI is outside the permissible range. ({name})"))
}

fn invalid_query(name: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", format!("Value for one of the query parameters specified in the request URI is invalid. ({name})"))
}

fn unsupported() -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")
}

fn int_q(req: &ServiceRequest, name: &str) -> Result<Option<i64>> {
    req.q(name).map(|v| v.parse::<i64>().map_err(|_| invalid_query(name))).transpose()
}

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        register_hook(&engine, Arc::new(QueueHook));
        Service { engine }
    }

    fn state(&self) -> engine::ServiceState<QueueState> {
        self.engine.state::<QueueState>()
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "queue"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Queue]
    }

    fn auth_requirement(&self, req: &ServiceRequest) -> AuthRequirement {
        if req.method == Method::OPTIONS {
            AuthRequirement::None
        } else {
            AuthRequirement::Required
        }
    }

    fn auth_failure(&self, req: &ServiceRequest, failure: &AuthFailure) -> Response {
        let mut r = Denied::new(failure.status, &failure.code, failure.message.clone()).xml(req);
        if failure.missing {
            set_header(&mut r, "www-authenticate", "Bearer authorization_uri=https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/oauth2/authorize resource_id=https://storage.azure.com");
        }
        r
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let account = sc::account_name(&req);
        let mut resp = match self.dispatch(&req, &account) {
            Ok(r) => r,
            Err(d) => d.xml(&req),
        };
        if req.method != Method::OPTIONS {
            let rules = self.state().lock().account(&account).props.cors_rules();
            sc::apply_cors(&req, &rules, &mut resp);
        }
        resp
    }
}

impl Service {
    fn authorize(&self, req: &ServiceRequest, account: &str, queue: Option<&str>, perm: char, rtype: char) -> Result<()> {
        let acl = queue
            .and_then(|q| self.state().lock().account(account).queues.get(q).map(|q| q.acl.clone()))
            .unwrap_or_default();
        let need = Need { perm, rtype, container: queue, object: None };
        sc::authorize(req, &need, false, &|si| acl.iter().find(|p| p.id == si).cloned())
    }

    fn dispatch(&self, req: &ServiceRequest, account: &str) -> Result<Response> {
        if sc::is_secondary(req) && !matches!(req.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Err(Denied::new(StatusCode::FORBIDDEN, "WriteOperationNotSupportedOnSecondary", "Write operations are not allowed on the secondary location."));
        }
        if req.method == Method::OPTIONS {
            let rules = self.state().lock().account(account).props.cors_rules();
            return Ok(sc::preflight(req, &rules));
        }
        let segs = req.segments();
        let comp = req.q("comp").map(str::to_ascii_lowercase);
        let restype = req.q("restype").map(str::to_ascii_lowercase);
        match segs.as_slice() {
            [] => match (&req.method, restype.as_deref(), comp.as_deref()) {
                (&Method::GET, _, Some("list")) => {
                    self.authorize(req, account, None, 'l', 's')?;
                    self.list_queues(req, account)
                }
                (&Method::GET, Some("service"), Some("properties")) => {
                    self.authorize(req, account, None, 'r', 's')?;
                    let xml = self.state().lock().account(account).props.to_xml();
                    Ok(sc::xml_response(req, StatusCode::OK, xml))
                }
                (&Method::PUT, Some("service"), Some("properties")) => {
                    self.authorize(req, account, None, 'w', 's')?;
                    self.state().lock().account(account).props.apply(&req.body)?;
                    Ok(sc::empty(req, StatusCode::ACCEPTED))
                }
                (&Method::GET, Some("service"), Some("stats")) => {
                    self.authorize(req, account, None, 'r', 's')?;
                    Ok(sc::service_stats(req))
                }
                _ => Err(unsupported()),
            },
            [q] => self.queue_op(req, account, q, comp.as_deref()),
            [q, m] if m == "messages" => self.messages_op(req, account, q),
            [q, m, id] if m == "messages" => self.message_op(req, account, q, id),
            _ => Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidUri", "The requested URI does not represent any resource on the server.")),
        }
    }

    fn list_queues(&self, req: &ServiceRequest, account: &str) -> Result<Response> {
        let prefix = req.q("prefix").unwrap_or("").to_string();
        let max = sc::max_results(req)?;
        let marker = req.q("marker").map(|m| sc::decode_marker(m).unwrap_or_else(|| m.to_string()));
        let with_meta = req.q("include").is_some_and(|i| i.split(',').any(|x| x.trim().eq_ignore_ascii_case("metadata")));
        let st = self.state();
        let mut s = st.lock();
        let acct = s.account(account);
        let mut w = XmlWriter::new();
        let ep = format!("{}/", req.base_url.trim_end_matches('/'));
        w.open_attrs("EnumerationResults", &[("ServiceEndpoint", &ep)]);
        if !prefix.is_empty() {
            w.elem("Prefix", &prefix);
        }
        if let Some(m) = req.q("marker") {
            w.elem("Marker", m);
        }
        if req.has_q("maxresults") {
            w.elem("MaxResults", &max.to_string());
        }
        w.open("Queues");
        let mut next = None;
        let mut count = 0;
        for (name, q) in acct.queues.iter() {
            if !name.starts_with(&prefix) || marker.as_ref().is_some_and(|m| name < m) {
                continue;
            }
            if count == max {
                next = Some(name.clone());
                break;
            }
            count += 1;
            w.open("Queue").elem("Name", name);
            if with_meta {
                sc::metadata_xml(&mut w, &q.meta);
            }
            w.close();
        }
        w.close();
        match next {
            Some(n) => w.elem("NextMarker", &sc::encode_marker(&n)),
            None => w.empty("NextMarker"),
        };
        w.close();
        Ok(sc::xml_response(req, StatusCode::OK, w.finish()))
    }

    fn queue_op(&self, req: &ServiceRequest, account: &str, name: &str, comp: Option<&str>) -> Result<Response> {
        match (&req.method, comp) {
            (&Method::PUT, None) => {
                self.authorize(req, account, Some(name), 'c', 'c')?;
                if !valid_queue_name(name) {
                    return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidResourceName", "The specifed resource name contains invalid characters."));
                }
                let meta = sc::metadata_from_headers(req)?;
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                match acct.queues.get(name) {
                    // Creating an existing queue with the same metadata succeeds with 204.
                    Some(q) if q.meta == meta => Ok(sc::empty(req, StatusCode::NO_CONTENT)),
                    Some(_) => Err(Denied::new(StatusCode::CONFLICT, "QueueAlreadyExists", "The specified queue already exists.")),
                    None => {
                        acct.queues.insert(name.to_string(), Queue::new(name, meta));
                        Ok(sc::empty(req, StatusCode::CREATED))
                    }
                }
            }
            (&Method::DELETE, None) => {
                self.authorize(req, account, Some(name), 'd', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                s.account(account).queues.remove(name).ok_or_else(queue_not_found)?;
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            (&Method::GET | &Method::HEAD, Some("metadata")) => {
                self.authorize(req, account, Some(name), 'r', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.purge_expired(util::now());
                let mut r = sc::empty(req, StatusCode::OK);
                set_header(&mut r, "x-ms-approximate-messages-count", q.messages.len().to_string());
                sc::set_metadata_headers(&mut r, &q.meta);
                Ok(r)
            }
            (&Method::PUT, Some("metadata")) => {
                self.authorize(req, account, Some(name), 'w', 'c')?;
                let meta = sc::metadata_from_headers(req)?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.meta = meta;
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            (&Method::GET | &Method::HEAD, Some("acl")) => {
                self.authorize(req, account, Some(name), 'r', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get(name).ok_or_else(queue_not_found)?;
                Ok(sc::xml_response(req, StatusCode::OK, sc::acl_xml(&q.acl)))
            }
            (&Method::PUT, Some("acl")) => {
                self.authorize(req, account, Some(name), 'w', 'c')?;
                let acl = sc::parse_acl(&req.body)?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.acl = acl;
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            (_, Some(c)) if !matches!(c, "metadata" | "acl") => Err(invalid_query("comp")),
            _ => Err(unsupported()),
        }
    }

    fn message_text(req: &ServiceRequest) -> Result<Option<String>> {
        let body = req.body_str();
        if body.trim().is_empty() {
            return Ok(None);
        }
        let root = emulator_server::xml::parse(&body).map_err(|_| sc::invalid_xml())?;
        let text = if root.local().eq_ignore_ascii_case("QueueMessage") { root.child_text("MessageText") } else { root.find("MessageText").map(|n| n.text.clone()) };
        let text = text.ok_or_else(sc::invalid_xml)?;
        if text.len() > MAX_MESSAGE_BYTES {
            return Err(Denied::new(StatusCode::BAD_REQUEST, "RequestBodyTooLarge", "The request body is too large and exceeds the maximum permissible limit."));
        }
        Ok(Some(text))
    }

    fn messages_op(&self, req: &ServiceRequest, account: &str, name: &str) -> Result<Response> {
        let now = util::now();
        match req.method {
            Method::POST => {
                self.authorize(req, account, Some(name), 'a', 'o')?;
                let text = Self::message_text(req)?.ok_or_else(sc::invalid_xml)?;
                let ttl = int_q(req, "messagettl")?.unwrap_or(DEFAULT_TTL_SECS);
                if ttl == 0 || ttl < -1 {
                    return Err(out_of_range("messagettl"));
                }
                let vis = int_q(req, "visibilitytimeout")?.unwrap_or(0);
                if !(0..=MAX_VISIBILITY_SECS).contains(&vis) || (ttl != -1 && vis >= ttl) {
                    return Err(out_of_range("visibilitytimeout"));
                }
                let msg = Message {
                    id: util::new_uuid(),
                    text,
                    inserted: now,
                    expires: (ttl != -1).then(|| now + Duration::seconds(ttl)),
                    visible_at: now + Duration::seconds(vis),
                    pop_receipt: new_receipt(),
                    dequeue_count: 0,
                };
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                let mut w = XmlWriter::new();
                w.open("QueueMessagesList").open("QueueMessage");
                w.elem("MessageId", &msg.id).elem("InsertionTime", &rfc1123(msg.inserted));
                w.elem("ExpirationTime", &expiry_text(&msg)).elem("PopReceipt", &msg.pop_receipt).elem("TimeNextVisible", &rfc1123(msg.visible_at));
                w.close().close();
                q.messages.push_back(msg);
                Ok(sc::xml_response(req, StatusCode::CREATED, w.finish()))
            }
            Method::GET | Method::HEAD => {
                let peek = req.q("peekonly").is_some_and(|v| v.eq_ignore_ascii_case("true"));
                self.authorize(req, account, Some(name), if peek { 'r' } else { 'p' }, 'o')?;
                let n = int_q(req, "numofmessages")?.unwrap_or(1);
                if !(1..=32).contains(&n) {
                    return Err(out_of_range("numofmessages"));
                }
                let vis = int_q(req, "visibilitytimeout")?.unwrap_or(30);
                if !peek && !(1..=MAX_VISIBILITY_SECS).contains(&vis) {
                    return Err(out_of_range("visibilitytimeout"));
                }
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.purge_expired(now);
                let mut w = XmlWriter::new();
                w.open("QueueMessagesList");
                let mut taken = 0;
                for m in q.messages.iter_mut() {
                    if taken == n {
                        break;
                    }
                    if m.visible_at > now {
                        continue;
                    }
                    taken += 1;
                    if !peek {
                        m.dequeue_count += 1;
                        m.pop_receipt = new_receipt();
                        m.visible_at = now + Duration::seconds(vis);
                    }
                    w.open("QueueMessage");
                    w.elem("MessageId", &m.id).elem("InsertionTime", &rfc1123(m.inserted)).elem("ExpirationTime", &expiry_text(m));
                    if !peek {
                        w.elem("PopReceipt", &m.pop_receipt).elem("TimeNextVisible", &rfc1123(m.visible_at));
                    }
                    w.elem("DequeueCount", &m.dequeue_count.to_string()).elem("MessageText", &m.text);
                    w.close();
                }
                w.close();
                let mut r = sc::xml_response(req, StatusCode::OK, w.finish());
                set_header(&mut r, "cache-control", "no-cache");
                Ok(r)
            }
            Method::DELETE => {
                self.authorize(req, account, Some(name), 'p', 'o')?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.messages.clear();
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            _ => Err(unsupported()),
        }
    }

    fn message_op(&self, req: &ServiceRequest, account: &str, name: &str, id: &str) -> Result<Response> {
        let now = util::now();
        let receipt = req.q("popreceipt").ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredQueryParameter", "A query parameter that's mandatory for this request is not specified. (popreceipt)"))?.to_string();
        let mismatch = || Denied::new(StatusCode::BAD_REQUEST, "PopReceiptMismatch", "The specified pop receipt did not match the pop receipt for a dequeued message.");
        match req.method {
            Method::DELETE => {
                self.authorize(req, account, Some(name), 'p', 'o')?;
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.purge_expired(now);
                let pos = q.messages.iter().position(|m| m.id == id).ok_or_else(message_not_found)?;
                if q.messages[pos].pop_receipt != receipt {
                    return Err(mismatch());
                }
                q.messages.remove(pos);
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            Method::PUT => {
                let text = Self::message_text(req)?;
                self.authorize(req, account, Some(name), 'u', 'o')?;
                if text.is_some() {
                    self.authorize(req, account, Some(name), 'u', 'o')?;
                }
                let vis = int_q(req, "visibilitytimeout")?.ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredQueryParameter", "A query parameter that's mandatory for this request is not specified. (visibilitytimeout)"))?;
                if !(0..=MAX_VISIBILITY_SECS).contains(&vis) {
                    return Err(out_of_range("visibilitytimeout"));
                }
                let st = self.state();
                let mut s = st.lock();
                let q = s.account(account).queues.get_mut(name).ok_or_else(queue_not_found)?;
                q.purge_expired(now);
                let m = q.messages.iter_mut().find(|m| m.id == id).ok_or_else(message_not_found)?;
                if m.pop_receipt != receipt {
                    return Err(mismatch());
                }
                if m.expires.is_some_and(|e| now + Duration::seconds(vis) > e) {
                    return Err(out_of_range("visibilitytimeout"));
                }
                if let Some(t) = text {
                    m.text = t;
                }
                m.pop_receipt = new_receipt();
                m.visible_at = now + Duration::seconds(vis);
                let mut r = sc::empty(req, StatusCode::NO_CONTENT);
                set_header(&mut r, "x-ms-popreceipt", &m.pop_receipt);
                set_header(&mut r, "x-ms-time-next-visible", rfc1123(m.visible_at));
                Ok(r)
            }
            _ => Err(unsupported()),
        }
    }
}

fn new_receipt() -> String {
    util::b64(uuid::Uuid::new_v4().as_bytes())
}

fn expiry_text(m: &Message) -> String {
    match m.expires {
        Some(e) => rfc1123(e),
        None => "Fri, 31 Dec 9999 23:59:59 GMT".into(),
    }
}

/// ARM: queues created through `queueServices/default/queues`, and an account's
/// deletion clearing its queues.
struct QueueHook;

const QUEUES: &str = "microsoft.storage/storageaccounts/queueservices/queues";
const ACCOUNTS: &str = "microsoft.storage/storageaccounts";

fn account_of(id: &str) -> String {
    id.split('/').skip_while(|s| !s.eq_ignore_ascii_case("storageAccounts")).nth(1).unwrap_or("").to_string()
}

impl ResourceProviderHook for QueueHook {
    fn handles(&self, t: &str) -> bool {
        t == QUEUES || t == ACCOUNTS
    }

    fn on_put(&self, ctx: &ArmContext<'_>, t: &str, r: &mut Value, _existing: Option<&Value>) -> std::result::Result<(), ArmError> {
        if t != QUEUES {
            return Ok(());
        }
        let name = r["name"].as_str().unwrap_or("").to_string();
        if !valid_queue_name(&name) {
            return Err(ArmError::bad_request("QueueOperationFailure", "The specified resource name contains invalid characters."));
        }
        let meta: BTreeMap<String, String> = r
            .pointer("/properties/metadata")
            .and_then(Value::as_object)
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default();
        let account = account_of(r["id"].as_str().unwrap_or(""));
        let st = ctx.engine.state::<QueueState>();
        let mut s = st.lock();
        let q = s.account(&account).queues.entry(name.clone()).or_insert_with(|| Queue::new(&name, BTreeMap::new()));
        q.meta = meta;
        if let Some(p) = r.get_mut("properties").and_then(Value::as_object_mut) {
            p.insert("approximateMessageCount".into(), json!(q.messages.len()));
        }
        Ok(())
    }

    fn on_get(&self, ctx: &ArmContext<'_>, t: &str, r: &mut Value) {
        if t != QUEUES {
            return;
        }
        let account = account_of(r["id"].as_str().unwrap_or(""));
        let name = r["name"].as_str().unwrap_or("").to_string();
        let count = ctx.engine.state::<QueueState>().lock().account(&account).queues.get(&name).map(|q| q.messages.len()).unwrap_or(0);
        if let Some(p) = r.get_mut("properties").and_then(Value::as_object_mut) {
            p.insert("approximateMessageCount".into(), json!(count));
        }
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, t: &str, r: &Value) -> std::result::Result<(), ArmError> {
        let name = r["name"].as_str().unwrap_or("").to_string();
        let st = ctx.engine.state::<QueueState>();
        let mut s = st.lock();
        if t == QUEUES {
            let account = account_of(r["id"].as_str().unwrap_or(""));
            s.account(&account).queues.remove(&name);
        } else {
            s.accounts.remove(&name.to_ascii_lowercase());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_queue_name("my-queue1"));
        assert!(!valid_queue_name("My-queue"));
        assert!(!valid_queue_name("q"));
        assert!(!valid_queue_name("a--b"));
    }
}
