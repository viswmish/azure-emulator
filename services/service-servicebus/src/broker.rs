// SPDX-License-Identifier: CC0-1.0

//! Service Bus over AMQP 1.0.
//!
//! * `$cbs`: claims-based authorization. Clients `put-token` a SAS token or an
//!   Entra token for an audience before they attach to entities (when request
//!   authentication is on).
//! * Sender links to a queue or topic; single messages and batches
//!   (message format `0x80013700`).
//! * Receiver links on a queue, a subscription or their `$DeadLetterQueue`, in
//!   peek-lock (unsettled) or receive-and-delete (settled) mode; settlement by
//!   disposition (accepted = complete, modified = abandon / defer, rejected with
//!   `com.microsoft:dead-letter` = dead-letter); sessions through the
//!   `com.microsoft:session-filter`.
//! * `{entity}/$management`: renew-lock, peek, schedule / cancel, receive by
//!   sequence number, update-disposition, session state and lock renewal, list
//!   sessions, and rule management.

use crate::filter::{Correlation, Filter, Rule};
use crate::store::{now, schedule, Addr, ErrKind, ReceiveMode, Res, SbError, SbState, Settle};
use amqp::{AmqpError, Body, Broker, ConnInfo, Handler, LinkId, LinkInfo, LinkReply, Message, OutDelivery, Outcome, Value};
use engine::InMemoryEngine;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::Notify;
use uuid::Uuid;

const BATCH_FORMAT: u32 = 0x8001_3700;
const DOTNET_EPOCH_TICKS: i64 = 621_355_968_000_000_000;

pub struct SbBroker {
    pub engine: Arc<InMemoryEngine>,
}

impl Broker for SbBroker {
    fn connect(&self, info: &ConnInfo, wake: Arc<Notify>) -> Box<dyn Handler> {
        self.engine.state::<SbState>().lock().add_waiter(&wake);
        Box::new(SbConn {
            engine: self.engine.clone(),
            namespace: info.host.as_deref().and_then(namespace_from_host),
            tokens: vec![],
            links: HashMap::new(),
            replies: HashMap::new(),
            errors: vec![],
            owners: HashSet::new(),
            tag: 0,
            _wake: wake,
        })
    }
}

/// `ns.servicebus.windows.net` → `ns`; other hosts use the default namespace.
fn namespace_from_host(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    (labels.len() > 2 && labels[1] == "servicebus").then(|| labels[0].to_string())
}

struct Token {
    /// Entity path the audience names ("" for the whole namespace), lowercase.
    path: String,
    expires: i64,
    /// Empty for Entra tokens (no data-plane RBAC in the emulator): all rights.
    rights: Vec<String>,
    scope: Option<String>,
}

enum Kind {
    CbsRequest,
    MgmtRequest(Addr),
    /// A client receiver for request/response replies on a node (`$cbs`, `x/$management`).
    Reply { node: String, address: String },
    Sender(String),
    Receiver { addr: Addr, mode: ReceiveMode, session: Option<String>, owner: u64 },
}

struct SbConn {
    engine: Arc<InMemoryEngine>,
    namespace: Option<String>,
    tokens: Vec<Token>,
    links: HashMap<LinkId, Kind>,
    replies: HashMap<LinkId, VecDeque<Message>>,
    errors: Vec<(LinkId, AmqpError)>,
    owners: HashSet<u64>,
    tag: u64,
    _wake: Arc<Notify>,
}

fn amqp_err(e: SbError) -> AmqpError {
    AmqpError::new(e.condition(), e.message)
}

fn ticks(ms: i64) -> i64 {
    ms * 10_000 + DOTNET_EPOCH_TICKS
}

/// The entity a token audience or signed resource grants access to, lowercase:
/// sub-queues and nodes (`q/$DeadLetterQueue`, `q/$management`) grant their entity.
pub(crate) fn granted_path(uri: &str) -> String {
    let uri = uri.split(['?', '#']).next().unwrap_or("");
    let raw = node_of(uri);
    let raw = raw.strip_suffix("/$management").or_else(|| raw.strip_suffix("/$cbs")).unwrap_or(&raw).to_string();
    Addr::parse(&raw).map(|a| a.path()).unwrap_or(raw).to_ascii_lowercase()
}

/// Strip `amqps://host/` and a trailing `/$management` / `/$cbs`.
fn node_of(address: &str) -> String {
    crate::store::entity_name_from_uri(address)
}

impl SbConn {
    fn ns(&self) -> String {
        self.namespace.clone().unwrap_or_else(|| emulator_server::BARE_HOST_RESOURCE.to_string())
    }

    fn auth_enabled(&self) -> bool {
        emulator_server::router::authenticator(&self.engine).enabled()
    }

    /// Whether the connection holds a token for `path` with `right`.
    fn authorize(&self, path: &str, right: &str) -> Res<()> {
        if !self.auth_enabled() {
            return Ok(());
        }
        let p = path.to_ascii_lowercase();
        let now = now();
        let ok = self.tokens.iter().any(|t| {
            t.expires > now
                && (t.path.is_empty() || p == t.path || p.starts_with(&format!("{}/", t.path)))
                && t.scope.as_ref().is_none_or(|s| p == s.to_ascii_lowercase() || p.starts_with(&format!("{}/", s.to_ascii_lowercase())))
                && (t.rights.is_empty() || t.rights.iter().any(|r| r.eq_ignore_ascii_case(right) || r.eq_ignore_ascii_case("Manage")))
        });
        if ok {
            Ok(())
        } else {
            Err(SbError::new(ErrKind::Unauthorized, format!("Unauthorized access. '{right}' claim(s) are required to perform this operation. Resource: 'sb://{}/{path}'.", self.ns())))
        }
    }

    fn put_token(&mut self, req: &Message) -> (i32, String) {
        let audience = req.app_property("name").and_then(Value::as_str).unwrap_or("").to_string();
        let kind = req.app_property("type").and_then(Value::as_str).unwrap_or("").to_string();
        let token = req.body_value().as_str().unwrap_or("").to_string();
        // Audiences may name a sub-queue or a node (`q/$DeadLetterQueue`, `q/$management`):
        // what they grant is the entity.
        let path = granted_path(&audience);
        if self.namespace.is_none() {
            if let Some(ns) = audience.split_once("://").and_then(|(_, r)| namespace_from_host(r.split('/').next().unwrap_or(""))) {
                self.namespace = Some(ns);
            }
        }
        if kind == "jwt" && !token.trim_start().starts_with("SharedAccessSignature") {
            let auth = emulator_server::router::authenticator(&self.engine);
            return match auth.issuer().verify(&token) {
                Ok(claims) => {
                    let aud = claims.audience().trim_end_matches('/').to_string();
                    if !emulator_server::auth::allowed_audiences(emulator_server::routing::RouteKey::ServiceBus).iter().any(|a| a.trim_end_matches('/') == aud) {
                        return (401, format!("The token audience '{aud}' is not valid for Service Bus."));
                    }
                    let expires = claims.raw.get("exp").and_then(serde_json::Value::as_i64).map(|e| e * 1000).unwrap_or(i64::MAX);
                    self.tokens.push(Token { path, expires, rights: vec![], scope: None });
                    (202, "Accepted".into())
                }
                Err(e) => (401, e),
            };
        }
        let keys = emulator_server::router::keys(&self.engine);
        let keys = keys.lock();
        match emulator_server::auth::other::verify_servicebus_token(&token, &self.ns(), &keys) {
            Ok(grant) => {
                let expires = token.split("se=").nth(1).and_then(|s| s.split('&').next()).and_then(|s| s.parse::<i64>().ok()).map(|s| s * 1000).unwrap_or(i64::MAX);
                // The token's own resource bounds what it covers.
                let signed = granted_path(&grant.resource);
                let path = if crate::within(&path, &signed) { path } else { signed };
                self.tokens.push(Token { path, expires, rights: grant.rights, scope: grant.scope });
                (202, "Accepted".into())
            }
            Err(e) => (401, e.message),
        }
    }

    fn reply_link(&self, node: &str, reply_to: Option<&str>) -> Option<LinkId> {
        let mut candidates: Vec<(&LinkId, &String)> = self
            .links
            .iter()
            .filter_map(|(id, k)| match k {
                Kind::Reply { node: n, address } if n.eq_ignore_ascii_case(node) => Some((id, address)),
                _ => None,
            })
            .collect();
        candidates.sort_by_key(|(id, _)| **id);
        if let Some(rt) = reply_to {
            if let Some((id, _)) = candidates.iter().find(|(_, a)| a.as_str() == rt) {
                return Some(**id);
            }
        }
        candidates.first().map(|(id, _)| **id)
    }

    #[allow(clippy::too_many_arguments)]
    fn respond(&mut self, node: &str, req: &Message, status: i32, description: &str, condition: Option<&str>, body: Value, cbs: bool) {
        let mut resp = Message::with_value(body);
        resp.properties.set_correlation_id(req.properties.message_id().clone());
        if cbs {
            resp.set_app_property("status-code", Value::Int(status));
            resp.set_app_property("status-description", Value::str(description));
        } else {
            resp.set_app_property("statusCode", Value::Int(status));
            resp.set_app_property("statusDescription", Value::str(description));
            if let Some(c) = condition {
                resp.set_app_property("errorCondition", Value::sym(c));
            }
        }
        let reply_to = req.properties.reply_to().as_str().map(str::to_string);
        if let Some(link) = self.reply_link(node, reply_to.as_deref()) {
            self.replies.entry(link).or_default().push_back(resp);
        }
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut SbState, &str) -> T) -> T {
        let st = self.engine.state::<SbState>();
        let mut st = st.lock();
        let ns = self.ns();
        f(&mut st, &ns)
    }

    fn mgmt(&mut self, addr: &Addr, req: &Message) -> Res<(i32, Value)> {
        let op = req.app_property("operation").and_then(Value::as_str).unwrap_or("").to_string();
        let body = req.body_value().clone();
        let get = |k: &str| body.get(k).cloned().unwrap_or(Value::Null);
        let right = match op.as_str() {
            "com.microsoft:schedule-message" | "com.microsoft:cancel-scheduled-message" => "Send",
            "com.microsoft:add-rule" | "com.microsoft:remove-rule" | "com.microsoft:enumerate-rules" => "Manage",
            _ => "Listen",
        };
        self.authorize(&addr.path(), right)?;
        let session = get("session-id").as_str().map(str::to_string);
        let uuids = |v: &Value| -> Vec<Uuid> { v.as_list().map(|l| l.iter().filter_map(|x| match x { Value::Uuid(u) => Some(Uuid::from_bytes(*u)), _ => None }).collect()).unwrap_or_default() };
        let longs = |v: &Value| -> Vec<i64> { v.as_list().map(|l| l.iter().filter_map(Value::as_i64).collect()).unwrap_or_default() };
        let owners = self.owners.clone();
        let mgmt_owner = self.with_state(|st, _| st.owner());
        self.owners.insert(mgmt_owner);
        let result = self.with_state(|st, ns| -> Res<(i32, Value)> {
            st.ns(ns).maintain();
            match op.as_str() {
                "com.microsoft:renew-lock" => {
                    let e = st.ns(ns).store_entity(addr)?;
                    let mut out = vec![];
                    for t in uuids(&get("lock-tokens")) {
                        out.push(Value::Timestamp(e.store.renew(&e.desc, t)?));
                    }
                    Ok((200, Value::Map(vec![(Value::str("expirations"), Value::Array(out))])))
                }
                "com.microsoft:peek-message" => {
                    let from = get("from-sequence-number").as_i64().unwrap_or(1);
                    let n = get("message-count").as_i64().unwrap_or(1).max(1) as usize;
                    let e = st.ns(ns).store_entity(addr)?;
                    let msgs = e.store.peek(from, n, session.as_deref(), addr.dlq());
                    if msgs.is_empty() {
                        return Ok((204, Value::Null));
                    }
                    let list = msgs.into_iter().map(|m| Value::Map(vec![(Value::str("message"), Value::Binary(m.encode()))])).collect();
                    Ok((200, Value::Map(vec![(Value::str("messages"), Value::List(list))])))
                }
                "com.microsoft:schedule-message" => {
                    let Addr::Entity { name, .. } = addr else { return Err(SbError::new(ErrKind::NotAllowed, "Messages are scheduled on a queue or topic.")) };
                    let mut msgs = vec![];
                    for item in get("messages").as_list().cloned().unwrap_or_default() {
                        let bytes = item.get("message").and_then(Value::as_bytes).unwrap_or(&[]);
                        let m = Message::decode(bytes).map_err(|e| SbError::new(ErrKind::Argument, e.to_string()))?;
                        let at = m.annotation("x-opt-scheduled-enqueue-time").and_then(Value::as_i64).unwrap_or_else(now);
                        msgs.push((m, at));
                    }
                    let seqs = schedule(st.ns(ns), name, msgs)?;
                    Ok((200, Value::Map(vec![(Value::str("sequence-numbers"), Value::Array(seqs.into_iter().map(Value::Long).collect()))])))
                }
                "com.microsoft:cancel-scheduled-message" => {
                    let seqs = longs(&get("sequence-numbers"));
                    let n = st.ns(ns);
                    match addr {
                        Addr::Entity { name, .. } if n.is_topic(name) => {
                            let t = n.topics.get_mut(&name.to_ascii_lowercase()).expect("topic");
                            for s in t.subs.values_mut() {
                                let _ = s.store.cancel_scheduled(&seqs.iter().copied().filter(|q| s.store.active.contains_key(q)).collect::<Vec<_>>());
                            }
                            Ok((200, Value::Map(vec![])))
                        }
                        _ => {
                            n.store_entity(addr)?.store.cancel_scheduled(&seqs)?;
                            Ok((200, Value::Map(vec![])))
                        }
                    }
                }
                "com.microsoft:receive-by-sequence-number" => {
                    let mode = if get("receiver-settle-mode").as_u64() == Some(0) { ReceiveMode::ReceiveAndDelete } else { ReceiveMode::PeekLock };
                    let e = st.ns(ns).store_entity(addr)?;
                    let got = e.store.receive_deferred(&e.desc, mgmt_owner, &longs(&get("sequence-numbers")), mode, session.as_deref())?;
                    let list = got
                        .into_iter()
                        .map(|d| {
                            let mut m = vec![(Value::str("message"), Value::Binary(d.message.encode()))];
                            if let Some(t) = d.token {
                                m.push((Value::str("lock-token"), Value::Uuid(*t.as_bytes())));
                            }
                            Value::Map(m)
                        })
                        .collect();
                    Ok((200, Value::Map(vec![(Value::str("messages"), Value::List(list))])))
                }
                "com.microsoft:update-disposition" => {
                    let status = get("disposition-status").as_str().unwrap_or("").to_string();
                    let props = get("properties-to-modify").as_map().cloned().unwrap_or_default();
                    let how = match status.as_str() {
                        "completed" => Settle::Complete,
                        "abandoned" => Settle::Abandon(props),
                        "defered" | "deferred" => Settle::Defer(props),
                        "suspended" => Settle::DeadLetter {
                            reason: get("deadletter-reason").as_str().map(str::to_string),
                            description: get("deadletter-description").as_str().map(str::to_string),
                            properties: props,
                        },
                        other => return Err(SbError::new(ErrKind::Argument, format!("Unknown disposition status '{other}'."))),
                    };
                    let path = addr.path();
                    let e = st.ns(ns).store_entity(addr)?;
                    for t in uuids(&get("lock-tokens")) {
                        e.store.settle(&e.desc, t, how.clone(), &path)?;
                    }
                    Ok((200, Value::Map(vec![])))
                }
                "com.microsoft:renew-session-lock" | "com.microsoft:get-session-state" | "com.microsoft:set-session-state" => {
                    let id = session.clone().ok_or_else(|| SbError::new(ErrKind::Argument, "session-id is required."))?;
                    let owner = session_owner(&owners, st, ns, addr, &id)?;
                    let e = st.ns(ns).store_entity(addr)?;
                    match op.as_str() {
                        "com.microsoft:renew-session-lock" => Ok((200, Value::Map(vec![(Value::str("expiration"), Value::Timestamp(e.store.renew_session(&e.desc, owner, &id)?))]))),
                        "com.microsoft:get-session-state" => {
                            let s = e.store.session_state(owner, &id)?;
                            Ok((200, Value::Map(vec![(Value::str("session-state"), s.map(Value::Binary).unwrap_or(Value::Null))])))
                        }
                        _ => {
                            let state = match get("session-state") {
                                Value::Binary(b) => Some(b),
                                Value::Null => None,
                                other => other.as_str().map(|s| s.as_bytes().to_vec()),
                            };
                            e.store.set_session_state(owner, &id, state)?;
                            Ok((200, Value::Map(vec![])))
                        }
                    }
                }
                "com.microsoft:get-message-sessions" => {
                    let since = get("last-updated-time").as_i64().unwrap_or(0);
                    let skip = get("skip").as_i64().unwrap_or(0).max(0) as usize;
                    let top = get("top").as_i64().unwrap_or(i32::MAX as i64).max(0) as usize;
                    let e = st.ns(ns).store_entity(addr)?;
                    let ids: Vec<Value> = e.store.session_ids(since).into_iter().skip(skip).take(top).map(Value::String).collect();
                    if ids.is_empty() {
                        return Ok((204, Value::Null));
                    }
                    let n = ids.len();
                    Ok((200, Value::Map(vec![(Value::str("skip"), Value::Int((skip + n) as i32)), (Value::str("sessions-ids"), Value::Array(ids))])))
                }
                "com.microsoft:add-rule" => {
                    let name = get("rule-name").as_str().unwrap_or("").to_string();
                    let rule = rule_from_amqp(&name, &get("rule-description"))?;
                    let e = st.ns(ns).store_entity(addr)?;
                    if e.rules.iter().any(|r| r.name.eq_ignore_ascii_case(&name)) {
                        return Err(SbError::new(ErrKind::Conflict, format!("The rule '{name}' already exists.")));
                    }
                    e.rules.push(rule);
                    Ok((200, Value::Map(vec![])))
                }
                "com.microsoft:remove-rule" => {
                    let name = get("rule-name").as_str().unwrap_or("").to_string();
                    let e = st.ns(ns).store_entity(addr)?;
                    let before = e.rules.len();
                    e.rules.retain(|r| !r.name.eq_ignore_ascii_case(&name));
                    if e.rules.len() == before {
                        return Err(SbError::new(ErrKind::MessageNotFound, format!("The rule '{name}' was not found.")));
                    }
                    Ok((200, Value::Map(vec![])))
                }
                "com.microsoft:enumerate-rules" => {
                    let skip = get("skip").as_i64().unwrap_or(0).max(0) as usize;
                    let top = get("top").as_i64().unwrap_or(i32::MAX as i64).max(0) as usize;
                    let e = st.ns(ns).store_entity(addr)?;
                    let rules: Vec<Value> = e.rules.iter().skip(skip).take(top).map(|r| Value::Map(vec![(Value::str("rule-description"), rule_to_amqp(r))])).collect();
                    if rules.is_empty() {
                        return Ok((204, Value::Null));
                    }
                    Ok((200, Value::Map(vec![(Value::str("rules"), Value::List(rules))])))
                }
                other => Err(SbError::new(ErrKind::NotAllowed, format!("The management operation '{other}' is not supported."))),
            }
        });
        self.with_state(|st, _| st.wake_all());
        result
    }

    fn next_tag(&mut self) -> Vec<u8> {
        self.tag += 1;
        self.tag.to_be_bytes().to_vec()
    }
}

/// The receiver on this connection that holds session `id`.
fn session_owner(owners: &HashSet<u64>, st: &mut SbState, ns: &str, addr: &Addr, id: &str) -> Res<u64> {
    let e = st.ns(ns).store_entity(addr)?;
    e.store
        .sessions
        .get(id)
        .and_then(|s| s.lock)
        .map(|(o, _)| o)
        .filter(|o| owners.contains(o))
        .ok_or_else(|| SbError::new(ErrKind::SessionLockLost, format!("The session lock has expired on the MessageSession '{id}'. Accept a new MessageSession.")))
}

fn rule_from_amqp(name: &str, d: &Value) -> Res<Rule> {
    let s = |m: &Value, k: &str| m.get(k).and_then(Value::as_str).map(str::to_string);
    let filter = if let Some(sql) = d.get("sql-filter") {
        Filter::Sql(s(sql, "expression").unwrap_or_default())
    } else if let Some(c) = d.get("correlation-filter") {
        Filter::Correlation(Correlation {
            correlation_id: s(c, "correlation-id"),
            message_id: s(c, "message-id"),
            to: s(c, "to"),
            reply_to: s(c, "reply-to"),
            subject: s(c, "label"),
            session_id: s(c, "session-id"),
            reply_to_session_id: s(c, "reply-to-session-id"),
            content_type: s(c, "content-type"),
            properties: c.get("properties").and_then(Value::as_map).map(|m| m.iter().filter_map(|(k, v)| k.as_str().map(|k| (k.to_string(), v.clone()))).collect()).unwrap_or_default(),
        })
    } else {
        Filter::True
    };
    let action = d.get("sql-rule-action").and_then(|a| s(a, "expression"));
    let rule = Rule { name: name.to_string(), filter, action, created: now() };
    rule.validate().map_err(|e| SbError::new(ErrKind::Argument, e))?;
    Ok(rule)
}

fn rule_to_amqp(r: &Rule) -> Value {
    const RULE: u64 = 0x0000_0137_0000_0004;
    const EMPTY_ACTION: u64 = 0x0000_0137_0000_0005;
    const SQL_ACTION: u64 = 0x0000_0137_0000_0006;
    const SQL: u64 = 0x0000_0137_0000_0006;
    const TRUE: u64 = 0x0000_0137_0000_0007;
    const FALSE: u64 = 0x0000_0137_0000_0008;
    const CORRELATION: u64 = 0x0000_0137_0000_0009;
    let opt = |o: &Option<String>| o.clone().map(Value::String).unwrap_or(Value::Null);
    let filter = match &r.filter {
        Filter::True => Value::described(TRUE, Value::List(vec![Value::str("1=1"), Value::Int(20)])),
        Filter::False => Value::described(FALSE, Value::List(vec![Value::str("1=0"), Value::Int(20)])),
        Filter::Sql(e) => Value::described(SQL, Value::List(vec![Value::String(e.clone()), Value::Int(20)])),
        Filter::Correlation(c) => Value::described(
            CORRELATION,
            Value::List(vec![
                opt(&c.correlation_id),
                opt(&c.message_id),
                opt(&c.to),
                opt(&c.reply_to),
                opt(&c.subject),
                opt(&c.session_id),
                opt(&c.reply_to_session_id),
                opt(&c.content_type),
                Value::Map(c.properties.iter().map(|(k, v)| (Value::String(k.clone()), v.clone())).collect()),
            ]),
        ),
    };
    let action = match &r.action {
        Some(a) => Value::described(SQL_ACTION, Value::List(vec![Value::String(a.clone()), Value::Int(20)])),
        None => Value::described(EMPTY_ACTION, Value::List(vec![])),
    };
    Value::described(RULE, Value::List(vec![filter, action, Value::String(r.name.clone()), Value::Timestamp(r.created)]))
}

/// The session id a receiver asked for: `Some(Some(id))`, `Some(None)` for the
/// next available session, `None` when the link is not a session receiver.
fn session_filter(link: &LinkInfo) -> Option<Option<String>> {
    link.filters()?.iter().find(|(k, _)| k.as_str() == Some("com.microsoft:session-filter")).map(|(_, v)| v.inner().as_str().map(str::to_string))
}

impl Handler for SbConn {
    fn open(&mut self, hostname: Option<&str>) -> Result<(), AmqpError> {
        if self.namespace.is_none() {
            self.namespace = hostname.and_then(namespace_from_host);
        }
        Ok(())
    }

    fn attach(&mut self, link: &LinkInfo) -> Result<LinkReply, AmqpError> {
        let address = if link.client_receives { link.source_address() } else { link.target_address() }.unwrap_or("").to_string();
        let node = node_of(&address);
        let lower = node.to_ascii_lowercase();
        // Request / response nodes.
        if lower == "$cbs" || lower.ends_with("/$management") || lower == "$management" {
            if link.client_receives {
                let reply_address = link.target_address().unwrap_or("").to_string();
                self.links.insert(link.id, Kind::Reply { node: lower, address: reply_address });
            } else if lower == "$cbs" {
                self.links.insert(link.id, Kind::CbsRequest);
            } else {
                let entity = node[..node.len() - "/$management".len().min(node.len())].to_string();
                let addr = Addr::parse(&entity).ok_or_else(|| AmqpError::new("amqp:not-found", format!("'{entity}' is not a messaging entity.")))?;
                let exists = self.with_state(|st, ns| st.ns(ns).exists(&addr));
                if !exists {
                    return Err(AmqpError::new("amqp:not-found", format!("The messaging entity 'sb://{}/{entity}' could not be found.", self.ns())));
                }
                self.links.insert(link.id, Kind::MgmtRequest(addr));
            }
            return Ok(LinkReply::default());
        }
        let addr = Addr::parse(&node).ok_or_else(|| AmqpError::new("amqp:not-found", format!("'{node}' is not a messaging entity.")))?;
        if !link.client_receives {
            let Addr::Entity { name, dlq: false } = &addr else {
                return Err(AmqpError::new("amqp:not-allowed", "Messages can only be sent to a queue or a topic."));
            };
            self.authorize(name, "Send").map_err(amqp_err)?;
            let exists = self.with_state(|st, ns| st.ns(ns).exists(&addr));
            if !exists {
                return Err(AmqpError::new("amqp:not-found", format!("The messaging entity 'sb://{}/{name}' could not be found.", self.ns())));
            }
            self.links.insert(link.id, Kind::Sender(name.clone()));
            return Ok(LinkReply::default());
        }
        self.authorize(&addr.path(), "Listen").map_err(amqp_err)?;
        let mode = if link.snd_settle_mode == 1 { ReceiveMode::ReceiveAndDelete } else { ReceiveMode::PeekLock };
        let wanted = session_filter(link);
        let result = self.with_state(|st, ns| -> Res<(u64, Option<(String, i64)>)> {
            let owner = st.owner();
            let n = st.ns(ns);
            if let Addr::Entity { name, .. } = &addr {
                if n.is_topic(name) {
                    return Err(SbError::new(ErrKind::NotAllowed, format!("'{name}' is a topic: receive from one of its subscriptions.")));
                }
            }
            n.maintain();
            let e = n.store_entity(&addr)?;
            let sessionful = e.desc.flag("RequiresSession") && !addr.dlq();
            match (&wanted, sessionful) {
                (Some(id), true) => Ok((owner, Some(e.store.accept_session(&e.desc, owner, id.as_deref())?))),
                (Some(_), false) => Err(SbError::new(ErrKind::NotAllowed, format!("It is not possible for an entity that does not require sessions ('{}') to create a sessionful receiver.", addr.path()))),
                (None, true) => Err(SbError::new(ErrKind::NotAllowed, format!("It is not possible for an entity that requires sessions ('{}') to create a non-sessionful message receiver.", addr.path()))),
                (None, false) => Ok((owner, None)),
            }
        });
        let (owner, session) = result.map_err(amqp_err)?;
        self.owners.insert(owner);
        let mut reply = LinkReply::default();
        if let Some((id, until)) = &session {
            // Echo the source with the session that was locked.
            let mut src = link.source.inner().as_list().cloned().unwrap_or_default();
            while src.len() < 8 {
                src.push(Value::Null);
            }
            src[7] = Value::Map(vec![(Value::sym("com.microsoft:session-filter"), Value::String(id.clone()))]);
            reply.source = Some(Value::described(amqp::conn::SOURCE, Value::List(src)));
            reply.properties = vec![(Value::sym("com.microsoft:locked-until-utc"), Value::Long(ticks(*until)))];
        }
        self.links.insert(link.id, Kind::Receiver { addr, mode, session: session.map(|(id, _)| id), owner });
        Ok(reply)
    }

    fn transfer(&mut self, link: LinkId, format: u32, payload: Vec<u8>, _settled: bool) -> Option<Outcome> {
        let reject = |e: SbError| Some(Outcome::Rejected(Some(amqp_err(e))));
        match self.links.get(&link) {
            Some(Kind::CbsRequest) => {
                let Ok(req) = Message::decode(&payload) else { return Some(Outcome::Accepted) };
                let (status, desc) = if req.app_property("operation").and_then(Value::as_str) == Some("put-token") { self.put_token(&req) } else { (400, "Unsupported operation.".into()) };
                self.respond("$cbs", &req, status, &desc, None, Value::Null, true);
                Some(Outcome::Accepted)
            }
            Some(Kind::MgmtRequest(addr)) => {
                let addr = addr.clone();
                let Ok(req) = Message::decode(&payload) else { return Some(Outcome::Accepted) };
                let node = format!("{}/$management", addr.path()).to_ascii_lowercase();
                let node = self.links.values().find_map(|k| match k {
                    Kind::Reply { node: n, .. } if n.eq_ignore_ascii_case(&node) || n.ends_with("/$management") && Addr::parse(&n[..n.len() - 12]).as_ref() == Some(&addr) => Some(n.clone()),
                    _ => None,
                }).unwrap_or(node);
                match self.mgmt(&addr, &req) {
                    Ok((status, body)) => self.respond(&node, &req, status, if status == 204 { "No Content" } else { "OK" }, None, body, false),
                    Err(e) => {
                        let status = e.status() as i32;
                        self.respond(&node, &req, status, &e.message, Some(e.condition()), Value::Null, false)
                    }
                }
                Some(Outcome::Accepted)
            }
            Some(Kind::Sender(name)) => {
                let name = name.clone();
                if let Err(e) = self.authorize(&name, "Send") {
                    return reject(e);
                }
                let msgs = if format == BATCH_FORMAT {
                    match Message::decode(&payload) {
                        Ok(batch) => match batch.body {
                            Body::Data(parts) => parts.iter().filter_map(|p| Message::decode(p).ok()).collect(),
                            _ => vec![],
                        },
                        Err(e) => return reject(SbError::new(ErrKind::Argument, e.to_string())),
                    }
                } else {
                    match Message::decode(&payload) {
                        Ok(m) => vec![m],
                        Err(e) => return reject(SbError::new(ErrKind::Argument, e.to_string())),
                    }
                };
                let result = self.with_state(|st, ns| {
                    let n = st.ns(ns);
                    let mut r = Ok(());
                    for m in msgs {
                        if let Err(e) = n.send(&name, m, 0) {
                            r = Err(e);
                            break;
                        }
                    }
                    st.wake_all();
                    r
                });
                match result {
                    Ok(()) => Some(Outcome::Accepted),
                    Err(e) => reject(e),
                }
            }
            _ => Some(Outcome::Rejected(Some(AmqpError::new("amqp:not-allowed", "This link does not accept messages.")))),
        }
    }

    fn pull(&mut self, link: LinkId, credit: u32) -> Vec<OutDelivery> {
        match self.links.get(&link) {
            Some(Kind::Reply { .. }) => {
                let mut out = vec![];
                let queue = self.replies.entry(link).or_default();
                let mut msgs = vec![];
                while out.len() + msgs.len() < credit as usize {
                    match queue.pop_front() {
                        Some(m) => msgs.push(m),
                        None => break,
                    }
                }
                for m in msgs {
                    out.push(OutDelivery { tag: self.next_tag(), payload: m.encode(), settled: true });
                }
                out
            }
            Some(Kind::Receiver { addr, mode, session, owner }) => {
                let (addr, mode, session, owner) = (addr.clone(), *mode, session.clone(), *owner);
                let result = self.with_state(|st, ns| -> Res<Vec<crate::store::Delivered>> {
                    let n = st.ns(ns);
                    n.maintain();
                    let e = n.store_entity(&addr)?;
                    if let Some(id) = &session {
                        if !e.store.sessions.get(id).is_some_and(|s| s.lock.is_some_and(|(o, _)| o == owner)) {
                            return Err(SbError::new(ErrKind::SessionLockLost, format!("The session lock has expired on the MessageSession '{id}'. Accept a new MessageSession.")));
                        }
                    }
                    if matches!(e.desc.get("Status"), "Disabled" | "ReceiveDisabled") {
                        return Ok(vec![]);
                    }
                    Ok(e.store.receive(&e.desc, owner, credit as usize, mode, session.as_deref(), addr.dlq()))
                });
                match result {
                    Ok(got) => got
                        .into_iter()
                        .map(|d| OutDelivery {
                            tag: d.token.map(|t| t.to_bytes_le().to_vec()).unwrap_or_else(|| Uuid::new_v4().to_bytes_le().to_vec()),
                            payload: d.message.encode(),
                            settled: mode == ReceiveMode::ReceiveAndDelete,
                        })
                        .collect(),
                    Err(e) => {
                        self.errors.push((link, amqp_err(e)));
                        vec![]
                    }
                }
            }
            _ => vec![],
        }
    }

    fn settle(&mut self, link: LinkId, tag: &[u8], outcome: Option<Outcome>) -> Option<Outcome> {
        let Some(Kind::Receiver { addr, mode: ReceiveMode::PeekLock, .. }) = self.links.get(&link) else { return None };
        let addr = addr.clone();
        let Ok(bytes) = <[u8; 16]>::try_from(tag) else { return None };
        let token = Uuid::from_bytes_le(bytes);
        let how = match outcome? {
            Outcome::Accepted => Settle::Complete,
            // A prefetched message handed back unprocessed: not a delivery attempt.
            // Any `modified` without undeliverable-here is an abandon (the .NET SDK
            // leaves delivery-failed unset; the Python SDK sets it), and counts.
            Outcome::Released => Settle::Release,
            Outcome::Modified { undeliverable_here: true, annotations, .. } => Settle::Defer(annotations),
            Outcome::Modified { annotations, .. } => Settle::Abandon(annotations),
            Outcome::Rejected(err) => {
                let info = err.as_ref().map(|e| e.info.clone()).unwrap_or_default();
                let get = |k: &str| info.iter().find(|(key, _)| key.as_str() == Some(k)).and_then(|(_, v)| v.as_str()).map(str::to_string);
                Settle::DeadLetter { reason: get("DeadLetterReason"), description: get("DeadLetterErrorDescription").or_else(|| err.as_ref().map(|e| e.description.clone()).filter(|d| !d.is_empty())), properties: vec![] }
            }
        };
        // A successful dead-letter is confirmed as `rejected` without an error.
        let confirm = matches!(how, Settle::DeadLetter { .. }).then_some(Outcome::Rejected(None));
        let result = self.with_state(|st, ns| {
            let path = addr.path();
            let r = st.ns(ns).store_entity(&addr).and_then(|e| e.store.settle(&e.desc, token, how, &path));
            st.wake_all();
            r
        });
        match result {
            Ok(()) => confirm,
            Err(e) => Some(Outcome::Rejected(Some(amqp_err(e)))),
        }
    }

    fn detach(&mut self, link: LinkId) {
        if let Some(Kind::Receiver { addr, owner, .. }) = self.links.remove(&link) {
            self.with_state(|st, ns| {
                if let Ok(e) = st.ns(ns).store_entity(&addr) {
                    e.store.release(owner);
                }
                st.wake_all();
            });
        }
        self.replies.remove(&link);
    }

    fn take_link_errors(&mut self) -> Vec<(LinkId, AmqpError)> {
        let errs = std::mem::take(&mut self.errors);
        for (id, _) in &errs {
            self.detach(*id);
        }
        errs
    }
}
