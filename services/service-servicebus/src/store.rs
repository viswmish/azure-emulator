// SPDX-License-Identifier: CC0-1.0

//! Namespaces, entities and messages: the broker semantics both the AMQP and the
//! HTTP front ends use.
//!
//! * Queues and subscriptions hold messages in sequence order. A message is
//!   active, deferred or scheduled; peek-lock receives lock it for the entity's
//!   lock duration, and an expired lock or an abandon makes it available again
//!   with one more delivery; past `MaxDeliveryCount` it is dead-lettered.
//! * Expired messages (header TTL or `DefaultMessageTimeToLive`) are dropped or
//!   dead-lettered (`DeadLetteringOnMessageExpiration`).
//! * Session-enabled entities hand out messages one session at a time, under a
//!   session lock, with per-session state.
//! * Topics copy each message to every subscription whose rules match, applying
//!   rule actions; `ForwardTo` and `ForwardDeadLetteredMessagesTo` chain entities;
//!   duplicate detection drops repeated message ids inside the window.

use crate::duration;
use crate::filter::{Rule, SysProps};
use amqp::{Header, Message, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Weak};
use tokio::sync::Notify;
use uuid::Uuid;

pub fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// ---------------------------------------------------------------------------
// Errors.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    NotFound,
    MessageNotFound,
    LockLost,
    SessionLockLost,
    SessionCannotBeLocked,
    NotAllowed,
    Argument,
    Conflict,
    Disabled,
    Unauthorized,
    QuotaExceeded,
    SizeExceeded,
    Timeout,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SbError {
    pub kind: ErrKind,
    pub message: String,
}

impl SbError {
    pub fn new(kind: ErrKind, message: impl Into<String>) -> Self {
        SbError { kind, message: message.into() }
    }
    pub fn condition(&self) -> &'static str {
        match self.kind {
            ErrKind::NotFound => "amqp:not-found",
            ErrKind::MessageNotFound => "com.microsoft:message-not-found",
            ErrKind::LockLost => "com.microsoft:message-lock-lost",
            ErrKind::SessionLockLost => "com.microsoft:session-lock-lost",
            ErrKind::SessionCannotBeLocked => "com.microsoft:session-cannot-be-locked",
            ErrKind::NotAllowed => "amqp:not-allowed",
            ErrKind::Argument => "com.microsoft:argument-error",
            ErrKind::Conflict => "com.microsoft:entity-already-exists",
            ErrKind::Disabled => "com.microsoft:entity-disabled",
            ErrKind::Unauthorized => "amqp:unauthorized-access",
            ErrKind::QuotaExceeded => "amqp:resource-limit-exceeded",
            ErrKind::SizeExceeded => "amqp:link:message-size-exceeded",
            ErrKind::Timeout => "com.microsoft:timeout",
        }
    }
    pub fn status(&self) -> u16 {
        match self.kind {
            ErrKind::NotFound | ErrKind::MessageNotFound => 404,
            ErrKind::LockLost | ErrKind::SessionLockLost => 410,
            ErrKind::SessionCannotBeLocked | ErrKind::Conflict => 409,
            ErrKind::NotAllowed | ErrKind::Disabled => 400,
            ErrKind::Argument => 400,
            ErrKind::Unauthorized => 401,
            ErrKind::QuotaExceeded => 403,
            ErrKind::SizeExceeded => 413,
            ErrKind::Timeout => 408,
        }
    }
    fn not_found(what: &str) -> Self {
        SbError::new(ErrKind::NotFound, format!("The messaging entity '{what}' could not be found."))
    }
    fn lock_lost() -> Self {
        SbError::new(ErrKind::LockLost, "The lock supplied is invalid. Either the lock expired, or the message has already been removed from the queue.")
    }
}

pub type Res<T> = Result<T, SbError>;

// ---------------------------------------------------------------------------
// Entity descriptions.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Queue,
    Topic,
    Subscription,
}

/// An entity's settings, by their ATOM (PascalCase) names; ARM uses the same
/// names in camelCase.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Desc(pub BTreeMap<String, String>);

/// Settings each kind of entity has, in the order the service writes them, with defaults.
pub fn settings(kind: Kind) -> &'static [(&'static str, &'static str)] {
    match kind {
        Kind::Queue => &[
            ("LockDuration", "PT1M"),
            ("MaxSizeInMegabytes", "1024"),
            ("RequiresDuplicateDetection", "false"),
            ("RequiresSession", "false"),
            ("DefaultMessageTimeToLive", duration::MAX),
            ("DeadLetteringOnMessageExpiration", "false"),
            ("DuplicateDetectionHistoryTimeWindow", "PT10M"),
            ("MaxDeliveryCount", "10"),
            ("EnableBatchedOperations", "true"),
            ("IsAnonymousAccessible", "false"),
            ("Status", "Active"),
            ("ForwardTo", ""),
            ("UserMetadata", ""),
            ("SupportOrdering", "true"),
            ("AutoDeleteOnIdle", duration::MAX),
            ("EnablePartitioning", "false"),
            ("EnableExpress", "false"),
            ("ForwardDeadLetteredMessagesTo", ""),
            ("MaxMessageSizeInKilobytes", "256"),
        ],
        Kind::Topic => &[
            ("DefaultMessageTimeToLive", duration::MAX),
            ("MaxSizeInMegabytes", "1024"),
            ("RequiresDuplicateDetection", "false"),
            ("DuplicateDetectionHistoryTimeWindow", "PT10M"),
            ("EnableBatchedOperations", "true"),
            ("FilteringMessagesBeforePublishing", "false"),
            ("IsAnonymousAccessible", "false"),
            ("Status", "Active"),
            ("UserMetadata", ""),
            ("SupportOrdering", "true"),
            ("AutoDeleteOnIdle", duration::MAX),
            ("EnablePartitioning", "false"),
            ("EnableSubscriptionPartitioning", "false"),
            ("EnableExpress", "false"),
            ("MaxMessageSizeInKilobytes", "256"),
        ],
        Kind::Subscription => &[
            ("LockDuration", "PT1M"),
            ("RequiresSession", "false"),
            ("DefaultMessageTimeToLive", duration::MAX),
            ("DeadLetteringOnMessageExpiration", "false"),
            ("DeadLetteringOnFilterEvaluationExceptions", "true"),
            ("MaxDeliveryCount", "10"),
            ("EnableBatchedOperations", "true"),
            ("Status", "Active"),
            ("ForwardTo", ""),
            ("UserMetadata", ""),
            ("AutoDeleteOnIdle", duration::MAX),
            ("ForwardDeadLetteredMessagesTo", ""),
        ],
    }
}

/// Settings that are durations (written as ISO 8601).
pub const DURATIONS: &[&str] = &["LockDuration", "DefaultMessageTimeToLive", "DuplicateDetectionHistoryTimeWindow", "AutoDeleteOnIdle"];
/// Settings that cannot change after creation.
const IMMUTABLE: &[&str] = &["RequiresSession", "RequiresDuplicateDetection", "EnablePartitioning"];

impl Desc {
    pub fn defaults(kind: Kind) -> Desc {
        Desc(settings(kind).iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }
    pub fn get(&self, k: &str) -> &str {
        self.0.get(k).map(String::as_str).unwrap_or("")
    }
    pub fn flag(&self, k: &str) -> bool {
        self.get(k).eq_ignore_ascii_case("true")
    }
    pub fn ms(&self, k: &str) -> i64 {
        duration::parse(self.get(k)).unwrap_or(duration::MAX_MS)
    }
    pub fn int(&self, k: &str) -> i64 {
        self.get(k).parse().unwrap_or(0)
    }
    pub fn forward_to(&self) -> Option<String> {
        let f = self.get("ForwardTo");
        (!f.is_empty()).then(|| entity_name_from_uri(f))
    }
    pub fn forward_dlq_to(&self) -> Option<String> {
        let f = self.get("ForwardDeadLetteredMessagesTo");
        (!f.is_empty()).then(|| entity_name_from_uri(f))
    }

    /// Apply settings from a create or update; unknown names are ignored,
    /// values are checked.
    pub fn merge(&mut self, kind: Kind, incoming: &BTreeMap<String, String>, creating: bool) -> Res<()> {
        for (k, v) in incoming {
            let Some((name, _)) = settings(kind).iter().find(|(n, _)| n.eq_ignore_ascii_case(k)) else { continue };
            let mut v = v.trim().to_string();
            if DURATIONS.contains(name) {
                let ms = duration::parse(&v).ok_or_else(|| SbError::new(ErrKind::Argument, format!("The value '{v}' of {name} is not a valid duration.")))?;
                if *name == "LockDuration" && !(5_000..=300_000).contains(&ms) {
                    return Err(SbError::new(ErrKind::Argument, "LockDuration must be between 5 seconds and 5 minutes."));
                }
                v = duration::format(ms);
            }
            if *name == "MaxDeliveryCount" && v.parse::<i64>().map_or(true, |n| n < 1) {
                return Err(SbError::new(ErrKind::Argument, "MaxDeliveryCount must be at least 1."));
            }
            if *name == "Status" && !["Active", "Disabled", "SendDisabled", "ReceiveDisabled"].iter().any(|s| s.eq_ignore_ascii_case(&v)) {
                return Err(SbError::new(ErrKind::Argument, format!("'{v}' is not a valid entity status.")));
            }
            if !creating && IMMUTABLE.contains(name) && !self.get(name).eq_ignore_ascii_case(&v) {
                return Err(SbError::new(ErrKind::Argument, format!("The value of {name} cannot be changed after the entity is created.")));
            }
            self.0.insert(name.to_string(), v);
        }
        Ok(())
    }
}

/// `sb://ns.servicebus.windows.net/queue` (or a bare name) → `queue`.
pub fn entity_name_from_uri(s: &str) -> String {
    let s = s.trim();
    let s = s.split_once("://").map(|(_, r)| r.split_once('/').map(|(_, p)| p).unwrap_or("")).unwrap_or(s);
    s.trim_matches('/').to_string()
}

// ---------------------------------------------------------------------------
// Messages.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgState {
    Active = 0,
    Deferred = 1,
    Scheduled = 2,
}

#[derive(Debug, Clone)]
pub struct Lock {
    pub token: Uuid,
    pub until: i64,
    pub owner: u64,
}

#[derive(Debug, Clone)]
pub struct Stored {
    pub seq: i64,
    pub msg: Message,
    pub enqueued: i64,
    pub state: MsgState,
    pub visible_at: i64,
    pub expires_at: Option<i64>,
    pub lock: Option<Lock>,
    pub delivery_count: u32,
    pub session: Option<String>,
    pub dlq_source: Option<String>,
    pub size: usize,
}

impl Stored {
    /// The message as a receiver sees it, with the broker's annotations.
    pub fn decorated(&self) -> Message {
        let mut m = self.msg.clone();
        let h = m.header.get_or_insert_with(Header::default);
        h.delivery_count = Some(self.delivery_count);
        m.set_annotation("x-opt-sequence-number", Value::Long(self.seq));
        m.set_annotation("x-opt-enqueue-sequence-number", Value::Long(self.seq));
        m.set_annotation("x-opt-enqueued-time", Value::Timestamp(self.enqueued));
        m.set_annotation("x-opt-message-state", Value::Int(self.state as i32));
        if self.state == MsgState::Scheduled {
            m.set_annotation("x-opt-scheduled-enqueue-time", Value::Timestamp(self.visible_at));
        }
        if let Some(src) = &self.dlq_source {
            m.set_annotation("x-opt-deadletter-source", Value::String(src.clone()));
        }
        match &self.lock {
            Some(l) => {
                m.set_annotation("x-opt-locked-until", Value::Timestamp(l.until));
                m.delivery_annotations.retain(|(k, _)| k.as_str() != Some("x-opt-lock-token"));
                m.delivery_annotations.push((Value::sym("x-opt-lock-token"), Value::Uuid(*l.token.as_bytes())));
            }
            None => m.remove_annotation("x-opt-locked-until"),
        }
        m
    }
}

/// A message handed to a receiver.
#[derive(Debug, Clone)]
pub struct Delivered {
    pub seq: i64,
    pub token: Option<Uuid>,
    pub message: Message,
}

#[derive(Debug, Clone, Default)]
pub struct SessionInfo {
    pub state: Option<Vec<u8>>,
    pub lock: Option<(u64, i64)>,
    pub updated: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveMode {
    PeekLock,
    ReceiveAndDelete,
}

/// How a locked message is settled.
#[derive(Debug, Clone, PartialEq)]
pub enum Settle {
    Complete,
    /// Give the message back without counting a delivery (AMQP `released`).
    Release,
    Abandon(Vec<(Value, Value)>),
    Defer(Vec<(Value, Value)>),
    DeadLetter { reason: Option<String>, description: Option<String>, properties: Vec<(Value, Value)> },
}

/// The messages of one queue or subscription.
#[derive(Debug, Default)]
pub struct MsgStore {
    pub active: BTreeMap<i64, Stored>,
    pub dlq: BTreeMap<i64, Stored>,
    pub sessions: BTreeMap<String, SessionInfo>,
}

fn modify(m: &mut Message, props: &[(Value, Value)]) {
    for (k, v) in props {
        if let Some(k) = k.as_str() {
            m.set_app_property(k, v.clone());
        }
    }
}

impl MsgStore {
    fn available(s: &Stored, now: i64) -> bool {
        s.state == MsgState::Active && s.visible_at <= now && s.lock.as_ref().is_none_or(|l| l.until < now)
    }

    pub fn active_count(&self) -> usize {
        self.active.values().filter(|s| s.state != MsgState::Scheduled).count()
    }
    pub fn scheduled_count(&self) -> usize {
        self.active.values().filter(|s| s.state == MsgState::Scheduled).count()
    }
    pub fn size_bytes(&self) -> usize {
        self.active.values().chain(self.dlq.values()).map(|s| s.size).sum()
    }

    fn dead_letter(&mut self, seq: i64, reason: &str, description: &str, source: Option<&str>) {
        if let Some(mut s) = self.active.remove(&seq) {
            s.lock = None;
            s.state = MsgState::Active;
            s.msg.set_app_property("DeadLetterReason", Value::str(reason));
            s.msg.set_app_property("DeadLetterErrorDescription", Value::str(description));
            s.dlq_source = source.map(str::to_string);
            s.expires_at = None;
            self.dlq.insert(seq, s);
        }
    }

    /// Lapsed locks, expired messages, due scheduled messages, lapsed session locks.
    fn maintain(&mut self, desc: &Desc, now: i64) {
        let max = desc.int("MaxDeliveryCount").max(1) as u32;
        let mut over = vec![];
        let mut expired = vec![];
        for (seq, s) in self.active.iter_mut() {
            if s.lock.as_ref().is_some_and(|l| l.until < now) {
                s.lock = None;
                s.delivery_count += 1;
                if s.delivery_count >= max {
                    over.push(*seq);
                }
            }
            if s.state == MsgState::Scheduled && s.visible_at <= now {
                s.state = MsgState::Active;
            }
            if s.lock.is_none() && s.expires_at.is_some_and(|e| e <= now) && s.state != MsgState::Scheduled {
                expired.push(*seq);
            }
        }
        for seq in over {
            self.dead_letter(seq, "MaxDeliveryCountExceeded", &format!("Message could not be consumed after {max} delivery attempts."), None);
        }
        for seq in expired {
            if desc.flag("DeadLetteringOnMessageExpiration") {
                self.dead_letter(seq, "TTLExpiredException", "The message expired and was dead lettered.", None);
            } else {
                self.active.remove(&seq);
            }
        }
        for s in self.sessions.values_mut() {
            if s.lock.is_some_and(|(_, until)| until < now) {
                s.lock = None;
            }
        }
        let active_sessions: std::collections::HashSet<&String> = self.active.values().filter_map(|s| s.session.as_ref()).collect();
        self.sessions.retain(|k, s| s.state.is_some() || s.lock.is_some() || active_sessions.contains(k));
    }

    fn lock_one(s: &mut Stored, owner: u64, lock_ms: i64, now: i64) -> Uuid {
        let token = Uuid::new_v4();
        s.lock = Some(Lock { token, until: now + lock_ms, owner });
        token
    }

    /// Up to `n` available messages (from `session` when given, in a sessionful store).
    pub fn receive(&mut self, desc: &Desc, owner: u64, n: usize, mode: ReceiveMode, session: Option<&str>, dlq: bool) -> Vec<Delivered> {
        let now = now();
        let lock_ms = desc.ms("LockDuration");
        let queue = if dlq { &mut self.dlq } else { &mut self.active };
        let picked: Vec<i64> = queue
            .values()
            .filter(|s| Self::available(s, now) && (dlq || session.is_none_or(|id| s.session.as_deref() == Some(id))))
            .take(n)
            .map(|s| s.seq)
            .collect();
        let mut out = vec![];
        for seq in picked {
            if mode == ReceiveMode::ReceiveAndDelete {
                let s = queue.remove(&seq).expect("picked");
                out.push(Delivered { seq, token: None, message: s.decorated() });
            } else {
                let s = queue.get_mut(&seq).expect("picked");
                let token = Self::lock_one(s, owner, lock_ms, now);
                out.push(Delivered { seq, token: Some(token), message: s.decorated() });
            }
        }
        out
    }

    fn find_locked(&mut self, token: Uuid, dlq: bool) -> Res<(i64, bool)> {
        let now = now();
        // Tokens are unique: look in both queues, active first.
        let _ = dlq;
        for (in_dlq, q) in [(false, &self.active), (true, &self.dlq)] {
            if let Some(s) = q.values().find(|s| s.lock.as_ref().is_some_and(|l| l.token == token)) {
                if s.lock.as_ref().is_some_and(|l| l.until < now) {
                    return Err(SbError::lock_lost());
                }
                return Ok((s.seq, in_dlq));
            }
        }
        Err(SbError::lock_lost())
    }

    pub fn settle(&mut self, desc: &Desc, token: Uuid, how: Settle, source: &str) -> Res<()> {
        let (seq, in_dlq) = self.find_locked(token, false)?;
        let max = desc.int("MaxDeliveryCount").max(1) as u32;
        let q = if in_dlq { &mut self.dlq } else { &mut self.active };
        match how {
            Settle::Complete => {
                q.remove(&seq);
            }
            Settle::Release => {
                q.get_mut(&seq).expect("found").lock = None;
            }
            Settle::Abandon(props) => {
                let s = q.get_mut(&seq).expect("found");
                s.lock = None;
                s.delivery_count += 1;
                modify(&mut s.msg, &props);
                if !in_dlq && s.delivery_count >= max {
                    self.dead_letter(seq, "MaxDeliveryCountExceeded", &format!("Message could not be consumed after {max} delivery attempts."), None);
                }
            }
            Settle::Defer(props) => {
                let s = q.get_mut(&seq).expect("found");
                s.lock = None;
                s.state = MsgState::Deferred;
                modify(&mut s.msg, &props);
            }
            Settle::DeadLetter { reason, description, properties } => {
                if in_dlq {
                    return Err(SbError::new(ErrKind::NotAllowed, "A message in the dead-letter queue cannot be dead-lettered."));
                }
                let s = q.get_mut(&seq).expect("found");
                modify(&mut s.msg, &properties);
                let _ = source;
                self.dead_letter(seq, reason.as_deref().unwrap_or(""), description.as_deref().unwrap_or(""), None);
            }
        }
        Ok(())
    }

    pub fn renew(&mut self, desc: &Desc, token: Uuid) -> Res<i64> {
        let (seq, in_dlq) = self.find_locked(token, false)?;
        let q = if in_dlq { &mut self.dlq } else { &mut self.active };
        let s = q.get_mut(&seq).expect("found");
        let until = now() + desc.ms("LockDuration");
        if let Some(l) = s.lock.as_mut() {
            l.until = until;
        }
        Ok(until)
    }

    pub fn peek(&self, from: i64, n: usize, session: Option<&str>, dlq: bool) -> Vec<Message> {
        let q = if dlq { &self.dlq } else { &self.active };
        let now = now();
        q.range(from..)
            .map(|(_, s)| s)
            .filter(|s| s.expires_at.is_none_or(|e| e > now) || s.lock.is_some())
            .filter(|s| session.is_none_or(|id| s.session.as_deref() == Some(id)))
            .take(n)
            .map(|s| {
                let mut c = s.clone();
                c.lock = None;
                let mut m = c.decorated();
                if let Some(l) = &s.lock {
                    m.set_annotation("x-opt-locked-until", Value::Timestamp(l.until));
                }
                m
            })
            .collect()
    }

    pub fn receive_deferred(&mut self, desc: &Desc, owner: u64, seqs: &[i64], mode: ReceiveMode, session: Option<&str>) -> Res<Vec<Delivered>> {
        let now = now();
        for seq in seqs {
            match self.active.get(seq) {
                Some(s) if s.state == MsgState::Deferred && session.is_none_or(|id| s.session.as_deref() == Some(id)) => {}
                _ => return Err(SbError::new(ErrKind::MessageNotFound, format!("Failed to retrieve the deferred message with sequence number {seq}."))),
            }
        }
        let lock_ms = desc.ms("LockDuration");
        let mut out = vec![];
        for seq in seqs {
            if mode == ReceiveMode::ReceiveAndDelete {
                let s = self.active.remove(seq).expect("checked");
                out.push(Delivered { seq: *seq, token: None, message: s.decorated() });
            } else {
                let s = self.active.get_mut(seq).expect("checked");
                let token = Self::lock_one(s, owner, lock_ms, now);
                out.push(Delivered { seq: *seq, token: Some(token), message: s.decorated() });
            }
        }
        Ok(out)
    }

    pub fn cancel_scheduled(&mut self, seqs: &[i64]) -> Res<()> {
        for seq in seqs {
            match self.active.get(seq) {
                Some(s) if s.state == MsgState::Scheduled => {}
                _ => return Err(SbError::new(ErrKind::MessageNotFound, format!("The scheduled message with sequence number {seq} was not found."))),
            }
        }
        for seq in seqs {
            self.active.remove(seq);
        }
        Ok(())
    }

    /// Lock a session (a given one, or the next with available messages).
    pub fn accept_session(&mut self, desc: &Desc, owner: u64, id: Option<&str>) -> Res<(String, i64)> {
        let now = now();
        let until = now + desc.ms("LockDuration");
        let id = match id {
            Some(id) => id.to_string(),
            None => {
                let candidates: Vec<String> = self.active.values().filter(|s| Self::available(s, now)).filter_map(|s| s.session.clone()).collect();
                candidates
                    .into_iter()
                    .find(|sid| self.sessions.get(sid).is_none_or(|i| i.lock.is_none_or(|(_, u)| u < now)))
                    .ok_or_else(|| SbError::new(ErrKind::Timeout, "No session is available to accept within the operation timeout."))?
            }
        };
        let info = self.sessions.entry(id.clone()).or_default();
        if info.lock.is_some_and(|(o, u)| o != owner && u >= now) {
            return Err(SbError::new(ErrKind::SessionCannotBeLocked, format!("The requested session '{id}' cannot be accepted. It may be locked by another receiver.")));
        }
        info.lock = Some((owner, until));
        Ok((id, until))
    }

    fn session_of(&mut self, owner: u64, id: &str) -> Res<&mut SessionInfo> {
        let now = now();
        match self.sessions.get_mut(id) {
            Some(s) if s.lock.is_some_and(|(o, u)| o == owner && u >= now) => Ok(self.sessions.get_mut(id).expect("present")),
            _ => Err(SbError::new(ErrKind::SessionLockLost, format!("The session lock has expired on the MessageSession '{id}'. Accept a new MessageSession."))),
        }
    }

    pub fn renew_session(&mut self, desc: &Desc, owner: u64, id: &str) -> Res<i64> {
        let until = now() + desc.ms("LockDuration");
        let s = self.session_of(owner, id)?;
        s.lock = Some((owner, until));
        Ok(until)
    }

    pub fn session_state(&mut self, owner: u64, id: &str) -> Res<Option<Vec<u8>>> {
        Ok(self.session_of(owner, id)?.state.clone())
    }

    pub fn set_session_state(&mut self, owner: u64, id: &str, state: Option<Vec<u8>>) -> Res<()> {
        let s = self.session_of(owner, id)?;
        s.state = state;
        s.updated = now();
        Ok(())
    }

    /// Release what a receiver holds: its session locks, and the message locks
    /// it holds in those sessions.
    pub fn release(&mut self, owner: u64) {
        let mut released = vec![];
        for (id, s) in self.sessions.iter_mut() {
            if s.lock.is_some_and(|(o, _)| o == owner) {
                s.lock = None;
                released.push(id.clone());
            }
        }
        for s in self.active.values_mut() {
            if s.lock.as_ref().is_some_and(|l| l.owner == owner) && s.session.as_ref().is_some_and(|id| released.contains(id)) {
                s.lock = None;
                s.delivery_count += 1;
            }
        }
    }

    pub fn session_ids(&self, since: i64) -> Vec<String> {
        let mut ids: Vec<String> = self.sessions.iter().filter(|(_, s)| s.state.is_some() && s.updated >= since).map(|(k, _)| k.clone()).collect();
        for s in self.active.values() {
            if let Some(id) = &s.session {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
        }
        ids
    }
}

// ---------------------------------------------------------------------------
// Entities and namespaces.

#[derive(Debug)]
pub struct Entity {
    pub name: String,
    pub kind: Kind,
    pub desc: Desc,
    pub store: MsgStore,
    pub rules: Vec<Rule>,
    pub created: i64,
    pub updated: i64,
    pub accessed: i64,
    dedup: HashMap<String, i64>,
}

impl Entity {
    pub fn new(name: &str, kind: Kind) -> Self {
        let t = now();
        Entity {
            name: name.to_string(),
            kind,
            desc: Desc::defaults(kind),
            store: MsgStore::default(),
            rules: if kind == Kind::Subscription { vec![Rule::default_rule()] } else { vec![] },
            created: t,
            updated: t,
            accessed: t,
            dedup: HashMap::new(),
        }
    }
}

#[derive(Debug)]
pub struct Topic {
    pub entity: Entity,
    pub subs: BTreeMap<String, Entity>,
}

#[derive(Debug)]
pub struct Namespace {
    pub name: String,
    pub queues: BTreeMap<String, Entity>,
    pub topics: BTreeMap<String, Topic>,
    pub seq: i64,
    pub created: i64,
    pub updated: i64,
}

/// What a link or request addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    /// A queue or topic by name (sending), or a queue (receiving).
    Entity { name: String, dlq: bool },
    Sub { topic: String, sub: String, dlq: bool },
}

impl Addr {
    /// `amqps://host/queue`, `queue/$DeadLetterQueue`, `topic/Subscriptions/sub`, ...
    pub fn parse(s: &str) -> Option<Addr> {
        let path = entity_name_from_uri(s);
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let is_dlq = |p: &str| p.eq_ignore_ascii_case("$DeadLetterQueue");
        match parts.as_slice() {
            [name] => Some(Addr::Entity { name: name.to_string(), dlq: false }),
            [name, d] if is_dlq(d) => Some(Addr::Entity { name: name.to_string(), dlq: true }),
            [name, t, d] if t.eq_ignore_ascii_case("$Transfer") && is_dlq(d) => Some(Addr::Entity { name: name.to_string(), dlq: true }),
            [topic, s, sub] if s.eq_ignore_ascii_case("subscriptions") => Some(Addr::Sub { topic: topic.to_string(), sub: sub.to_string(), dlq: false }),
            [topic, s, sub, d] if s.eq_ignore_ascii_case("subscriptions") && is_dlq(d) => Some(Addr::Sub { topic: topic.to_string(), sub: sub.to_string(), dlq: true }),
            [topic, s, sub, t, d] if s.eq_ignore_ascii_case("subscriptions") && t.eq_ignore_ascii_case("$Transfer") && is_dlq(d) => {
                Some(Addr::Sub { topic: topic.to_string(), sub: sub.to_string(), dlq: true })
            }
            _ => None,
        }
    }
    pub fn dlq(&self) -> bool {
        match self {
            Addr::Entity { dlq, .. } | Addr::Sub { dlq, .. } => *dlq,
        }
    }
    pub fn path(&self) -> String {
        match self {
            Addr::Entity { name, .. } => name.clone(),
            Addr::Sub { topic, sub, .. } => format!("{topic}/Subscriptions/{sub}"),
        }
    }
}

fn key(name: &str) -> String {
    name.to_ascii_lowercase()
}

impl Namespace {
    pub fn new(name: &str) -> Self {
        let t = now();
        Namespace { name: name.to_string(), queues: BTreeMap::new(), topics: BTreeMap::new(), seq: 0, created: t, updated: t }
    }

    /// The queue or subscription that holds messages for `addr`.
    pub fn store_entity(&mut self, addr: &Addr) -> Res<&mut Entity> {
        let path = addr.path();
        match addr {
            Addr::Entity { name, .. } => self.queues.get_mut(&key(name)).ok_or_else(|| SbError::not_found(&path)),
            Addr::Sub { topic, sub, .. } => self.topics.get_mut(&key(topic)).and_then(|t| t.subs.get_mut(&key(sub))).ok_or_else(|| SbError::not_found(&path)),
        }
    }

    pub fn exists(&self, addr: &Addr) -> bool {
        match addr {
            Addr::Entity { name, .. } => self.queues.contains_key(&key(name)) || self.topics.contains_key(&key(name)),
            Addr::Sub { topic, sub, .. } => self.topics.get(&key(topic)).is_some_and(|t| t.subs.contains_key(&key(sub))),
        }
    }

    pub fn is_topic(&self, name: &str) -> bool {
        self.topics.contains_key(&key(name))
    }

    /// Housekeeping on every entity, including dead-letter forwarding.
    pub fn maintain(&mut self) {
        let now = now();
        let mut forwards: Vec<(String, Message)> = vec![];
        let ns_name = self.name.clone();
        let mut visit = |e: &mut Entity| {
            e.store.maintain(&e.desc, now);
            if let Some(target) = e.desc.forward_dlq_to() {
                for (_, s) in std::mem::take(&mut e.store.dlq) {
                    forwards.push((target.clone(), s.msg));
                }
            }
            e.dedup.retain(|_, t| *t + e.desc.ms("DuplicateDetectionHistoryTimeWindow") > now);
        };
        for q in self.queues.values_mut() {
            visit(q);
        }
        for t in self.topics.values_mut() {
            t.entity.dedup.retain(|_, ts| *ts + t.entity.desc.ms("DuplicateDetectionHistoryTimeWindow") > now);
            for s in t.subs.values_mut() {
                visit(s);
            }
        }
        let _ = ns_name;
        for (target, m) in forwards {
            let _ = self.send(&target, m, 1);
        }
    }

    /// Send a message to a queue or topic by name.
    pub fn send(&mut self, name: &str, msg: Message, hops: u32) -> Res<()> {
        if hops > 4 {
            return Err(SbError::new(ErrKind::NotAllowed, "The message was forwarded too many times."));
        }
        let now = now();
        let size = msg.encoded_len();
        let k = key(name);
        if let Some(q) = self.queues.get_mut(&k) {
            check_send(&q.desc, &q.name, size)?;
            if duplicate(&mut q.dedup, &q.desc, &msg, now) {
                return Ok(());
            }
            if let Some(fwd) = q.desc.forward_to() {
                return self.send(&fwd, msg, hops + 1);
            }
            self.seq += 1;
            let seq = self.seq;
            let q = self.queues.get_mut(&k).expect("present");
            enqueue(q, msg, seq, now, size)?;
            q.accessed = now;
            return Ok(());
        }
        if let Some(t) = self.topics.get_mut(&k) {
            check_send(&t.entity.desc, &t.entity.name, size)?;
            if duplicate(&mut t.entity.dedup, &t.entity.desc, &msg, now) {
                return Ok(());
            }
            self.seq += 1;
            let seq = self.seq;
            let t = self.topics.get_mut(&k).expect("present");
            t.entity.accessed = now;
            let sys = SysProps { sequence_number: seq, enqueued_time: now, delivery_count: 0, size: size as i64 };
            let mut forwards = vec![];
            for sub in t.subs.values_mut() {
                let matching: Vec<&Rule> = sub.rules.iter().filter(|r| r.matches(&msg, &sys)).collect();
                if matching.is_empty() || matches!(sub.desc.get("Status"), "Disabled" | "ReceiveDisabled") {
                    continue;
                }
                let mut copy = msg.clone();
                for r in matching {
                    r.apply(&mut copy, &sys);
                }
                if let Some(fwd) = sub.desc.forward_to() {
                    forwards.push((fwd, copy));
                } else {
                    // A subscription that requires sessions skips messages without one.
                    let _ = enqueue(sub, copy, seq, now, size);
                }
            }
            for (fwd, m) in forwards {
                let _ = self.send(&fwd, m, hops + 1);
            }
            return Ok(());
        }
        Err(SbError::not_found(name))
    }
}

fn check_send(desc: &Desc, name: &str, size: usize) -> Res<()> {
    if matches!(desc.get("Status"), "Disabled" | "SendDisabled") {
        return Err(SbError::new(ErrKind::Disabled, format!("Messaging entity '{name}' is currently disabled for sending.")));
    }
    let max_kb = desc.int("MaxMessageSizeInKilobytes").max(256) as usize;
    if size > max_kb * 1024 {
        return Err(SbError::new(ErrKind::SizeExceeded, format!("The received message (size {size} bytes) exceeds the limit ({} bytes).", max_kb * 1024)));
    }
    Ok(())
}

fn duplicate(seen: &mut HashMap<String, i64>, desc: &Desc, msg: &Message, now: i64) -> bool {
    if !desc.flag("RequiresDuplicateDetection") {
        return false;
    }
    let Some(id) = message_id_string(msg.properties.message_id()) else { return false };
    let window = desc.ms("DuplicateDetectionHistoryTimeWindow");
    if seen.get(&id).is_some_and(|t| *t + window > now) {
        return true;
    }
    seen.insert(id, now);
    false
}

pub fn message_id_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Uuid(u) => Some(Uuid::from_bytes(*u).to_string()),
        Value::Binary(b) => Some(String::from_utf8_lossy(b).into_owned()),
        other => other.as_str().map(str::to_string).or_else(|| other.as_u64().map(|n| n.to_string())),
    }
}

fn enqueue(e: &mut Entity, msg: Message, seq: i64, now: i64, size: usize) -> Res<()> {
    let session = msg.properties.group_id().as_str().map(str::to_string);
    if e.desc.flag("RequiresSession") && session.is_none() {
        return Err(SbError::new(
            ErrKind::NotAllowed,
            "The SessionId was not set on a message, and it cannot be sent to the entity. Entities that have session support enabled can only receive messages that have a non-null SessionId.",
        ));
    }
    let scheduled = msg.annotation("x-opt-scheduled-enqueue-time").and_then(Value::as_i64).filter(|t| *t > now);
    let ttl = msg.header.as_ref().and_then(|h| h.ttl).map(|t| t as i64).unwrap_or(duration::MAX_MS).min(e.desc.ms("DefaultMessageTimeToLive"));
    let base = scheduled.unwrap_or(now);
    let expires_at = (ttl < duration::MAX_MS).then(|| base.saturating_add(ttl));
    e.store.active.insert(
        seq,
        Stored {
            seq,
            msg,
            enqueued: now,
            state: if scheduled.is_some() { MsgState::Scheduled } else { MsgState::Active },
            visible_at: scheduled.unwrap_or(now),
            expires_at,
            lock: None,
            delivery_count: 0,
            session,
            dlq_source: None,
            size,
        },
    );
    Ok(())
}

/// Schedule messages; their sequence numbers.
pub fn schedule(ns: &mut Namespace, name: &str, msgs: Vec<(Message, i64)>) -> Res<Vec<i64>> {
    let mut seqs = vec![];
    for (mut m, at) in msgs {
        m.set_annotation("x-opt-scheduled-enqueue-time", Value::Timestamp(at.max(now() + 1)));
        let before = ns.seq;
        ns.send(name, m, 0)?;
        if ns.seq == before {
            // A duplicate: Service Bus still returns a number.
            seqs.push(ns.seq);
        } else {
            seqs.push(ns.seq);
        }
    }
    Ok(seqs)
}

// ---------------------------------------------------------------------------
// Shared state.

#[derive(Default)]
pub struct SbState {
    pub namespaces: HashMap<String, Namespace>,
    waiters: Vec<Weak<Notify>>,
    next_owner: u64,
}

impl SbState {
    pub fn ns(&mut self, name: &str) -> &mut Namespace {
        self.namespaces.entry(key(name)).or_insert_with(|| Namespace::new(name))
    }
    pub fn owner(&mut self) -> u64 {
        self.next_owner += 1;
        self.next_owner
    }
    pub fn add_waiter(&mut self, n: &Arc<Notify>) {
        self.waiters.retain(|w| w.strong_count() > 0);
        self.waiters.push(Arc::downgrade(n));
    }
    /// Tell every connection that messages may be available.
    pub fn wake_all(&mut self) {
        self.waiters.retain(|w| w.strong_count() > 0);
        for w in &self.waiters {
            if let Some(n) = w.upgrade() {
                n.notify_one();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amqp::Body;

    fn msg(body: &str) -> Message {
        Message { body: Body::Data(vec![body.as_bytes().to_vec()]), ..Default::default() }
    }

    #[test]
    fn lifecycle() {
        let mut ns = Namespace::new("ns");
        ns.queues.insert("q".into(), Entity::new("q", Kind::Queue));
        for i in 0..3 {
            ns.send("q", msg(&format!("m{i}")), 0).unwrap();
        }
        let addr = Addr::parse("amqps://ns.servicebus.windows.net/q").unwrap();
        let e = ns.store_entity(&addr).unwrap();
        let got = e.store.receive(&e.desc, 1, 2, ReceiveMode::PeekLock, None, false);
        assert_eq!(got.len(), 2);
        e.store.settle(&e.desc, got[0].token.unwrap(), Settle::Complete, "q").unwrap();
        e.store.settle(&e.desc, got[1].token.unwrap(), Settle::Defer(vec![]), "q").unwrap();
        assert!(e.store.settle(&e.desc, got[0].token.unwrap(), Settle::Complete, "q").is_err());
        let next = e.store.receive(&e.desc, 1, 5, ReceiveMode::ReceiveAndDelete, None, false);
        assert_eq!(next.len(), 1);
        let d = e.store.receive_deferred(&e.desc, 1, &[2], ReceiveMode::PeekLock, None).unwrap();
        e.store.settle(&e.desc, d[0].token.unwrap(), Settle::DeadLetter { reason: Some("r".into()), description: None, properties: vec![] }, "q").unwrap();
        assert_eq!(e.store.dlq.len(), 1);
        assert_eq!(e.store.active.len(), 0);
    }

    #[test]
    fn topics_and_rules() {
        let mut ns = Namespace::new("ns");
        let mut t = Topic { entity: Entity::new("t", Kind::Topic), subs: BTreeMap::new() };
        let mut red = Entity::new("red", Kind::Subscription);
        red.rules = vec![Rule { name: "r".into(), filter: crate::filter::Filter::Sql("color = 'red'".into()), action: Some("SET seen = 1".into()), created: 0 }];
        t.subs.insert("red".into(), red);
        t.subs.insert("all".into(), Entity::new("all", Kind::Subscription));
        ns.topics.insert("t".into(), t);
        let mut m = msg("x");
        m.set_app_property("color", Value::str("red"));
        ns.send("t", m, 0).unwrap();
        ns.send("t", msg("y"), 0).unwrap();
        let t = &ns.topics["t"];
        assert_eq!(t.subs["all"].store.active.len(), 2);
        assert_eq!(t.subs["red"].store.active.len(), 1);
        assert_eq!(t.subs["red"].store.active.values().next().unwrap().msg.app_property("seen"), Some(&Value::Long(1)));
    }
}
