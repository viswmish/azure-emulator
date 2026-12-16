// SPDX-License-Identifier: CC0-1.0

//! The server side of an AMQP 1.0 connection: protocol headers, SASL, framing,
//! sessions, links, flow control and (multi-frame) transfers. What links mean is
//! up to a [`Handler`], one per connection, created by a [`Broker`].

use crate::codec::{encode, Decoder, Value};
use crate::message::trim;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

pub const OPEN: u64 = 0x10;
pub const BEGIN: u64 = 0x11;
pub const ATTACH: u64 = 0x12;
pub const FLOW: u64 = 0x13;
pub const TRANSFER: u64 = 0x14;
pub const DISPOSITION: u64 = 0x15;
pub const DETACH: u64 = 0x16;
pub const END: u64 = 0x17;
pub const CLOSE: u64 = 0x18;
pub const ERROR: u64 = 0x1d;
pub const SOURCE: u64 = 0x28;
pub const TARGET: u64 = 0x29;
pub const RECEIVED: u64 = 0x23;
pub const ACCEPTED: u64 = 0x24;
pub const REJECTED: u64 = 0x25;
pub const RELEASED: u64 = 0x26;
pub const MODIFIED: u64 = 0x27;

const SASL_MECHANISMS: u64 = 0x40;
const SASL_INIT: u64 = 0x41;
const SASL_OUTCOME: u64 = 0x44;

/// What we accept in one frame; clients send larger messages over several.
const OUR_MAX_FRAME: u32 = 1024 * 1024;
/// The largest message a link accepts (announced as `max-message-size`). A
/// message sent in many transfers is refused once it grows past this.
const MAX_MESSAGE_SIZE: usize = 256 * 1024 * 1024;
const LINK_CREDIT: u32 = 1000;
const SESSION_WINDOW: u32 = 5000;

/// An AMQP error: a symbolic condition and a description.
#[derive(Debug, Clone, PartialEq)]
pub struct AmqpError {
    pub condition: String,
    pub description: String,
    pub info: Vec<(Value, Value)>,
}

impl AmqpError {
    pub fn new(condition: &str, description: impl Into<String>) -> Self {
        AmqpError { condition: condition.into(), description: description.into(), info: vec![] }
    }
    pub fn to_value(&self) -> Value {
        // Some clients index all three fields, so `info` is always written.
        let info = if self.info.is_empty() { Value::Null } else { Value::Map(self.info.clone()) };
        Value::described(ERROR, Value::List(vec![Value::sym(&self.condition), Value::String(self.description.clone()), info]))
    }
    fn from_value(v: &Value) -> Option<AmqpError> {
        if v.is_null() {
            return None;
        }
        Some(AmqpError {
            condition: v.field(0).as_str().unwrap_or("").into(),
            description: v.field(1).as_str().unwrap_or("").into(),
            info: v.field(2).as_map().cloned().unwrap_or_default(),
        })
    }
}

/// The outcome of a delivery.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Accepted,
    Rejected(Option<AmqpError>),
    Released,
    Modified { delivery_failed: bool, undeliverable_here: bool, annotations: Vec<(Value, Value)> },
}

impl Outcome {
    pub fn to_value(&self) -> Value {
        match self {
            Outcome::Accepted => Value::described(ACCEPTED, Value::List(vec![])),
            Outcome::Rejected(e) => Value::described(REJECTED, Value::List(e.iter().map(AmqpError::to_value).collect())),
            Outcome::Released => Value::described(RELEASED, Value::List(vec![])),
            Outcome::Modified { delivery_failed, undeliverable_here, annotations } => {
                let mut f = vec![Value::Bool(*delivery_failed), Value::Bool(*undeliverable_here)];
                if !annotations.is_empty() {
                    f.push(Value::Map(annotations.clone()));
                }
                Value::described(MODIFIED, Value::List(f))
            }
        }
    }
    pub fn from_value(v: &Value) -> Option<Outcome> {
        Some(match v.descriptor()? {
            ACCEPTED => Outcome::Accepted,
            REJECTED => Outcome::Rejected(AmqpError::from_value(v.field(0))),
            RELEASED => Outcome::Released,
            MODIFIED => Outcome::Modified {
                delivery_failed: v.field(0).as_bool().unwrap_or(false),
                undeliverable_here: v.field(1).as_bool().unwrap_or(false),
                annotations: v.field(2).as_map().cloned().unwrap_or_default(),
            },
            _ => return None,
        })
    }
}

/// Identifies a link within a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId {
    pub channel: u16,
    pub handle: u32,
}

/// What a client asked for when it attached a link.
#[derive(Debug, Clone)]
pub struct LinkInfo {
    pub id: LinkId,
    pub name: String,
    /// True when the client receives on this link (the broker sends).
    pub client_receives: bool,
    pub source: Value,
    pub target: Value,
    pub snd_settle_mode: u8,
    pub rcv_settle_mode: u8,
    pub properties: Vec<(Value, Value)>,
}

impl LinkInfo {
    pub fn source_address(&self) -> Option<&str> {
        self.source.field(0).as_str()
    }
    pub fn target_address(&self) -> Option<&str> {
        self.target.field(0).as_str()
    }
    /// The source's filter set (field 7).
    pub fn filters(&self) -> Option<&Vec<(Value, Value)>> {
        self.source.field(7).as_map()
    }
    pub fn property(&self, key: &str) -> Option<&Value> {
        self.properties.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }
}

/// How the broker answers an attach.
#[derive(Debug, Clone, Default)]
pub struct LinkReply {
    /// Replacement source / target (e.g. with the session filter filled in).
    pub source: Option<Value>,
    pub target: Option<Value>,
    pub properties: Vec<(Value, Value)>,
}

/// A delivery the broker sends on a link.
#[derive(Debug, Clone)]
pub struct OutDelivery {
    pub tag: Vec<u8>,
    pub payload: Vec<u8>,
    pub settled: bool,
}

/// Information about the transport a connection arrived on.
#[derive(Debug, Clone, Default)]
pub struct ConnInfo {
    /// The host name from TLS SNI or the WebSocket `Host` header.
    pub host: Option<String>,
    pub tls: bool,
    pub websocket: bool,
}

/// The per-connection logic a service provides.
pub trait Handler: Send {
    /// The `open` frame's host name (what the client connected to).
    fn open(&mut self, _hostname: Option<&str>) -> Result<(), AmqpError> {
        Ok(())
    }
    fn attach(&mut self, link: &LinkInfo) -> Result<LinkReply, AmqpError>;
    /// A complete message from the client. `None` leaves the delivery without an outcome.
    fn transfer(&mut self, link: LinkId, message_format: u32, payload: Vec<u8>, settled: bool) -> Option<Outcome>;
    /// Up to `credit` deliveries for a link on which the client receives.
    fn pull(&mut self, link: LinkId, credit: u32) -> Vec<OutDelivery>;
    /// The client settled (or gave an outcome for) a delivery we sent. A returned
    /// outcome replaces the client's in the confirmation sent to clients that wait
    /// for one (e.g. a rejection when the lock was lost).
    fn settle(&mut self, link: LinkId, tag: &[u8], outcome: Option<Outcome>) -> Option<Outcome>;
    fn detach(&mut self, link: LinkId);
    /// Links the broker wants to close, with the error to give.
    fn take_link_errors(&mut self) -> Vec<(LinkId, AmqpError)> {
        vec![]
    }
    fn closed(&mut self) {}
}

/// Creates a handler for each connection; `wake` tells the connection that
/// deliveries may be available.
pub trait Broker: Send + Sync {
    fn connect(&self, info: &ConnInfo, wake: Arc<Notify>) -> Box<dyn Handler>;
}

// ---------------------------------------------------------------------------
// Framing.

struct Frame {
    kind: u8,
    channel: u16,
    body: Option<Value>,
    payload: Vec<u8>,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Frame> {
    let mut head = [0u8; 8];
    r.read_exact(&mut head).await?;
    let size = u32::from_be_bytes(head[0..4].try_into().expect("4")) as usize;
    let doff = head[4] as usize * 4;
    if size < 8 || doff < 8 || doff > size || size > OUR_MAX_FRAME as usize + 64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("bad frame size {size}")));
    }
    let mut rest = vec![0u8; size - 8];
    r.read_exact(&mut rest).await?;
    let body_bytes = &rest[doff - 8..];
    let (body, payload) = if body_bytes.is_empty() {
        (None, vec![])
    } else {
        let mut d = Decoder::new(body_bytes);
        let v = d.value().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        (Some(v), body_bytes[d.pos..].to_vec())
    };
    Ok(Frame { kind: head[5], channel: u16::from_be_bytes([head[6], head[7]]), body, payload })
}

fn frame_bytes(kind: u8, channel: u16, body: Option<&Value>, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    if let Some(v) = body {
        encode(v, &mut b);
    }
    b.extend_from_slice(payload);
    let mut out = Vec::with_capacity(b.len() + 8);
    out.extend_from_slice(&((b.len() + 8) as u32).to_be_bytes());
    out.push(2);
    out.push(kind);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&b);
    out
}

fn perf(code: u64, mut fields: Vec<Value>) -> Value {
    trim(&mut fields);
    Value::described(code, Value::List(fields))
}

// ---------------------------------------------------------------------------
// Connection state.

struct Link {
    info: LinkInfo,
    /// Their handle for this link.
    remote_handle: u32,
    /// Broker-sends links: credit and delivery count.
    credit: u32,
    delivery_count: u32,
    drain: bool,
    /// Client-sends links: credit we granted that remains.
    granted: u32,
}

/// A transfer still arriving: (their handle, delivery id, tag, format, settled, bytes).
type Partial = (u32, u32, Vec<u8>, u32, bool, Vec<u8>);

struct Session {
    remote_channel: u16,
    next_outgoing_id: u32,
    next_incoming_id: u32,
    remote_incoming_window: u32,
    incoming_window: u32,
    links: BTreeMap<u32, Link>,
    /// Their handle → our handle.
    by_remote: HashMap<u32, u32>,
    next_handle: u32,
    /// Our unsettled deliveries: delivery id → (our handle, tag).
    unsettled: BTreeMap<u32, (u32, Vec<u8>)>,
    partial: Option<Partial>,
}

/// Serve one AMQP connection until it closes.
pub async fn serve<IO>(io: IO, broker: Arc<dyn Broker>, info: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(io);
    // Protocol header(s) and SASL.
    let mut header = [0u8; 8];
    if rd.read_exact(&mut header).await.is_err() || &header[0..4] != b"AMQP" {
        let _ = wr.write_all(b"AMQP\x00\x01\x00\x00").await;
        return;
    }
    if header[4] == 3 {
        if wr.write_all(b"AMQP\x03\x01\x00\x00").await.is_err() {
            return;
        }
        let mechs = Value::described(SASL_MECHANISMS, Value::List(vec![Value::Array(vec![Value::sym("MSSBCBS"), Value::sym("PLAIN"), Value::sym("ANONYMOUS"), Value::sym("EXTERNAL")])]));
        if wr.write_all(&frame_bytes(1, 0, Some(&mechs), &[])).await.is_err() {
            return;
        }
        match read_frame(&mut rd).await {
            Ok(f) if f.body.as_ref().and_then(Value::descriptor) == Some(SASL_INIT) => {}
            _ => return,
        }
        let outcome = Value::described(SASL_OUTCOME, Value::List(vec![Value::Ubyte(0)]));
        if wr.write_all(&frame_bytes(1, 0, Some(&outcome), &[])).await.is_err() {
            return;
        }
        if rd.read_exact(&mut header).await.is_err() || &header[0..4] != b"AMQP" || header[4] != 0 {
            return;
        }
    } else if header[4] != 0 {
        let _ = wr.write_all(b"AMQP\x00\x01\x00\x00").await;
        return;
    }
    if wr.write_all(b"AMQP\x00\x01\x00\x00").await.is_err() {
        return;
    }

    // Frames arrive through a reader task so the main loop can also wait on wake-ups.
    let (tx, mut frames) = mpsc::channel::<std::io::Result<Frame>>(64);
    let reader = tokio::spawn(async move {
        loop {
            let f = read_frame(&mut rd).await;
            let stop = f.is_err();
            if tx.send(f).await.is_err() || stop {
                break;
            }
        }
    });
    let wake = Arc::new(Notify::new());
    let handler = broker.connect(&info, wake.clone());
    let mut conn = Conn { handler, sessions: BTreeMap::new(), remote_max_frame: 512, out: Vec::new(), closed: false, heartbeat: None };
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut last_sent = Instant::now();
    loop {
        tokio::select! {
            f = frames.recv() => match f {
                Some(Ok(frame)) => conn.on_frame(frame),
                _ => break,
            },
            _ = wake.notified() => {}
            _ = tick.tick() => {
                if let Some(hb) = conn.heartbeat {
                    if last_sent.elapsed() >= hb {
                        conn.out.extend_from_slice(&frame_bytes(0, 0, None, &[]));
                    }
                }
            }
        }
        conn.pump();
        if !conn.out.is_empty() {
            let out = std::mem::take(&mut conn.out);
            if wr.write_all(&out).await.is_err() || wr.flush().await.is_err() {
                break;
            }
            last_sent = Instant::now();
        }
        if conn.closed {
            break;
        }
    }
    reader.abort();
    let ids: Vec<LinkId> = conn.sessions.values().flat_map(|s| s.links.values().map(|l| l.info.id)).collect();
    for id in ids {
        conn.handler.detach(id);
    }
    conn.handler.closed();
    let _ = wr.shutdown().await;
}

struct Conn {
    handler: Box<dyn Handler>,
    /// Keyed by our channel number.
    sessions: BTreeMap<u16, Session>,
    remote_max_frame: u32,
    out: Vec<u8>,
    closed: bool,
    heartbeat: Option<Duration>,
}

impl Conn {
    fn send(&mut self, channel: u16, body: Value) {
        tracing::trace!(channel, ?body, "amqp out");
        self.out.extend_from_slice(&frame_bytes(0, channel, Some(&body), &[]));
    }

    fn close_with(&mut self, err: AmqpError) {
        self.send(0, perf(CLOSE, vec![err.to_value()]));
        self.closed = true;
    }

    fn our_channel(&self, remote: u16) -> Option<u16> {
        self.sessions.iter().find(|(_, s)| s.remote_channel == remote).map(|(c, _)| *c)
    }

    fn on_frame(&mut self, f: Frame) {
        if f.kind != 0 {
            return;
        }
        let Some(body) = f.body else { return }; // heartbeat
        tracing::trace!(channel = f.channel, ?body, "amqp in");
        match body.descriptor() {
            Some(OPEN) => {
                self.remote_max_frame = body.field(2).as_u64().map(|v| v.min(u32::MAX as u64) as u32).unwrap_or(u32::MAX).max(512);
                if let Some(t) = body.field(4).as_u64().filter(|t| *t > 0) {
                    self.heartbeat = Some(Duration::from_millis(t / 2));
                }
                let host = body.field(1).as_str().map(str::to_string);
                if let Err(e) = self.handler.open(host.as_deref()) {
                    self.send(0, perf(OPEN, vec![Value::str("azure-emulator")]));
                    self.close_with(e);
                    return;
                }
                self.send(
                    0,
                    perf(
                        OPEN,
                        vec![
                            Value::str(&format!("azure-emulator-{}", uuid::Uuid::new_v4().simple())),
                            Value::Null,
                            Value::Uint(OUR_MAX_FRAME),
                            Value::Ushort(4999),
                            Value::Uint(240_000),
                        ],
                    ),
                );
            }
            Some(BEGIN) => {
                let ours = (0..=u16::MAX).find(|c| !self.sessions.contains_key(c)).unwrap_or(0);
                let s = Session {
                    remote_channel: f.channel,
                    next_outgoing_id: 1,
                    next_incoming_id: body.field(1).as_u64().unwrap_or(0) as u32,
                    remote_incoming_window: body.field(2).as_u64().unwrap_or(SESSION_WINDOW as u64) as u32,
                    incoming_window: SESSION_WINDOW,
                    links: BTreeMap::new(),
                    by_remote: HashMap::new(),
                    next_handle: 0,
                    unsettled: BTreeMap::new(),
                    partial: None,
                };
                self.sessions.insert(ours, s);
                self.send(ours, perf(BEGIN, vec![Value::Ushort(f.channel), Value::Uint(1), Value::Uint(SESSION_WINDOW), Value::Uint(SESSION_WINDOW), Value::Uint(u32::MAX >> 8)]));
            }
            Some(END) => {
                if let Some(ch) = self.our_channel(f.channel) {
                    if let Some(s) = self.sessions.remove(&ch) {
                        for l in s.links.values() {
                            self.handler.detach(l.info.id);
                        }
                    }
                    self.send(ch, perf(END, vec![]));
                }
            }
            Some(CLOSE) => {
                self.send(0, perf(CLOSE, vec![]));
                self.closed = true;
            }
            Some(ATTACH) => self.on_attach(f.channel, &body),
            Some(DETACH) => self.on_detach(f.channel, &body),
            Some(FLOW) => self.on_flow(f.channel, &body),
            Some(TRANSFER) => self.on_transfer(f.channel, &body, f.payload),
            Some(DISPOSITION) => self.on_disposition(f.channel, &body),
            _ => {}
        }
    }

    fn on_attach(&mut self, remote_channel: u16, body: &Value) {
        let Some(ch) = self.our_channel(remote_channel) else {
            self.close_with(AmqpError::new("amqp:not-found", "attach on a channel with no session"));
            return;
        };
        let name = body.field(0).as_str().unwrap_or("").to_string();
        let remote_handle = body.field(1).as_u64().unwrap_or(0) as u32;
        let client_receives = body.field(2).as_bool().unwrap_or(false);
        let s = self.sessions.get_mut(&ch).expect("session");
        let handle = s.next_handle;
        s.next_handle += 1;
        let info = LinkInfo {
            id: LinkId { channel: ch, handle },
            name: name.clone(),
            client_receives,
            source: body.field(5).clone(),
            target: body.field(6).clone(),
            snd_settle_mode: body.field(3).as_u64().unwrap_or(2) as u8,
            rcv_settle_mode: body.field(4).as_u64().unwrap_or(0) as u8,
            properties: body.field(13).as_map().cloned().unwrap_or_default(),
        };
        let initial_dc = if client_receives { Value::Uint(0) } else { Value::Null };
        match self.handler.attach(&info) {
            Ok(reply) => {
                let source = reply.source.unwrap_or_else(|| info.source.clone());
                let target = reply.target.unwrap_or_else(|| info.target.clone());
                let props = if reply.properties.is_empty() { Value::Null } else { Value::Map(reply.properties) };
                let s = self.sessions.get_mut(&ch).expect("session");
                s.by_remote.insert(remote_handle, handle);
                s.links.insert(handle, Link { info: info.clone(), remote_handle, credit: 0, delivery_count: 0, drain: false, granted: 0 });
                let snd = body.field(3).clone();
                let rcv = body.field(4).clone();
                self.send(
                    ch,
                    perf(
                        ATTACH,
                        vec![
                            Value::String(name),
                            Value::Uint(handle),
                            Value::Bool(!client_receives),
                            snd,
                            rcv,
                            source,
                            target,
                            Value::Null,
                            Value::Null,
                            initial_dc,
                            Value::Ulong(MAX_MESSAGE_SIZE as u64),
                            Value::Null,
                            Value::Null,
                            props,
                        ],
                    ),
                );
                if !client_receives {
                    self.grant(ch, handle);
                }
            }
            Err(e) => {
                // Attach with a null terminus, then detach with the error.
                let (src, tgt) = if client_receives { (Value::Null, info.target.clone()) } else { (info.source.clone(), Value::Null) };
                self.send(ch, perf(ATTACH, vec![Value::String(name), Value::Uint(handle), Value::Bool(!client_receives), Value::Null, Value::Null, src, tgt, Value::Null, Value::Null, initial_dc]));
                self.send(ch, perf(DETACH, vec![Value::Uint(handle), Value::Bool(true), e.to_value()]));
            }
        }
    }

    /// Give a client-sends link fresh credit.
    fn grant(&mut self, ch: u16, handle: u32) {
        let s = self.sessions.get_mut(&ch).expect("session");
        let (next_in, in_win, next_out) = (s.next_incoming_id, s.incoming_window, s.next_outgoing_id);
        let Some(l) = s.links.get_mut(&handle) else { return };
        l.granted = LINK_CREDIT;
        let dc = l.delivery_count;
        self.send(
            ch,
            perf(FLOW, vec![Value::Uint(next_in), Value::Uint(in_win), Value::Uint(next_out), Value::Uint(SESSION_WINDOW), Value::Uint(handle), Value::Uint(dc), Value::Uint(LINK_CREDIT)]),
        );
    }

    fn on_detach(&mut self, remote_channel: u16, body: &Value) {
        let Some(ch) = self.our_channel(remote_channel) else { return };
        let remote_handle = body.field(0).as_u64().unwrap_or(0) as u32;
        let closed = body.field(1).clone();
        let s = self.sessions.get_mut(&ch).expect("session");
        if let Some(h) = s.by_remote.remove(&remote_handle) {
            if let Some(l) = s.links.remove(&h) {
                s.unsettled.retain(|_, (lh, _)| *lh != h);
                self.handler.detach(l.info.id);
            }
            self.send(ch, perf(DETACH, vec![Value::Uint(h), closed]));
        }
    }

    fn on_flow(&mut self, remote_channel: u16, body: &Value) {
        let Some(ch) = self.our_channel(remote_channel) else { return };
        let s = self.sessions.get_mut(&ch).expect("session");
        // Session window: next-incoming-id + incoming-window - our next-outgoing-id.
        let next_in = body.field(0).as_u64().unwrap_or(1) as u32;
        let win = body.field(1).as_u64().unwrap_or(SESSION_WINDOW as u64) as u32;
        s.remote_incoming_window = next_in.wrapping_add(win).wrapping_sub(s.next_outgoing_id);
        let Some(remote_handle) = body.field(4).as_u64() else {
            if body.field(10).as_bool() == Some(true) {
                let (ni, iw, no) = (s.next_incoming_id, s.incoming_window, s.next_outgoing_id);
                self.send(ch, perf(FLOW, vec![Value::Uint(ni), Value::Uint(iw), Value::Uint(no), Value::Uint(SESSION_WINDOW)]));
            }
            return;
        };
        let Some(&h) = s.by_remote.get(&(remote_handle as u32)) else { return };
        let l = s.links.get_mut(&h).expect("link");
        if l.info.client_receives {
            let their_dc = body.field(5).as_u64().map(|v| v as u32).unwrap_or(0);
            let credit = body.field(6).as_u64().unwrap_or(0) as u32;
            l.credit = their_dc.wrapping_add(credit).wrapping_sub(l.delivery_count);
            if l.credit > credit {
                l.credit = credit;
            }
            l.drain = body.field(8).as_bool().unwrap_or(false);
        }
        if body.field(9).as_bool() == Some(true) {
            let (dc, cr) = (l.delivery_count, l.credit);
            let (ni, iw, no) = (s.next_incoming_id, s.incoming_window, s.next_outgoing_id);
            self.send(ch, perf(FLOW, vec![Value::Uint(ni), Value::Uint(iw), Value::Uint(no), Value::Uint(SESSION_WINDOW), Value::Uint(h), Value::Uint(dc), Value::Uint(cr)]));
        }
    }

    fn on_transfer(&mut self, remote_channel: u16, body: &Value, payload: Vec<u8>) {
        let Some(ch) = self.our_channel(remote_channel) else { return };
        let s = self.sessions.get_mut(&ch).expect("session");
        let remote_handle = body.field(0).as_u64().unwrap_or(0) as u32;
        let more = body.field(5).as_bool().unwrap_or(false);
        let aborted = body.field(9).as_bool().unwrap_or(false);
        s.next_incoming_id = s.next_incoming_id.wrapping_add(1);
        s.incoming_window = s.incoming_window.saturating_sub(1);
        let refresh_session = s.incoming_window < SESSION_WINDOW / 2;
        let mut assembled = match s.partial.take() {
            Some(mut p) if p.0 == remote_handle => {
                if p.5.len() + payload.len() > MAX_MESSAGE_SIZE {
                    self.close_with(AmqpError::new(
                        "amqp:link:message-size-exceeded",
                        format!("The message is larger than the {MAX_MESSAGE_SIZE} bytes a link accepts."),
                    ));
                    return;
                }
                p.5.extend_from_slice(&payload);
                p
            }
            _ => (
                remote_handle,
                body.field(1).as_u64().unwrap_or(0) as u32,
                body.field(2).as_bytes().map(<[u8]>::to_vec).unwrap_or_default(),
                body.field(3).as_u64().unwrap_or(0) as u32,
                body.field(4).as_bool().unwrap_or(false),
                payload,
            ),
        };
        if body.field(4).as_bool() == Some(true) {
            assembled.4 = true;
        }
        if aborted {
            return;
        }
        if more {
            s.partial = Some(assembled);
            return;
        }
        let (_, delivery_id, _tag, format, settled, bytes) = assembled;
        let Some(&h) = s.by_remote.get(&remote_handle) else { return };
        let l = s.links.get_mut(&h).expect("link");
        l.delivery_count = l.delivery_count.wrapping_add(1);
        l.granted = l.granted.saturating_sub(1);
        let regrant = l.granted < LINK_CREDIT / 2;
        let id = l.info.id;
        if refresh_session {
            s.incoming_window = SESSION_WINDOW;
        }
        let outcome = self.handler.transfer(id, format, bytes, settled);
        if !settled {
            if let Some(o) = outcome {
                self.send(ch, perf(DISPOSITION, vec![Value::Bool(true), Value::Uint(delivery_id), Value::Null, Value::Bool(true), o.to_value()]));
            }
        }
        if regrant {
            self.grant(ch, h);
        } else if refresh_session {
            let s = self.sessions.get(&ch).expect("session");
            let (ni, no) = (s.next_incoming_id, s.next_outgoing_id);
            self.send(ch, perf(FLOW, vec![Value::Uint(ni), Value::Uint(SESSION_WINDOW), Value::Uint(no), Value::Uint(SESSION_WINDOW)]));
        }
    }

    fn on_disposition(&mut self, remote_channel: u16, body: &Value) {
        let Some(ch) = self.our_channel(remote_channel) else { return };
        // Only dispositions from the receiving side concern our deliveries.
        if body.field(0).as_bool() != Some(true) {
            return;
        }
        let first = body.field(1).as_u64().unwrap_or(0) as u32;
        let last = body.field(2).as_u64().map(|v| v as u32).unwrap_or(first);
        let settled = body.field(3).as_bool().unwrap_or(false);
        let outcome = Outcome::from_value(body.field(4));
        let s = self.sessions.get_mut(&ch).expect("session");
        let ids: Vec<u32> = s.unsettled.range(first..=last).map(|(k, _)| *k).collect();
        let mut settled_now = vec![];
        for d in ids {
            let (h, tag) = if settled || outcome.is_some() { s.unsettled.remove(&d).expect("present") } else { continue };
            if let Some(l) = s.links.get(&h) {
                settled_now.push((l.info.id, tag));
            }
        }
        let mut reply = None;
        for (id, tag) in settled_now {
            if let Some(o) = self.handler.settle(id, &tag, outcome.clone()) {
                reply = Some(o);
            }
        }
        if !settled && outcome.is_some() {
            let state = reply.map(|o| o.to_value()).unwrap_or_else(|| body.field(4).clone());
            self.send(ch, perf(DISPOSITION, vec![Value::Bool(false), Value::Uint(first), Value::Uint(last), Value::Bool(true), state]));
        }
    }

    /// Send what the broker has for links with credit; close links it gave up on.
    fn pump(&mut self) {
        if self.closed {
            return;
        }
        for (id, err) in self.handler.take_link_errors() {
            if let Some(s) = self.sessions.get_mut(&id.channel) {
                if let Some(l) = s.links.remove(&id.handle) {
                    s.by_remote.remove(&l.remote_handle);
                    s.unsettled.retain(|_, (lh, _)| *lh != id.handle);
                    self.send(id.channel, perf(DETACH, vec![Value::Uint(id.handle), Value::Bool(true), err.to_value()]));
                }
            }
        }
        let max_frame = self.remote_max_frame.min(OUR_MAX_FRAME) as usize;
        let channels: Vec<u16> = self.sessions.keys().copied().collect();
        for ch in channels {
            let handles: Vec<u32> = self.sessions[&ch].links.iter().filter(|(_, l)| l.info.client_receives && (l.credit > 0 || l.drain)).map(|(h, _)| *h).collect();
            for h in handles {
                let (credit, id, drain) = {
                    let l = &self.sessions[&ch].links[&h];
                    (l.credit, l.info.id, l.drain)
                };
                let deliveries = if credit > 0 { self.handler.pull(id, credit) } else { vec![] };
                for d in deliveries {
                    let s = self.sessions.get_mut(&ch).expect("session");
                    let delivery_id = s.next_outgoing_id;
                    s.next_outgoing_id = s.next_outgoing_id.wrapping_add(1);
                    s.remote_incoming_window = s.remote_incoming_window.saturating_sub(1);
                    let l = s.links.get_mut(&h).expect("link");
                    l.credit = l.credit.saturating_sub(1);
                    l.delivery_count = l.delivery_count.wrapping_add(1);
                    if !d.settled {
                        s.unsettled.insert(delivery_id, (h, d.tag.clone()));
                    }
                    // Split across frames: leave room for the transfer performative.
                    let room = max_frame.saturating_sub(64 + d.tag.len()).max(256);
                    let chunks: Vec<&[u8]> = if d.payload.is_empty() { vec![&[][..]] } else { d.payload.chunks(room).collect() };
                    let n = chunks.len();
                    for (i, c) in chunks.into_iter().enumerate() {
                        let more = i + 1 < n;
                        let body = if i == 0 {
                            perf(TRANSFER, vec![Value::Uint(h), Value::Uint(delivery_id), Value::Binary(d.tag.clone()), Value::Uint(0), Value::Bool(d.settled), Value::Bool(more)])
                        } else {
                            perf(TRANSFER, vec![Value::Uint(h), Value::Null, Value::Null, Value::Null, Value::Null, Value::Bool(more)])
                        };
                        self.out.extend_from_slice(&frame_bytes(0, ch, Some(&body), c));
                    }
                }
                let s = self.sessions.get_mut(&ch).expect("session");
                let (ni, iw, no) = (s.next_incoming_id, s.incoming_window, s.next_outgoing_id);
                let l = s.links.get_mut(&h).expect("link");
                if drain && l.drain {
                    // Use up the remaining credit and tell the client.
                    l.delivery_count = l.delivery_count.wrapping_add(l.credit);
                    l.credit = 0;
                    l.drain = false;
                    let dc = l.delivery_count;
                    self.send(
                        ch,
                        perf(FLOW, vec![Value::Uint(ni), Value::Uint(iw), Value::Uint(no), Value::Uint(SESSION_WINDOW), Value::Uint(h), Value::Uint(dc), Value::Uint(0), Value::Null, Value::Bool(true)]),
                    );
                }
            }
        }
    }
}
