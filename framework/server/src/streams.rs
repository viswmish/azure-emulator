// SPDX-License-Identifier: CC0-1.0

//! Non-HTTP protocols a service can claim. Today: AMQP 1.0, which Service Bus
//! (and Event Hubs-style clients) speak on `5672` (plain, what
//! `UseDevelopmentEmulator=true` connection strings use), `5671` (TLS), on the
//! main port (a plain connection that starts with `AMQP`), over WebSocket at
//! `/$servicebus/websocket`, and through `CONNECT` tunnels to port 5671.

use engine::InMemoryEngine;
use std::sync::Arc;

#[derive(Default)]
struct Protocols {
    amqp: Option<Arc<dyn amqp::Broker>>,
}

/// Make `broker` the emulator's AMQP endpoint.
pub fn register_amqp(engine: &InMemoryEngine, broker: Arc<dyn amqp::Broker>) {
    engine.state::<Protocols>().lock().amqp = Some(broker);
}

pub fn amqp_broker(engine: &InMemoryEngine) -> Option<Arc<dyn amqp::Broker>> {
    engine.state::<Protocols>().lock().amqp.clone()
}

/// Paths at which AMQP over WebSocket is accepted.
pub fn is_amqp_websocket_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.starts_with("/$servicebus/websocket") || p.starts_with("/%24servicebus/websocket")
}
