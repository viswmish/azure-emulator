// SPDX-License-Identifier: CC0-1.0

//! Non-HTTP protocols a service can claim. Today: AMQP 1.0, which Service Bus
//! (and Event Hubs-style clients) speak on `5672` (plain, what
//! `UseDevelopmentEmulator=true` connection strings use), `5671` (TLS), on the
//! main port (a plain connection that starts with `AMQP`), over WebSocket at
//! `/$servicebus/websocket`, and through `CONNECT` tunnels to port 5671.

use engine::InMemoryEngine;
use std::sync::Arc;

/// Registered once at start-up; kept across `POST /__admin/reset` (a provided
/// singleton, not resettable state).
#[derive(Default)]
struct Protocols {
    amqp: parking_lot::Mutex<Option<Arc<dyn amqp::Broker>>>,
}

fn protocols(engine: &InMemoryEngine) -> Arc<Protocols> {
    if let Some(p) = engine.get::<Protocols>() {
        return p;
    }
    let p = Arc::new(Protocols::default());
    engine.provide(p.clone());
    p
}

/// Make `broker` the emulator's AMQP endpoint.
pub fn register_amqp(engine: &InMemoryEngine, broker: Arc<dyn amqp::Broker>) {
    *protocols(engine).amqp.lock() = Some(broker);
}

pub fn amqp_broker(engine: &InMemoryEngine) -> Option<Arc<dyn amqp::Broker>> {
    protocols(engine).amqp.lock().clone()
}

/// Paths at which AMQP over WebSocket is accepted.
pub fn is_amqp_websocket_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.starts_with("/$servicebus/websocket") || p.starts_with("/%24servicebus/websocket")
}
