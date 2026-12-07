// SPDX-License-Identifier: CC0-1.0

//! A small server-side AMQP 1.0 engine.
//!
//! * [`codec`]: the type system and its binary encoding;
//! * [`message`]: message sections;
//! * [`conn`]: protocol headers, SASL, framing, sessions, links, flow control
//!   and transfers; services implement [`conn::Broker`] / [`conn::Handler`];
//! * [`ws`]: AMQP over WebSocket (`AMQPWSB10`), as a byte stream.

pub mod codec;
pub mod conn;
pub mod message;
pub mod ws;

pub use codec::Value;
pub use conn::{serve, AmqpError, Broker, ConnInfo, Handler, LinkId, LinkInfo, LinkReply, OutDelivery, Outcome};
pub use message::{Body, Header, Message};
