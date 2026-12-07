// SPDX-License-Identifier: CC0-1.0

//! AMQP messages: the bare message sections and their annotations.

use crate::codec::{encode, DecodeError, Decoder, Value};

pub const HEADER: u64 = 0x70;
pub const DELIVERY_ANNOTATIONS: u64 = 0x71;
pub const MESSAGE_ANNOTATIONS: u64 = 0x72;
pub const PROPERTIES: u64 = 0x73;
pub const APPLICATION_PROPERTIES: u64 = 0x74;
pub const DATA: u64 = 0x75;
pub const AMQP_SEQUENCE: u64 = 0x76;
pub const AMQP_VALUE: u64 = 0x77;
pub const FOOTER: u64 = 0x78;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Header {
    pub durable: Option<bool>,
    pub priority: Option<u8>,
    /// Time to live in milliseconds.
    pub ttl: Option<u32>,
    pub first_acquirer: Option<bool>,
    pub delivery_count: Option<u32>,
}

/// The standard properties; each is kept as its AMQP value (`Null` when absent).
#[derive(Debug, Clone, PartialEq)]
pub struct Properties {
    pub fields: [Value; 13],
}

impl Default for Properties {
    fn default() -> Self {
        Properties { fields: std::array::from_fn(|_| Value::Null) }
    }
}

macro_rules! prop {
    ($get:ident, $set:ident, $i:expr) => {
        pub fn $get(&self) -> &Value {
            &self.fields[$i]
        }
        pub fn $set(&mut self, v: Value) {
            self.fields[$i] = v;
        }
    };
}

impl Properties {
    prop!(message_id, set_message_id, 0);
    prop!(user_id, set_user_id, 1);
    prop!(to, set_to, 2);
    prop!(subject, set_subject, 3);
    prop!(reply_to, set_reply_to, 4);
    prop!(correlation_id, set_correlation_id, 5);
    prop!(content_type, set_content_type, 6);
    prop!(content_encoding, set_content_encoding, 7);
    prop!(absolute_expiry_time, set_absolute_expiry_time, 8);
    prop!(creation_time, set_creation_time, 9);
    prop!(group_id, set_group_id, 10);
    prop!(group_sequence, set_group_sequence, 11);
    prop!(reply_to_group_id, set_reply_to_group_id, 12);
    pub fn is_empty(&self) -> bool {
        self.fields.iter().all(Value::is_null)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Data(Vec<Vec<u8>>),
    Sequence(Vec<Vec<Value>>),
    Value(Value),
    Empty,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub header: Option<Header>,
    pub delivery_annotations: Vec<(Value, Value)>,
    pub message_annotations: Vec<(Value, Value)>,
    pub properties: Properties,
    pub application_properties: Vec<(Value, Value)>,
    pub body: Body,
    pub footer: Vec<(Value, Value)>,
}

impl Default for Message {
    fn default() -> Self {
        Message {
            header: None,
            delivery_annotations: vec![],
            message_annotations: vec![],
            properties: Properties::default(),
            application_properties: vec![],
            body: Body::Empty,
            footer: vec![],
        }
    }
}

fn map_get<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
}

fn map_set(m: &mut Vec<(Value, Value)>, key: Value, v: Value) {
    let name = key.as_str().map(str::to_string);
    if let Some(slot) = m.iter_mut().find(|(k, _)| k.as_str().map(str::to_string) == name) {
        slot.1 = v;
    } else {
        m.push((key, v));
    }
}

impl Message {
    /// A message whose body is an AMQP value (management requests and replies).
    pub fn with_value(v: Value) -> Self {
        Message { body: Body::Value(v), ..Default::default() }
    }
    pub fn annotation(&self, key: &str) -> Option<&Value> {
        map_get(&self.message_annotations, key)
    }
    pub fn set_annotation(&mut self, key: &str, v: Value) {
        map_set(&mut self.message_annotations, Value::sym(key), v);
    }
    pub fn remove_annotation(&mut self, key: &str) {
        self.message_annotations.retain(|(k, _)| k.as_str() != Some(key));
    }
    pub fn app_property(&self, key: &str) -> Option<&Value> {
        map_get(&self.application_properties, key)
    }
    pub fn set_app_property(&mut self, key: &str, v: Value) {
        map_set(&mut self.application_properties, Value::str(key), v);
    }
    pub fn body_value(&self) -> &Value {
        static NULL: Value = Value::Null;
        match &self.body {
            Body::Value(v) => v,
            _ => &NULL,
        }
    }
    /// The size the service counts: the encoded body plus properties.
    pub fn encoded_len(&self) -> usize {
        self.encode().len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(h) = &self.header {
            let mut f = vec![
                h.durable.map(Value::Bool).unwrap_or(Value::Null),
                h.priority.map(Value::Ubyte).unwrap_or(Value::Null),
                h.ttl.map(Value::Uint).unwrap_or(Value::Null),
                h.first_acquirer.map(Value::Bool).unwrap_or(Value::Null),
                h.delivery_count.map(Value::Uint).unwrap_or(Value::Null),
            ];
            trim(&mut f);
            encode(&Value::described(HEADER, Value::List(f)), &mut out);
        }
        for (code, m) in [(DELIVERY_ANNOTATIONS, &self.delivery_annotations), (MESSAGE_ANNOTATIONS, &self.message_annotations)] {
            if !m.is_empty() {
                encode(&Value::described(code, Value::Map(m.clone())), &mut out);
            }
        }
        if !self.properties.is_empty() {
            let mut f = self.properties.fields.to_vec();
            trim(&mut f);
            encode(&Value::described(PROPERTIES, Value::List(f)), &mut out);
        }
        if !self.application_properties.is_empty() {
            encode(&Value::described(APPLICATION_PROPERTIES, Value::Map(self.application_properties.clone())), &mut out);
        }
        match &self.body {
            Body::Data(parts) => {
                for p in parts {
                    encode(&Value::described(DATA, Value::Binary(p.clone())), &mut out);
                }
            }
            Body::Sequence(seqs) => {
                for s in seqs {
                    encode(&Value::described(AMQP_SEQUENCE, Value::List(s.clone())), &mut out);
                }
            }
            Body::Value(v) => encode(&Value::described(AMQP_VALUE, v.clone()), &mut out),
            Body::Empty => {}
        }
        if !self.footer.is_empty() {
            encode(&Value::described(FOOTER, Value::Map(self.footer.clone())), &mut out);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Message, DecodeError> {
        let mut d = Decoder::new(b);
        let mut m = Message::default();
        while d.remaining() > 0 {
            let section = d.value()?;
            let code = section.descriptor().ok_or_else(|| DecodeError("message section without a descriptor".into()))?;
            let inner = section.inner();
            let map = || inner.as_map().cloned().unwrap_or_default();
            match code {
                HEADER => {
                    m.header = Some(Header {
                        durable: section.field(0).as_bool(),
                        priority: section.field(1).as_u64().map(|v| v as u8),
                        ttl: section.field(2).as_u64().map(|v| v as u32),
                        first_acquirer: section.field(3).as_bool(),
                        delivery_count: section.field(4).as_u64().map(|v| v as u32),
                    })
                }
                DELIVERY_ANNOTATIONS => m.delivery_annotations = map(),
                MESSAGE_ANNOTATIONS => m.message_annotations = map(),
                PROPERTIES => {
                    for i in 0..13 {
                        m.properties.fields[i] = section.field(i).clone();
                    }
                }
                APPLICATION_PROPERTIES => m.application_properties = map(),
                DATA => {
                    let bytes = inner.as_bytes().map(<[u8]>::to_vec).unwrap_or_default();
                    match &mut m.body {
                        Body::Data(parts) => parts.push(bytes),
                        _ => m.body = Body::Data(vec![bytes]),
                    }
                }
                AMQP_SEQUENCE => {
                    let items = inner.as_list().cloned().unwrap_or_default();
                    match &mut m.body {
                        Body::Sequence(s) => s.push(items),
                        _ => m.body = Body::Sequence(vec![items]),
                    }
                }
                AMQP_VALUE => m.body = Body::Value(inner.clone()),
                FOOTER => m.footer = map(),
                other => return Err(DecodeError(format!("unknown message section 0x{other:x}"))),
            }
        }
        Ok(m)
    }
}

/// Drop trailing nulls from a list-encoded composite.
pub fn trim(f: &mut Vec<Value>) {
    while f.last().is_some_and(Value::is_null) {
        f.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut m = Message { body: Body::Data(vec![b"hello".to_vec()]), ..Default::default() };
        m.header = Some(Header { delivery_count: Some(2), ttl: Some(1000), ..Default::default() });
        m.properties.set_message_id(Value::str("id1"));
        m.properties.set_content_type(Value::sym("text/plain"));
        m.set_annotation("x-opt-sequence-number", Value::Long(7));
        m.set_app_property("color", Value::str("red"));
        let back = Message::decode(&m.encode()).unwrap();
        assert_eq!(back, m);
    }
}
