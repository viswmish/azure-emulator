// SPDX-License-Identifier: CC0-1.0

//! The AMQP 1.0 type system: values and their binary encoding.

use std::fmt;

/// An AMQP value. Maps keep their order and allow any key type.
#[derive(Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Ubyte(u8),
    Ushort(u16),
    Uint(u32),
    Ulong(u64),
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Char(char),
    /// Milliseconds since the Unix epoch.
    Timestamp(i64),
    Uuid([u8; 16]),
    Binary(Vec<u8>),
    String(String),
    Symbol(String),
    List(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Array(Vec<Value>),
    Described(Box<Value>, Box<Value>),
    /// decimal32/64/128, kept as raw bytes.
    Decimal(Vec<u8>),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "null"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Ubyte(v) => write!(f, "{v}ub"),
            Value::Ushort(v) => write!(f, "{v}us"),
            Value::Uint(v) => write!(f, "{v}u"),
            Value::Ulong(v) => write!(f, "{v}ul"),
            Value::Byte(v) => write!(f, "{v}b"),
            Value::Short(v) => write!(f, "{v}s"),
            Value::Int(v) => write!(f, "{v}i"),
            Value::Long(v) => write!(f, "{v}l"),
            Value::Float(v) => write!(f, "{v}f"),
            Value::Double(v) => write!(f, "{v}d"),
            Value::Char(v) => write!(f, "'{v}'"),
            Value::Timestamp(v) => write!(f, "ts({v})"),
            Value::Uuid(v) => write!(f, "uuid({})", uuid::Uuid::from_bytes(*v)),
            Value::Binary(v) => write!(f, "bin({} bytes)", v.len()),
            Value::String(s) => write!(f, "{s:?}"),
            Value::Symbol(s) => write!(f, ":{s}"),
            Value::List(l) => f.debug_list().entries(l).finish(),
            Value::Map(m) => f.debug_map().entries(m.iter().map(|(k, v)| (k, v))).finish(),
            Value::Array(a) => write!(f, "array{a:?}"),
            Value::Described(d, v) => write!(f, "{d:?}:{v:?}"),
            Value::Decimal(b) => write!(f, "decimal({b:?})"),
        }
    }
}

impl Value {
    pub fn sym(s: &str) -> Value {
        Value::Symbol(s.to_string())
    }
    pub fn str(s: &str) -> Value {
        Value::String(s.to_string())
    }
    pub fn described(code: u64, v: Value) -> Value {
        Value::Described(Box::new(Value::Ulong(code)), Box::new(v))
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    /// The descriptor code of a described value with a numeric descriptor.
    pub fn descriptor(&self) -> Option<u64> {
        match self {
            Value::Described(d, _) => match **d {
                Value::Ulong(c) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn descriptor_symbol(&self) -> Option<&str> {
        match self {
            Value::Described(d, _) => d.as_str(),
            _ => None,
        }
    }
    /// The value inside a described value (or the value itself).
    pub fn inner(&self) -> &Value {
        match self {
            Value::Described(_, v) => v,
            v => v,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) | Value::Symbol(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Value::Ubyte(v) => Some(v as u64),
            Value::Ushort(v) => Some(v as u64),
            Value::Uint(v) => Some(v as u64),
            Value::Ulong(v) => Some(v),
            Value::Byte(v) if v >= 0 => Some(v as u64),
            Value::Short(v) if v >= 0 => Some(v as u64),
            Value::Int(v) if v >= 0 => Some(v as u64),
            Value::Long(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Value::Byte(v) => Some(v as i64),
            Value::Short(v) => Some(v as i64),
            Value::Int(v) => Some(v as i64),
            Value::Long(v) => Some(v),
            Value::Timestamp(v) => Some(v),
            _ => self.as_u64().and_then(|v| i64::try_from(v).ok()),
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Value::Float(v) => Some(v as f64),
            Value::Double(v) => Some(v),
            _ => self.as_i64().map(|v| v as f64),
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Binary(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_list(&self) -> Option<&Vec<Value>> {
        match self {
            Value::List(l) | Value::Array(l) => Some(l),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&Vec<(Value, Value)>> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }
    /// Look a key up in a map by its string or symbol name.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }
    /// Field `i` of a described list (a performative or section), `Null` when absent.
    pub fn field(&self, i: usize) -> &Value {
        static NULL: Value = Value::Null;
        self.inner().as_list().and_then(|l| l.get(i)).unwrap_or(&NULL)
    }
}

// ---------------------------------------------------------------------------
// Encoding.

pub fn encode(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.push(0x40),
        Value::Bool(true) => out.push(0x41),
        Value::Bool(false) => out.push(0x42),
        Value::Ubyte(b) => {
            out.push(0x50);
            out.push(*b)
        }
        Value::Ushort(n) => {
            out.push(0x60);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Uint(0) => out.push(0x43),
        Value::Uint(n) if *n < 256 => {
            out.push(0x52);
            out.push(*n as u8)
        }
        Value::Uint(n) => {
            out.push(0x70);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Ulong(0) => out.push(0x44),
        Value::Ulong(n) if *n < 256 => {
            out.push(0x53);
            out.push(*n as u8)
        }
        Value::Ulong(n) => {
            out.push(0x80);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Byte(n) => {
            out.push(0x51);
            out.push(*n as u8)
        }
        Value::Short(n) => {
            out.push(0x61);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Int(n) if (-128..128).contains(n) => {
            out.push(0x54);
            out.push(*n as i8 as u8)
        }
        Value::Int(n) => {
            out.push(0x71);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Long(n) if (-128..128).contains(n) => {
            out.push(0x55);
            out.push(*n as i8 as u8)
        }
        Value::Long(n) => {
            out.push(0x81);
            out.extend_from_slice(&n.to_be_bytes())
        }
        Value::Float(f) => {
            out.push(0x72);
            out.extend_from_slice(&f.to_be_bytes())
        }
        Value::Double(f) => {
            out.push(0x82);
            out.extend_from_slice(&f.to_be_bytes())
        }
        Value::Char(c) => {
            out.push(0x73);
            out.extend_from_slice(&(*c as u32).to_be_bytes())
        }
        Value::Timestamp(t) => {
            out.push(0x83);
            out.extend_from_slice(&t.to_be_bytes())
        }
        Value::Uuid(u) => {
            out.push(0x98);
            out.extend_from_slice(u)
        }
        Value::Binary(b) => variable(out, 0xa0, 0xb0, b),
        Value::String(s) => variable(out, 0xa1, 0xb1, s.as_bytes()),
        Value::Symbol(s) => variable(out, 0xa3, 0xb3, s.as_bytes()),
        Value::List(items) => {
            if items.is_empty() {
                out.push(0x45);
                return;
            }
            let mut body = Vec::new();
            for i in items {
                encode(i, &mut body);
            }
            compound(out, 0xc0, 0xd0, items.len(), &body);
        }
        Value::Map(entries) => {
            let mut body = Vec::new();
            for (k, v) in entries {
                encode(k, &mut body);
                encode(v, &mut body);
            }
            compound(out, 0xc1, 0xd1, entries.len() * 2, &body);
        }
        Value::Array(items) => encode_array(items, out),
        Value::Described(d, v) => {
            out.push(0x00);
            encode(d, out);
            encode(v, out);
        }
        Value::Decimal(b) => {
            out.push(match b.len() {
                4 => 0x74,
                8 => 0x84,
                _ => 0x94,
            });
            out.extend_from_slice(b);
        }
    }
}

fn variable(out: &mut Vec<u8>, small: u8, large: u8, b: &[u8]) {
    if b.len() < 256 {
        out.push(small);
        out.push(b.len() as u8);
    } else {
        out.push(large);
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(b);
}

fn compound(out: &mut Vec<u8>, small: u8, large: u8, count: usize, body: &[u8]) {
    if body.len() + 1 < 256 && count < 256 {
        out.push(small);
        out.push((body.len() + 1) as u8);
        out.push(count as u8);
    } else {
        out.push(large);
        out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(&(count as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
}

/// The constructor and fixed-width payload of an array element.
fn encode_array(items: &[Value], out: &mut Vec<u8>) {
    let mut body = Vec::new();
    let ctor: Vec<u8> = match items.first() {
        None => vec![0x40],
        Some(first) => {
            // Encode each element with the widest constructor of its type, then
            // strip the per-element constructor byte.
            let (code, descriptor) = array_ctor(first);
            for i in items {
                let v = match (i, &descriptor) {
                    (Value::Described(_, v), Some(_)) => v.as_ref(),
                    (v, _) => v,
                };
                encode_wide(v, code, &mut body);
            }
            let mut c = Vec::new();
            if let Some(d) = descriptor {
                c.push(0x00);
                encode(&d, &mut c);
            }
            c.push(code);
            c
        }
    };
    let size = ctor.len() + body.len() + 4;
    out.push(0xf0);
    out.extend_from_slice(&(size as u32).to_be_bytes());
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    out.extend_from_slice(&ctor);
    out.extend_from_slice(&body);
}

fn array_ctor(v: &Value) -> (u8, Option<Value>) {
    match v {
        Value::Described(d, inner) => (array_ctor(inner).0, Some((**d).clone())),
        Value::Null => (0x40, None),
        Value::Bool(_) => (0x56, None),
        Value::Ubyte(_) => (0x50, None),
        Value::Ushort(_) => (0x60, None),
        Value::Uint(_) => (0x70, None),
        Value::Ulong(_) => (0x80, None),
        Value::Byte(_) => (0x51, None),
        Value::Short(_) => (0x61, None),
        Value::Int(_) => (0x71, None),
        Value::Long(_) => (0x81, None),
        Value::Float(_) => (0x72, None),
        Value::Double(_) => (0x82, None),
        Value::Char(_) => (0x73, None),
        Value::Timestamp(_) => (0x83, None),
        Value::Uuid(_) => (0x98, None),
        Value::Binary(_) => (0xb0, None),
        Value::String(_) => (0xb1, None),
        Value::Symbol(_) => (0xb3, None),
        Value::List(_) => (0xd0, None),
        Value::Map(_) => (0xd1, None),
        Value::Array(_) => (0xf0, None),
        Value::Decimal(b) => (if b.len() == 4 { 0x74 } else if b.len() == 8 { 0x84 } else { 0x94 }, None),
    }
}

fn encode_wide(v: &Value, code: u8, out: &mut Vec<u8>) {
    let mut tmp = Vec::new();
    match (v, code) {
        (Value::Bool(b), 0x56) => out.push(*b as u8),
        (Value::Uint(n), 0x70) => out.extend_from_slice(&n.to_be_bytes()),
        (Value::Ulong(n), 0x80) => out.extend_from_slice(&n.to_be_bytes()),
        (Value::Int(n), 0x71) => out.extend_from_slice(&n.to_be_bytes()),
        (Value::Long(n), 0x81) => out.extend_from_slice(&n.to_be_bytes()),
        (Value::Binary(b), 0xb0) => {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b)
        }
        (Value::String(s), 0xb1) | (Value::Symbol(s), 0xb3) => {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes())
        }
        (Value::List(items), 0xd0) => {
            let mut body = Vec::new();
            for i in items {
                encode(i, &mut body);
            }
            out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            out.extend_from_slice(&body);
        }
        (Value::Map(entries), 0xd1) => {
            let mut body = Vec::new();
            for (k, v) in entries {
                encode(k, &mut body);
                encode(v, &mut body);
            }
            out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
            out.extend_from_slice(&((entries.len() * 2) as u32).to_be_bytes());
            out.extend_from_slice(&body);
        }
        (Value::Array(items), 0xf0) => {
            encode_array(items, &mut tmp);
            out.extend_from_slice(&tmp[1..]);
        }
        (Value::Null, 0x40) => {}
        _ => {
            // Fixed-width types: the normal encoding without its constructor.
            encode(v, &mut tmp);
            out.extend_from_slice(&tmp[1..]);
        }
    }
}

pub fn to_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode(v, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Decoding.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AMQP decode error: {}", self.0)
    }
}

pub struct Decoder<'a> {
    buf: &'a [u8],
    pub pos: usize,
    depth: usize,
}

/// How deeply values may nest (described values, lists, maps, arrays). Real AMQP
/// traffic nests a handful of levels; the limit stops a crafted frame from
/// overflowing the stack, which would abort the whole process.
pub const MAX_DEPTH: usize = 64;

type R<T> = Result<T, DecodeError>;

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Decoder { buf, pos: 0, depth: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if self.remaining() < n {
            return Err(DecodeError(format!("need {n} bytes, have {}", self.remaining())));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N"))
    }

    pub fn value(&mut self) -> R<Value> {
        self.enter()?;
        let out = self.value_inner();
        self.depth -= 1;
        out
    }

    fn value_inner(&mut self) -> R<Value> {
        let code = self.u8()?;
        if code == 0x00 {
            let d = self.value()?;
            let v = self.value()?;
            return Ok(Value::Described(Box::new(d), Box::new(v)));
        }
        self.typed(code)
    }

    fn enter(&mut self) -> R<()> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeError(format!("values nest more than {MAX_DEPTH} levels deep")));
        }
        self.depth += 1;
        Ok(())
    }

    fn typed(&mut self, code: u8) -> R<Value> {
        self.enter()?;
        let out = self.typed_inner(code);
        self.depth -= 1;
        out
    }

    fn typed_inner(&mut self, code: u8) -> R<Value> {
        Ok(match code {
            0x40 => Value::Null,
            0x41 => Value::Bool(true),
            0x42 => Value::Bool(false),
            0x56 => Value::Bool(self.u8()? != 0),
            0x50 => Value::Ubyte(self.u8()?),
            0x60 => Value::Ushort(u16::from_be_bytes(self.arr()?)),
            0x70 => Value::Uint(self.u32()?),
            0x52 => Value::Uint(self.u8()? as u32),
            0x43 => Value::Uint(0),
            0x80 => Value::Ulong(u64::from_be_bytes(self.arr()?)),
            0x53 => Value::Ulong(self.u8()? as u64),
            0x44 => Value::Ulong(0),
            0x51 => Value::Byte(self.u8()? as i8),
            0x61 => Value::Short(i16::from_be_bytes(self.arr()?)),
            0x71 => Value::Int(i32::from_be_bytes(self.arr()?)),
            0x54 => Value::Int(self.u8()? as i8 as i32),
            0x81 => Value::Long(i64::from_be_bytes(self.arr()?)),
            0x55 => Value::Long(self.u8()? as i8 as i64),
            0x72 => Value::Float(f32::from_be_bytes(self.arr()?)),
            0x82 => Value::Double(f64::from_be_bytes(self.arr()?)),
            0x74 => Value::Decimal(self.take(4)?.to_vec()),
            0x84 => Value::Decimal(self.take(8)?.to_vec()),
            0x94 => Value::Decimal(self.take(16)?.to_vec()),
            0x73 => Value::Char(char::from_u32(self.u32()?).unwrap_or('\u{fffd}')),
            0x83 => Value::Timestamp(i64::from_be_bytes(self.arr()?)),
            0x98 => Value::Uuid(self.arr()?),
            0xa0 => {
                let n = self.u8()? as usize;
                Value::Binary(self.take(n)?.to_vec())
            }
            0xb0 => {
                let n = self.u32()? as usize;
                Value::Binary(self.take(n)?.to_vec())
            }
            0xa1 | 0xa3 => {
                let n = self.u8()? as usize;
                let s = String::from_utf8_lossy(self.take(n)?).into_owned();
                if code == 0xa1 {
                    Value::String(s)
                } else {
                    Value::Symbol(s)
                }
            }
            0xb1 | 0xb3 => {
                let n = self.u32()? as usize;
                let s = String::from_utf8_lossy(self.take(n)?).into_owned();
                if code == 0xb1 {
                    Value::String(s)
                } else {
                    Value::Symbol(s)
                }
            }
            0x45 => Value::List(vec![]),
            0xc0 | 0xd0 | 0xc1 | 0xd1 => {
                let (size, count) = if code & 0x10 == 0 {
                    let s = self.u8()? as usize;
                    (s.saturating_sub(1), self.u8()? as usize)
                } else {
                    let s = self.u32()? as usize;
                    (s.saturating_sub(4), self.u32()? as usize)
                };
                let end = self.pos + size;
                if end > self.buf.len() {
                    return Err(DecodeError("compound value overruns its buffer".into()));
                }
                // Every element takes at least one byte.
                if count > size {
                    return Err(DecodeError(format!("compound value claims {count} elements in {size} bytes")));
                }
                let mut items = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    items.push(self.value()?);
                }
                self.pos = end;
                if code == 0xc0 || code == 0xd0 {
                    Value::List(items)
                } else {
                    let mut m = Vec::with_capacity(items.len() / 2);
                    let mut it = items.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        m.push((k, v));
                    }
                    Value::Map(m)
                }
            }
            0xe0 | 0xf0 => {
                let (size, count) = if code == 0xe0 {
                    let s = self.u8()? as usize;
                    (s.saturating_sub(1), self.u8()? as usize)
                } else {
                    let s = self.u32()? as usize;
                    (s.saturating_sub(4), self.u32()? as usize)
                };
                let end = self.pos + size;
                if end > self.buf.len() {
                    return Err(DecodeError("array overruns its buffer".into()));
                }
                // Elements of zero-width types (null, true, ...) take no bytes, so the
                // count alone could ask for billions of them: hold it to the size.
                if count > size {
                    return Err(DecodeError(format!("array claims {count} elements in {size} bytes")));
                }
                let mut ctor = self.u8()?;
                let mut descriptor = None;
                if ctor == 0x00 {
                    descriptor = Some(self.value()?);
                    ctor = self.u8()?;
                }
                let mut items = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    let v = self.typed(ctor)?;
                    items.push(match &descriptor {
                        Some(d) => Value::Described(Box::new(d.clone()), Box::new(v)),
                        None => v,
                    });
                }
                self.pos = end;
                Value::Array(items)
            }
            other => return Err(DecodeError(format!("unknown type constructor 0x{other:02x}"))),
        })
    }
}

pub fn from_bytes(b: &[u8]) -> R<Value> {
    Decoder::new(b).value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let v = Value::described(
            0x10,
            Value::List(vec![
                Value::str("container"),
                Value::Null,
                Value::Uint(65536),
                Value::Ushort(1),
                Value::Map(vec![(Value::sym("k"), Value::Long(-5)), (Value::sym("big"), Value::Binary(vec![7; 300]))]),
                Value::Array(vec![Value::sym("a"), Value::sym("bb")]),
                Value::Timestamp(1_700_000_000_000),
                Value::Uuid([1; 16]),
                Value::Double(1.5),
                Value::Array(vec![]),
            ]),
        );
        let b = to_bytes(&v);
        let mut back = from_bytes(&b).unwrap();
        // An empty array decodes back as an empty array of nulls.
        if let Value::Described(_, l) = &mut back {
            if let Value::List(items) = l.as_mut() {
                assert_eq!(items[9], Value::Array(vec![]));
            }
        }
        assert_eq!(back, v);
    }

    #[test]
    fn deep_nesting_is_refused_not_a_stack_overflow() {
        let mut b = Vec::new();
        for _ in 0..100_000 {
            b.extend_from_slice(&[0xc0, 0xff, 0x01]);
        }
        b.push(0x40);
        let err = from_bytes(&b).unwrap_err();
        assert!(err.0.contains("nest"), "{}", err.0);
        let described = [vec![0x00u8; 100_000], vec![0x40]].concat();
        assert!(from_bytes(&described).is_err());
        let mut arrays = Vec::new();
        for _ in 0..100_000 {
            arrays.extend_from_slice(&[0xe0, 0xff, 0x01]);
        }
        assert!(from_bytes(&arrays).is_err());
    }

    #[test]
    fn element_counts_are_held_to_the_size() {
        // array32 of 200 million zero-width nulls in ten bytes.
        let b = [0xf0, 0, 0, 0, 4, 0x0b, 0xeb, 0xc2, 0x00, 0x40];
        assert!(from_bytes(&b).is_err());
        // list32 claiming more elements than bytes.
        let b = [0xd0, 0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff, 0x40];
        assert!(from_bytes(&b).is_err());
        // Moderate nesting still decodes.
        let mut v = Value::Null;
        for _ in 0..20 {
            v = Value::List(vec![v]);
        }
        assert_eq!(from_bytes(&to_bytes(&v)).unwrap(), v);
    }
}
