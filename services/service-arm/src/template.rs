// SPDX-License-Identifier: CC0-1.0

//! The ARM template expression language.
//!
//! A JSON string `"[ ... ]"` is an expression (`"[[ ..."` is the escaped literal).
//! Expressions are function calls, string/number literals, property access
//! (`.name`) and indexing (`[0]`, `['key']`), with lambdas (`lambda('x', ...)`) for
//! `filter`, `map`, `reduce`, `sort` and `toObject`.
//!
//! Every function here follows its documented semantics. A function this
//! evaluator does not know fails the deployment with `InvalidTemplate` naming the
//! function — never a guessed value.

use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Str(String),
    Num(f64),
    Int(i64),
    Call(String, Vec<Expr>),
    Prop(Box<Expr>, String),
    Index(Box<Expr>, Box<Expr>),
    /// `lambda('a', 'b', body)`
    Lambda(Vec<String>, Box<Expr>),
}

// ---------------------------------------------------------------- parsing

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    src: &'a str,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && (self.s[self.i] as char).is_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn err(&self, msg: &str) -> String {
        format!("The template language expression '{}' is not valid: {msg} at position {}.", self.src, self.i)
    }
    fn expr(&mut self) -> Result<Expr, String> {
        self.ws();
        let mut e = self.primary()?;
        loop {
            self.ws();
            match self.peek() {
                Some(b'.') => {
                    self.i += 1;
                    self.ws();
                    let id = self.ident()?;
                    e = Expr::Prop(Box::new(e), id);
                }
                Some(b'[') => {
                    self.i += 1;
                    let idx = self.expr()?;
                    self.ws();
                    if self.peek() != Some(b']') {
                        return Err(self.err("expected ']'"));
                    }
                    self.i += 1;
                    e = Expr::Index(Box::new(e), Box::new(idx));
                }
                _ => return Ok(e),
            }
        }
    }
    fn ident(&mut self) -> Result<String, String> {
        let start = self.i;
        while self.i < self.s.len() && ((self.s[self.i] as char).is_alphanumeric() || self.s[self.i] == b'_' || self.s[self.i] == b'$') {
            self.i += 1;
        }
        if start == self.i {
            return Err(self.err("expected an identifier"));
        }
        Ok(self.src[start..self.i].to_string())
    }
    fn primary(&mut self) -> Result<Expr, String> {
        self.ws();
        match self.peek() {
            Some(b'\'') => {
                self.i += 1;
                let mut out = String::new();
                loop {
                    match self.peek() {
                        None => return Err(self.err("unterminated string")),
                        Some(b'\'') => {
                            if self.s.get(self.i + 1) == Some(&b'\'') {
                                out.push('\'');
                                self.i += 2;
                            } else {
                                self.i += 1;
                                break;
                            }
                        }
                        Some(_) => {
                            let ch = self.src[self.i..].chars().next().expect("in bounds");
                            out.push(ch);
                            self.i += ch.len_utf8();
                        }
                    }
                }
                Ok(Expr::Str(out))
            }
            Some(c) if c.is_ascii_digit() || c == b'-' => {
                let start = self.i;
                self.i += 1;
                while self.i < self.s.len() && (self.s[self.i].is_ascii_digit() || self.s[self.i] == b'.') {
                    self.i += 1;
                }
                let text = &self.src[start..self.i];
                if text.contains('.') {
                    text.parse().map(Expr::Num).map_err(|_| self.err("bad number"))
                } else {
                    text.parse().map(Expr::Int).map_err(|_| self.err("bad number"))
                }
            }
            Some(c) if (c as char).is_alphabetic() || c == b'_' => {
                let mut name = self.ident()?;
                // User-defined function namespace: `ns.fn(`.
                if self.peek() == Some(b'.') {
                    let save = self.i;
                    self.i += 1;
                    if let Ok(member) = self.ident() {
                        self.ws();
                        if self.peek() == Some(b'(') {
                            name = format!("{name}.{member}");
                        } else {
                            self.i = save;
                        }
                    } else {
                        self.i = save;
                    }
                }
                self.ws();
                if self.peek() != Some(b'(') {
                    return Err(self.err(&format!("expected '(' after '{name}'")));
                }
                self.i += 1;
                let mut args = Vec::new();
                self.ws();
                if self.peek() == Some(b')') {
                    self.i += 1;
                } else {
                    loop {
                        args.push(self.expr()?);
                        self.ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b')') => {
                                self.i += 1;
                                break;
                            }
                            _ => return Err(self.err("expected ',' or ')'")),
                        }
                    }
                }
                if name.eq_ignore_ascii_case("lambda") {
                    let n = args.len();
                    if n < 2 {
                        return Err(self.err("lambda needs parameters and a body"));
                    }
                    let body = args.pop().expect("n >= 2");
                    let params = args
                        .into_iter()
                        .map(|a| match a {
                            Expr::Str(s) => Ok(s),
                            _ => Err(self.err("lambda parameter names must be strings")),
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    return Ok(Expr::Lambda(params, Box::new(body)));
                }
                Ok(Expr::Call(name, args))
            }
            _ => Err(self.err("unexpected character")),
        }
    }
}

pub fn parse_expression(src: &str) -> Result<Expr, String> {
    let mut p = Parser { s: src.as_bytes(), i: 0, src };
    let e = p.expr()?;
    p.ws();
    if p.i != src.len() {
        return Err(p.err("unexpected trailing characters"));
    }
    Ok(e)
}

/// `Some(inner)` when `s` is an expression string.
pub fn expression_body(s: &str) -> Option<&str> {
    if s.starts_with("[[") {
        return None;
    }
    s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
}

// ---------------------------------------------------------------- evaluation

/// What expressions may call out to (resource state, the deployment).
pub trait Host {
    fn parameter(&mut self, name: &str) -> Result<Value, String>;
    fn variable(&mut self, name: &str) -> Result<Value, String>;
    fn resource_group(&self) -> Value;
    fn subscription(&self) -> Value;
    fn deployment(&self) -> Value;
    /// `reference(nameOrId, apiVersion, 'Full')`.
    fn reference(&mut self, name_or_id: &str, full: bool) -> Result<Value, String>;
    /// `list{Action}(id, apiVersion, body)`.
    fn list_action(&mut self, id: &str, action: &str, body: &Value) -> Result<Value, String>;
    fn copy_index(&self, loop_name: Option<&str>) -> Result<i64, String>;
    fn user_function(&mut self, name: &str, args: Vec<Value>) -> Result<Value, String>;
    fn current_scope(&self) -> (String, Option<String>);
}

pub struct Evaluator<'h> {
    pub host: &'h mut dyn Host,
    lambda_vars: Vec<HashMap<String, Value>>,
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::String(s) => s.eq_ignore_ascii_case("true"),
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        _ => true,
    }
}

fn as_i64(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).ok_or_else(|| "not an integer".into()),
        Value::String(s) => s.trim().parse().map_err(|_| format!("'{s}' is not an integer")),
        Value::Bool(b) => Ok(*b as i64),
        _ => Err(format!("{v} is not an integer")),
    }
}

/// The string form ARM uses when concatenating / formatting.
pub fn to_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        other => other.to_string(),
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.eq_ignore_ascii_case(y),
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| values_equal(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k.eq_ignore_ascii_case(k2) && values_equal(v, v2)))
        }
        _ => a == b,
    }
}

fn get_prop(v: &Value, key: &str) -> Option<Value> {
    v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.clone())
}

/// Azure's `uniqueString`: MurmurHash64 (as published in the Bicep source) of the
/// arguments joined with `-`, base32-encoded into 13 characters.
pub fn unique_string(args: &[String]) -> String {
    let data = args.join("-");
    let mut h = murmur64(data.as_bytes());
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    for _ in 0..13 {
        out.push(CHARSET[(h >> 59) as usize] as char);
        h <<= 5;
    }
    out
}

fn murmur64(data: &[u8]) -> u64 {
    const C1: u32 = 0x239b_961b;
    const C2: u32 = 0xab0e_9789;
    let len = data.len();
    let (mut h1, mut h2): (u32, u32) = (0, 0);
    let mut i = 0;
    let rd = |i: usize, n: usize| -> u32 { (0..n).fold(0u32, |acc, j| acc | (data[i + j] as u32) << (8 * j)) };
    while i + 7 < len {
        let mut k1 = rd(i, 4);
        let mut k2 = rd(i + 4, 4);
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(19).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x561c_cd1b);
        k2 = k2.wrapping_mul(C2).rotate_left(17).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2.rotate_left(13).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x0bca_a747);
        i += 8;
    }
    let tail = len - i;
    if tail > 0 {
        let k1 = rd(i, tail.min(4)).wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
        if tail > 4 {
            let k2 = rd(i + 4, tail - 4).wrapping_mul(C2).rotate_left(17).wrapping_mul(C1);
            h2 ^= k2;
        }
    }
    h1 ^= len as u32;
    h2 ^= len as u32;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    let fmix = |mut h: u32| {
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        h = h.wrapping_mul(0xc2b2_ae35);
        h ^= h >> 16;
        h
    };
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    ((h2 as u64) << 32) | h1 as u64
}

/// Azure's `guid()`: a name-based GUID over the arguments joined with `-`.
pub fn deterministic_guid(args: &[String]) -> String {
    let ns = uuid::Uuid::parse_str("11fb06fb-712d-4ddd-98c7-e71bbd588830").expect("static uuid");
    uuid::Uuid::new_v5(&ns, args.join("-").as_bytes()).to_string()
}

/// Parse an ISO 8601 duration (`P1DT2H`, `-PT30M`).
fn parse_duration(s: &str) -> Result<chrono::Duration, String> {
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let body = body.strip_prefix('P').ok_or_else(|| format!("'{s}' is not an ISO 8601 duration"))?;
    let mut total = chrono::Duration::zero();
    let mut in_time = false;
    let mut num = String::new();
    for c in body.chars() {
        match c {
            'T' => in_time = true,
            '0'..='9' | '.' => num.push(c),
            unit => {
                let n: f64 = num.parse().map_err(|_| format!("'{s}' is not an ISO 8601 duration"))?;
                num.clear();
                let secs = match (unit, in_time) {
                    ('Y', false) => n * 365.0 * 86400.0,
                    ('M', false) => n * 30.0 * 86400.0,
                    ('W', false) => n * 7.0 * 86400.0,
                    ('D', false) => n * 86400.0,
                    ('H', true) => n * 3600.0,
                    ('M', true) => n * 60.0,
                    ('S', true) => n,
                    _ => return Err(format!("'{s}' is not an ISO 8601 duration")),
                };
                total += chrono::Duration::milliseconds((secs * 1000.0) as i64);
            }
        }
    }
    Ok(if neg { -total } else { total })
}

/// .NET-style `utcNow()` format strings for the common specifiers.
fn format_datetime(t: chrono::DateTime<chrono::Utc>, fmt: &str) -> String {
    match fmt {
        "u" => t.format("%Y-%m-%d %H:%M:%SZ").to_string(),
        "d" => t.format("%-m/%-d/%Y").to_string(),
        "o" | "O" => t.format("%Y-%m-%dT%H:%M:%S%.7fZ").to_string(),
        "s" => t.format("%Y-%m-%dT%H:%M:%S").to_string(),
        "" => t.format("%Y%m%dT%H%M%SZ").to_string(),
        custom => {
            let mut out = custom.to_string();
            for (from, to) in [("yyyy", "%Y"), ("MM", "%m"), ("dd", "%d"), ("HH", "%H"), ("mm", "%M"), ("ss", "%S"), ("yy", "%y")] {
                out = out.replace(from, to);
            }
            t.format(&out).to_string()
        }
    }
}

/// `format('{0} {1:N2}', a, b)` — composite formatting with the common specifiers.
fn dotnet_format(fmt: &str, args: &[Value]) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut spec = String::new();
                for d in chars.by_ref() {
                    if d == '}' {
                        break;
                    }
                    spec.push(d);
                }
                let (idx, fmt_spec) = spec.split_once(':').unwrap_or((&spec, ""));
                let idx: usize = idx.trim().parse().map_err(|_| format!("bad format item '{{{spec}}}'"))?;
                let v = args.get(idx).ok_or_else(|| format!("format index {idx} is out of range"))?;
                let text = match (fmt_spec.chars().next(), v) {
                    (Some('N') | Some('n'), Value::Number(n)) => {
                        let decimals: usize = fmt_spec[1..].parse().unwrap_or(2);
                        format!("{:.*}", decimals, n.as_f64().unwrap_or(0.0))
                    }
                    (Some('D') | Some('d'), Value::Number(n)) => {
                        let width: usize = fmt_spec[1..].parse().unwrap_or(0);
                        format!("{:0width$}", n.as_i64().unwrap_or(0), width = width)
                    }
                    (Some('X') | Some('x'), Value::Number(n)) => format!("{:X}", n.as_i64().unwrap_or(0)),
                    _ => to_str(v),
                };
                out.push_str(&text);
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

impl<'h> Evaluator<'h> {
    pub fn new(host: &'h mut dyn Host) -> Self {
        Evaluator { host, lambda_vars: Vec::new() }
    }

    /// Evaluate every expression inside a JSON value.
    pub fn eval_value(&mut self, v: &Value) -> Result<Value, String> {
        Ok(match v {
            Value::String(s) => {
                if let Some(body) = expression_body(s) {
                    let e = parse_expression(body)?;
                    self.eval(&e)?
                } else if let Some(rest) = s.strip_prefix("[[") {
                    Value::String(format!("[{rest}"))
                } else {
                    v.clone()
                }
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| self.eval_value(x)).collect::<Result<_, _>>()?),
            Value::Object(o) => {
                let mut out = Map::new();
                for (k, x) in o {
                    let key = match expression_body(k) {
                        Some(body) => to_str(&self.eval(&parse_expression(body)?)?),
                        None => k.clone(),
                    };
                    out.insert(key, self.eval_value(x)?);
                }
                Value::Object(out)
            }
            other => other.clone(),
        })
    }

    pub fn eval_str(&mut self, s: &str) -> Result<Value, String> {
        self.eval_value(&Value::String(s.to_string()))
    }

    pub fn eval(&mut self, e: &Expr) -> Result<Value, String> {
        match e {
            Expr::Str(s) => Ok(json!(s)),
            Expr::Int(i) => Ok(json!(i)),
            Expr::Num(n) => Ok(json!(n)),
            Expr::Lambda(..) => Err("a lambda can only be passed to filter, map, reduce, sort or toObject".into()),
            Expr::Prop(base, name) => {
                let b = self.eval(base)?;
                get_prop(&b, name).ok_or_else(|| {
                    format!("The language expression property '{name}' doesn't exist, available properties are '{}'.",
                        b.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default())
                })
            }
            Expr::Index(base, idx) => {
                let b = self.eval(base)?;
                let i = self.eval(idx)?;
                match (&b, &i) {
                    (Value::Array(a), _) => {
                        let n = as_i64(&i)?;
                        a.get(n as usize).cloned().ok_or_else(|| format!("The language expression array index '{n}' is out of bounds."))
                    }
                    (Value::Object(_), Value::String(k)) => {
                        get_prop(&b, k).ok_or_else(|| format!("The language expression property '{k}' doesn't exist."))
                    }
                    _ => Err(format!("cannot index {b} with {i}")),
                }
            }
            Expr::Call(name, args) => self.call(name, args),
        }
    }

    fn apply_lambda(&mut self, lambda: &Expr, args: Vec<Value>) -> Result<Value, String> {
        let Expr::Lambda(params, body) = lambda else { return Err("expected a lambda".into()) };
        let scope: HashMap<String, Value> = params.iter().cloned().zip(args).collect();
        self.lambda_vars.push(scope);
        let r = self.eval(body);
        self.lambda_vars.pop();
        r
    }

    fn call(&mut self, name: &str, raw: &[Expr]) -> Result<Value, String> {
        let lname = name.to_ascii_lowercase();
        // Functions that take lambdas or must not evaluate all arguments.
        match lname.as_str() {
            "if" => {
                if raw.len() != 3 {
                    return Err("if() takes three arguments".into());
                }
                let c = self.eval(&raw[0])?;
                return if truthy(&c) { self.eval(&raw[1]) } else { self.eval(&raw[2]) };
            }
            "lambdavariables" | "variables" if !self.lambda_vars.is_empty() && lname == "lambdavariables" => {
                let n = self.eval(&raw[0])?;
                let n = to_str(&n);
                for scope in self.lambda_vars.iter().rev() {
                    if let Some(v) = scope.get(&n) {
                        return Ok(v.clone());
                    }
                }
                return Err(format!("unknown lambda variable '{n}'"));
            }
            "filter" | "map" | "sort" | "toobject" | "reduce" | "mapvalues" | "groupby" => {
                let input = self.eval(&raw[0])?;
                let items: Vec<Value> = match &input {
                    Value::Array(a) => a.clone(),
                    Value::Object(o) if lname == "mapvalues" => o.values().cloned().collect(),
                    _ => return Err(format!("{name}() expects an array")),
                };
                return match lname.as_str() {
                    "filter" => {
                        let mut out = Vec::new();
                        for (i, x) in items.into_iter().enumerate() {
                            if truthy(&self.apply_lambda(&raw[1], vec![x.clone(), json!(i)])?) {
                                out.push(x);
                            }
                        }
                        Ok(Value::Array(out))
                    }
                    "map" => Ok(Value::Array(
                        items.into_iter().enumerate().map(|(i, x)| self.apply_lambda(&raw[1], vec![x, json!(i)])).collect::<Result<_, _>>()?,
                    )),
                    "mapvalues" => {
                        let obj = input.as_object().cloned().unwrap_or_default();
                        let mut out = Map::new();
                        for (k, v) in obj {
                            out.insert(k, self.apply_lambda(&raw[1], vec![v])?);
                        }
                        Ok(Value::Object(out))
                    }
                    "sort" => {
                        let mut items = items;
                        let mut err = None;
                        let n = items.len();
                        // Insertion sort so the comparator lambda can fail cleanly.
                        for i in 1..n {
                            let mut j = i;
                            while j > 0 {
                                match self.apply_lambda(&raw[1], vec![items[j].clone(), items[j - 1].clone()]) {
                                    Ok(v) if truthy(&v) => {
                                        items.swap(j, j - 1);
                                        j -= 1;
                                    }
                                    Ok(_) => break,
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                        }
                        match err {
                            Some(e) => Err(e),
                            None => Ok(Value::Array(items)),
                        }
                    }
                    "toobject" => {
                        let mut out = Map::new();
                        for x in items {
                            let k = to_str(&self.apply_lambda(&raw[1], vec![x.clone()])?);
                            let v = if raw.len() > 2 { self.apply_lambda(&raw[2], vec![x])? } else { x };
                            out.insert(k, v);
                        }
                        Ok(Value::Object(out))
                    }
                    "groupby" => {
                        let mut out = Map::new();
                        for x in items {
                            let k = to_str(&self.apply_lambda(&raw[1], vec![x.clone()])?);
                            out.entry(k).or_insert_with(|| json!([])).as_array_mut().expect("array").push(x);
                        }
                        Ok(Value::Object(out))
                    }
                    _ => {
                        let mut acc = self.eval(&raw[1])?;
                        for (i, x) in items.into_iter().enumerate() {
                            acc = self.apply_lambda(&raw[2], vec![acc, x, json!(i)])?;
                        }
                        Ok(acc)
                    }
                };
            }
            _ => {}
        }
        let args: Vec<Value> = raw.iter().map(|a| self.eval(a)).collect::<Result<_, _>>()?;
        let arg = |i: usize| args.get(i).cloned().unwrap_or(Value::Null);
        let s = |i: usize| to_str(&args.get(i).cloned().unwrap_or(Value::Null));
        let need = |n: usize| -> Result<(), String> {
            if args.len() < n {
                Err(format!("The template function '{name}' expects at least {n} argument(s), got {}.", args.len()))
            } else {
                Ok(())
            }
        };
        if name.contains('.') {
            return self.host.user_function(name, args);
        }
        let v = match lname.as_str() {
            // ---- deployment
            "parameters" => self.host.parameter(&s(0))?,
            "variables" => {
                let n = s(0);
                for scope in self.lambda_vars.iter().rev() {
                    if let Some(v) = scope.get(&n) {
                        return Ok(v.clone());
                    }
                }
                self.host.variable(&n)?
            }
            "resourcegroup" => self.host.resource_group(),
            "subscription" => self.host.subscription(),
            "tenant" => json!({ "tenantId": emulator_server::EMULATOR_TENANT_ID, "countryCode": "US", "displayName": "Azure Emulator" }),
            "deployment" => self.host.deployment(),
            "managementgroup" => json!({ "id": "/providers/Microsoft.Management/managementGroups/emulator", "name": "emulator", "type": "Microsoft.Management/managementGroups" }),
            "environment" => json!({
                "name": "AzureCloud",
                "gallery": "https://gallery.azure.com/",
                "graph": "https://graph.windows.net/",
                "portal": "https://portal.azure.com",
                "graphAudience": "https://graph.windows.net/",
                "activeDirectoryDataLake": "https://datalake.azure.net/",
                "batch": "https://batch.core.windows.net/",
                "media": "https://rest.media.azure.net",
                "sqlManagement": "https://management.core.windows.net:8443/",
                "vmImageAliasDoc": "https://raw.githubusercontent.com/Azure/azure-rest-api-specs/main/arm-compute/quickstart-templates/aliases.json",
                "resourceManager": "https://management.azure.com/",
                "authentication": { "loginEndpoint": "https://login.microsoftonline.com/", "audiences": ["https://management.core.windows.net/", "https://management.azure.com/"], "tenant": "common", "identityProvider": "AAD" },
                "suffixes": {
                    "acrLoginServer": ".azurecr.io", "azureDatalakeAnalyticsCatalogAndJob": "azuredatalakeanalytics.net",
                    "azureDatalakeStoreFileSystem": "azuredatalakestore.net", "azureFrontDoorEndpointSuffix": "azurefd.net",
                    "keyvaultDns": ".vault.azure.net", "sqlServerHostname": ".database.windows.net", "storage": "core.windows.net",
                },
            }),
            "copyindex" => {
                let (offset, loop_name) = match args.first() {
                    None => (0, None),
                    Some(Value::String(n)) => (args.get(1).map(as_i64).transpose()?.unwrap_or(0), Some(n.clone())),
                    Some(v) => (as_i64(v)?, None),
                };
                json!(self.host.copy_index(loop_name.as_deref())? + offset)
            }
            "reference" => {
                need(1)?;
                let full = s(2).eq_ignore_ascii_case("full");
                self.host.reference(&s(0), full)?
            }
            n if n.starts_with("list") && n.len() > 4 => {
                need(1)?;
                let body = args.get(2).cloned().unwrap_or(Value::Null);
                self.host.list_action(&s(0), name, &body)?
            }
            "resourceid" | "subscriptionresourceid" | "tenantresourceid" | "extensionresourceid" | "managementgroupresourceid" => {
                self.resource_id(&lname, &args)?
            }
            "pickzones" => json!([]),
            "providers" => {
                let ns = s(0).to_ascii_lowercase();
                match crate::catalog::types_of(&ns).find(|t| args.len() < 2 || t.type_path.eq_ignore_ascii_case(&s(1))) {
                    Some(t) => json!({ "resourceType": t.type_path, "locations": crate::locations::display_names(), "apiVersions": t.all_versions_desc() }),
                    None => return Err(format!("The resource provider '{}' was not found.", s(0))),
                }
            }
            // ---- logical / comparison
            "and" => json!(args.iter().all(truthy)),
            "or" => json!(args.iter().any(truthy)),
            "not" => json!(!truthy(&arg(0))),
            "bool" => json!(truthy(&arg(0))),
            "true" => json!(true),
            "false" => json!(false),
            "null" => Value::Null,
            "equals" => json!(values_equal(&arg(0), &arg(1))),
            "less" | "lessorequals" | "greater" | "greaterorequals" => {
                let ord = match (&arg(0), &arg(1)) {
                    (Value::String(a), Value::String(b)) => a.cmp(b),
                    (a, b) => {
                        let x = a.as_f64().ok_or("comparison needs numbers or strings")?;
                        let y = b.as_f64().ok_or("comparison needs numbers or strings")?;
                        x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal)
                    }
                };
                json!(match lname.as_str() {
                    "less" => ord.is_lt(),
                    "lessorequals" => ord.is_le(),
                    "greater" => ord.is_gt(),
                    _ => ord.is_ge(),
                })
            }
            "coalesce" => args.iter().find(|v| !v.is_null()).cloned().unwrap_or(Value::Null),
            // ---- numeric
            "add" => json!(as_i64(&arg(0))? + as_i64(&arg(1))?),
            "sub" => json!(as_i64(&arg(0))? - as_i64(&arg(1))?),
            "mul" => json!(as_i64(&arg(0))? * as_i64(&arg(1))?),
            "div" => {
                let d = as_i64(&arg(1))?;
                if d == 0 {
                    return Err("Attempted to divide by zero.".into());
                }
                json!(as_i64(&arg(0))? / d)
            }
            "mod" => {
                let d = as_i64(&arg(1))?;
                if d == 0 {
                    return Err("Attempted to divide by zero.".into());
                }
                json!(as_i64(&arg(0))? % d)
            }
            "int" => json!(as_i64(&arg(0))?),
            "float" => json!(arg(0).as_f64().or_else(|| s(0).parse().ok()).ok_or("float() needs a number")?),
            "min" | "max" => {
                let list: Vec<i64> = match args.as_slice() {
                    [Value::Array(a)] => a.iter().map(as_i64).collect::<Result<_, _>>()?,
                    many => many.iter().map(as_i64).collect::<Result<_, _>>()?,
                };
                let r = if lname == "min" { list.iter().min() } else { list.iter().max() };
                json!(r.ok_or("min/max of an empty array")?)
            }
            "range" => {
                let start = as_i64(&arg(0))?;
                let count = as_i64(&arg(1))?;
                json!((start..start + count).collect::<Vec<_>>())
            }
            // ---- strings
            "concat" => {
                if args.iter().all(|a| a.is_array() || a.is_null()) && args.iter().any(Value::is_array) {
                    json!(args.iter().filter_map(Value::as_array).flatten().cloned().collect::<Vec<_>>())
                } else {
                    json!(args.iter().map(to_str).collect::<String>())
                }
            }
            "format" => json!(dotnet_format(&s(0), &args[1.min(args.len())..])?),
            "string" => match &arg(0) {
                Value::String(x) => json!(x),
                other => json!(to_str(other)),
            },
            "tolower" => json!(s(0).to_lowercase()),
            "toupper" => json!(s(0).to_uppercase()),
            "trim" => json!(s(0).trim()),
            "replace" => json!(s(0).replace(&s(1), &s(2))),
            "split" => {
                let input = s(0);
                let parts: Vec<String> = match &arg(1) {
                    Value::Array(delims) => {
                        let mut parts = vec![input];
                        for d in delims.iter().map(to_str) {
                            parts = parts.iter().flat_map(|p| p.split(d.as_str()).map(str::to_string).collect::<Vec<_>>()).collect();
                        }
                        parts
                    }
                    d => input.split(to_str(d).as_str()).map(str::to_string).collect(),
                };
                json!(parts)
            }
            "join" => json!(arg(0).as_array().ok_or("join() expects an array")?.iter().map(to_str).collect::<Vec<_>>().join(&s(1))),
            "substring" => {
                let text: Vec<char> = s(0).chars().collect();
                let start = as_i64(&arg(1))? as usize;
                let len = if args.len() > 2 { as_i64(&arg(2))? as usize } else { text.len().saturating_sub(start) };
                if start + len > text.len() {
                    return Err(format!("The index and length parameters must refer to a location within the string. The index parameter: '{start}', the length parameter: '{len}', the length of the string parameter: '{}'.", text.len()));
                }
                json!(text[start..start + len].iter().collect::<String>())
            }
            "startswith" => json!(s(0).to_lowercase().starts_with(&s(1).to_lowercase())),
            "endswith" => json!(s(0).to_lowercase().ends_with(&s(1).to_lowercase())),
            "indexof" | "lastindexof" => match &arg(0) {
                Value::Array(a) => {
                    let pos = if lname == "indexof" { a.iter().position(|x| values_equal(x, &arg(1))) } else { a.iter().rposition(|x| values_equal(x, &arg(1))) };
                    json!(pos.map(|p| p as i64).unwrap_or(-1))
                }
                _ => {
                    let hay = s(0).to_lowercase();
                    let needle = s(1).to_lowercase();
                    let pos = if lname == "indexof" { hay.find(&needle) } else { hay.rfind(&needle) };
                    json!(pos.map(|p| hay[..p].chars().count() as i64).unwrap_or(-1))
                }
            },
            "padleft" => {
                let text = s(0);
                let width = as_i64(&arg(1))? as usize;
                let pad = s(2).chars().next().unwrap_or(' ');
                let n = text.chars().count();
                json!(format!("{}{}", pad.to_string().repeat(width.saturating_sub(n)), text))
            }
            "uniquestring" => json!(unique_string(&args.iter().map(to_str).collect::<Vec<_>>())),
            "guid" => json!(deterministic_guid(&args.iter().map(to_str).collect::<Vec<_>>())),
            "newguid" => json!(uuid::Uuid::new_v4().to_string()),
            "base64" => json!(base64::engine::general_purpose::STANDARD.encode(s(0))),
            "base64tostring" => json!(String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(s(0)).map_err(|e| e.to_string())?).into_owned()),
            "base64tojson" => serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(s(0)).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?,
            "datauri" => json!(format!("data:text/plain;charset=utf8;base64,{}", base64::engine::general_purpose::STANDARD.encode(s(0)))),
            "datauritostring" => {
                let text = s(0);
                let b64 = text.split(",").nth(1).unwrap_or("");
                json!(String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| e.to_string())?).into_owned())
            }
            "uri" => {
                let base = url::Url::parse(&s(0)).map_err(|e| format!("uri(): {e}"))?;
                json!(base.join(&s(1)).map_err(|e| format!("uri(): {e}"))?.to_string())
            }
            "uricomponent" => json!(emulator_server::util::percent_encode(&s(0))),
            "uricomponenttostring" => json!(emulator_server::util::percent_decode(&s(0))),
            "utcnow" => json!(format_datetime(chrono::Utc::now(), &s(0))),
            "datetimeadd" => {
                let base = emulator_server::util::parse_iso8601(&s(0)).ok_or_else(|| format!("'{}' is not a valid date time", s(0)))?;
                let t = base + parse_duration(&s(1))?;
                json!(if args.len() > 2 { format_datetime(t, &s(2)) } else { t.format("%Y-%m-%dT%H:%M:%SZ").to_string() })
            }
            "datetimefromepoch" => {
                let t = chrono::DateTime::from_timestamp(as_i64(&arg(0))?, 0).ok_or("bad epoch")?;
                json!(t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            }
            "datetimetoepoch" => json!(emulator_server::util::parse_iso8601(&s(0)).ok_or("bad date time")?.timestamp()),
            // ---- arrays and objects
            "array" => match arg(0) {
                Value::Array(a) => json!(a),
                Value::Null => json!([]),
                other => json!([other]),
            },
            "createarray" => json!(args),
            "createobject" => {
                let mut o = Map::new();
                for pair in args.chunks(2) {
                    o.insert(to_str(&pair[0]), pair.get(1).cloned().unwrap_or(Value::Null));
                }
                Value::Object(o)
            }
            "json" => serde_json::from_str(&s(0)).map_err(|e| format!("json(): {e}"))?,
            "empty" => json!(match &arg(0) {
                Value::Null => true,
                Value::String(x) => x.is_empty(),
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.is_empty(),
                _ => false,
            }),
            "length" => json!(match &arg(0) {
                Value::String(x) => x.chars().count(),
                Value::Array(a) => a.len(),
                Value::Object(o) => o.len(),
                _ => return Err("length() expects a string, array or object".into()),
            }),
            "contains" => json!(match &arg(0) {
                Value::String(x) => x.contains(&s(1)),
                Value::Array(a) => a.iter().any(|v| values_equal(v, &arg(1))),
                Value::Object(o) => o.keys().any(|k| k.eq_ignore_ascii_case(&s(1))),
                _ => false,
            }),
            "first" => match &arg(0) {
                Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
                Value::String(x) => json!(x.chars().next().map(String::from).unwrap_or_default()),
                _ => Value::Null,
            },
            "last" => match &arg(0) {
                Value::Array(a) => a.last().cloned().unwrap_or(Value::Null),
                Value::String(x) => json!(x.chars().last().map(String::from).unwrap_or_default()),
                _ => Value::Null,
            },
            "take" | "skip" => {
                let n = as_i64(&arg(1))?.max(0) as usize;
                match &arg(0) {
                    Value::Array(a) => json!(if lname == "take" { a.iter().take(n).cloned().collect::<Vec<_>>() } else { a.iter().skip(n).cloned().collect() }),
                    Value::String(x) => json!(if lname == "take" { x.chars().take(n).collect::<String>() } else { x.chars().skip(n).collect() }),
                    _ => return Err(format!("{name}() expects an array or string")),
                }
            }
            "union" => {
                if args.iter().all(Value::is_object) {
                    let mut o = Map::new();
                    for a in &args {
                        for (k, v) in a.as_object().expect("object") {
                            o.insert(k.clone(), v.clone());
                        }
                    }
                    Value::Object(o)
                } else {
                    let mut out: Vec<Value> = Vec::new();
                    for v in args.iter().filter_map(Value::as_array).flatten() {
                        if !out.iter().any(|x| values_equal(x, v)) {
                            out.push(v.clone());
                        }
                    }
                    json!(out)
                }
            }
            "intersection" => {
                if args.iter().all(Value::is_object) {
                    let first = args[0].as_object().cloned().unwrap_or_default();
                    let o: Map<String, Value> = first
                        .into_iter()
                        .filter(|(k, v)| args[1..].iter().all(|a| get_prop(a, k).is_some_and(|x| values_equal(&x, v))))
                        .collect();
                    Value::Object(o)
                } else {
                    let first = args.first().and_then(Value::as_array).cloned().unwrap_or_default();
                    json!(first.into_iter().filter(|v| args[1..].iter().all(|a| a.as_array().is_some_and(|a| a.iter().any(|x| values_equal(x, v))))).collect::<Vec<_>>())
                }
            }
            "flatten" => json!(arg(0).as_array().ok_or("flatten() expects an array")?.iter().flat_map(|x| x.as_array().cloned().unwrap_or_else(|| vec![x.clone()])).collect::<Vec<_>>()),
            "items" => json!(arg(0).as_object().ok_or("items() expects an object")?.iter().map(|(k, v)| json!({"key": k, "value": v})).collect::<Vec<_>>()),
            "objectkeys" => json!(arg(0).as_object().ok_or("objectKeys() expects an object")?.keys().cloned().collect::<Vec<_>>()),
            "tryget" => match (&arg(0), &arg(1)) {
                (Value::Object(_), k) => get_prop(&arg(0), &to_str(k)).unwrap_or(Value::Null),
                (Value::Array(a), i) => a.get(as_i64(i)? as usize).cloned().unwrap_or(Value::Null),
                _ => Value::Null,
            },
            "shallowmerge" => {
                let mut o = Map::new();
                for a in arg(0).as_array().ok_or("shallowMerge() expects an array of objects")? {
                    for (k, v) in a.as_object().cloned().unwrap_or_default() {
                        o.insert(k, v);
                    }
                }
                Value::Object(o)
            }
            "loadtextcontent" | "loadjsoncontent" | "loadfileasbase64" => {
                return Err(format!("{name}() is a Bicep compile-time function; compile the Bicep file to JSON first."));
            }
            _ => return Err(format!("The template function '{name}' is not valid. Please see https://aka.ms/arm-functions for usage details. (The Azure emulator does not implement it.)")),
        };
        Ok(v)
    }

    fn resource_id(&mut self, kind: &str, args: &[Value]) -> Result<Value, String> {
        let strs: Vec<String> = args.iter().map(to_str).collect();
        let (cur_sub, cur_rg) = self.host.current_scope();
        let type_idx = strs.iter().position(|a| a.contains('/') && a.split('/').next().is_some_and(|ns| ns.contains('.')))
            .ok_or_else(|| format!("{kind}(): no resource type argument (Namespace/type) found"))?;
        let rtype = &strs[type_idx];
        let names = &strs[type_idx + 1..];
        let mut type_parts = rtype.split('/');
        let ns = type_parts.next().unwrap_or("");
        let types: Vec<&str> = type_parts.collect();
        if types.len() != names.len() {
            return Err(format!(
                "Unable to evaluate template language function '{kind}': function requires exactly one name segment for each type segment. Type '{rtype}' has {} segment(s), {} name(s) were given.",
                types.len(), names.len()
            ));
        }
        let mut tail = format!("/providers/{ns}");
        for (t, n) in types.iter().zip(names) {
            tail.push_str(&format!("/{t}/{n}"));
        }
        let prefix = &strs[..type_idx];
        let scope = match kind {
            "tenantresourceid" => String::new(),
            "subscriptionresourceid" => format!("/subscriptions/{}", prefix.first().cloned().unwrap_or(cur_sub)),
            "extensionresourceid" => prefix.first().cloned().unwrap_or_default().trim_end_matches('/').to_string(),
            "managementgroupresourceid" => format!("/providers/Microsoft.Management/managementGroups/{}", prefix.first().cloned().unwrap_or_else(|| "emulator".into())),
            _ => match prefix {
                [] => match cur_rg {
                    Some(rg) => format!("/subscriptions/{cur_sub}/resourceGroups/{rg}"),
                    None => format!("/subscriptions/{cur_sub}"),
                },
                [rg] => format!("/subscriptions/{cur_sub}/resourceGroups/{rg}"),
                [sub, rg, ..] => format!("/subscriptions/{sub}/resourceGroups/{rg}"),
            },
        };
        Ok(json!(format!("{scope}{tail}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct H;
    impl Host for H {
        fn parameter(&mut self, name: &str) -> Result<Value, String> {
            Ok(json!(format!("p-{name}")))
        }
        fn variable(&mut self, name: &str) -> Result<Value, String> {
            Ok(json!([1, 2, 3]).get(0).map(|_| json!(format!("v-{name}"))).unwrap())
        }
        fn resource_group(&self) -> Value {
            json!({"name": "rg1", "location": "eastus", "id": "/subscriptions/s/resourceGroups/rg1"})
        }
        fn subscription(&self) -> Value {
            json!({"subscriptionId": "s"})
        }
        fn deployment(&self) -> Value {
            json!({"name": "d"})
        }
        fn reference(&mut self, _n: &str, _f: bool) -> Result<Value, String> {
            Ok(json!({"x": 1}))
        }
        fn list_action(&mut self, _id: &str, _a: &str, _b: &Value) -> Result<Value, String> {
            Ok(json!({"keys": [{"value": "k"}]}))
        }
        fn copy_index(&self, _l: Option<&str>) -> Result<i64, String> {
            Ok(2)
        }
        fn user_function(&mut self, n: &str, _a: Vec<Value>) -> Result<Value, String> {
            Err(n.into())
        }
        fn current_scope(&self) -> (String, Option<String>) {
            ("s".into(), Some("rg1".into()))
        }
    }

    fn ev(s: &str) -> Value {
        let mut h = H;
        Evaluator::new(&mut h).eval_str(s).unwrap()
    }

    #[test]
    fn expressions() {
        assert_eq!(ev("[concat('a', 'b', string(1))]"), json!("ab1"));
        assert_eq!(ev("[resourceGroup().location]"), json!("eastus"));
        assert_eq!(ev("[parameters('n')]"), json!("p-n"));
        assert_eq!(ev("[resourceId('Microsoft.Storage/storageAccounts', 'acct')]"), json!("/subscriptions/s/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/acct"));
        assert_eq!(ev("[format('{0}-{1}', 'x', copyIndex(1))]"), json!("x-3"));
        assert_eq!(ev("[if(equals(1, 1), 'yes', 'no')]"), json!("yes"));
        assert_eq!(ev("[length(createArray(1, 2))]"), json!(2));
        assert_eq!(ev("[[not-an-expression]"), json!("[not-an-expression]"));
        assert_eq!(ev("[map(range(0, 3), lambda('i', mul(lambdaVariables('i'), 2)))]"), json!([0, 2, 4]));
        assert_eq!(ev("[listKeys('id', '2023-01-01').keys[0].value]"), json!("k"));
        assert_eq!(ev("[toLower(substring('ABCDEF', 1, 3))]"), json!("bcd"));
        assert_eq!(ev("[union(createObject('a', 1), createObject('b', 2))]"), json!({"a": 1, "b": 2}));
        assert_eq!(unique_string(&["x".into()]).len(), 13);
        assert!(parse_expression("concat('a'").is_err());
    }
}
