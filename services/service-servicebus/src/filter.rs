// SPDX-License-Identifier: CC0-1.0

//! Subscription rules: the SQL filter language (`sys.Label = 'x' AND color IN
//! ('red','blue')`), SQL rule actions (`SET a = 1; REMOVE b`), correlation
//! filters, and the true/false filters.

use amqp::{Message, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

impl V {
    fn from_amqp(v: &Value) -> V {
        match v {
            Value::Null => V::Null,
            Value::Bool(b) => V::Bool(*b),
            Value::Float(_) | Value::Double(_) => V::Float(v.as_f64().unwrap_or(0.0)),
            Value::Timestamp(t) => V::Int(*t),
            Value::String(s) | Value::Symbol(s) => V::Str(s.clone()),
            Value::Uuid(u) => V::Str(uuid::Uuid::from_bytes(*u).to_string()),
            Value::Char(c) => V::Str(c.to_string()),
            other => other.as_i64().map(V::Int).unwrap_or(V::Null),
        }
    }
    fn to_amqp(&self) -> Value {
        match self {
            V::Null => Value::Null,
            V::Bool(b) => Value::Bool(*b),
            V::Int(i) => Value::Long(*i),
            V::Float(f) => Value::Double(*f),
            V::Str(s) => Value::String(s.clone()),
        }
    }
    fn truthy(&self) -> Option<bool> {
        match self {
            V::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Broker-assigned facts a filter can read through `sys.*`.
#[derive(Debug, Clone, Default)]
pub struct SysProps {
    pub sequence_number: i64,
    pub enqueued_time: i64,
    pub delivery_count: i64,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(String),
    Str(String),
    Ident(String),
    Sym(&'static str),
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = vec![];
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '\'' {
            let mut v = String::new();
            i += 1;
            loop {
                match c.get(i) {
                    None => return Err("Unterminated string literal.".into()),
                    Some('\'') if c.get(i + 1) == Some(&'\'') => {
                        v.push('\'');
                        i += 2;
                    }
                    Some('\'') => {
                        i += 1;
                        break;
                    }
                    Some(x) => {
                        v.push(*x);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(v));
        } else if ch.is_ascii_digit() || (ch == '.' && c.get(i + 1).is_some_and(char::is_ascii_digit)) {
            let start = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '.') {
                i += 1;
            }
            out.push(Tok::Num(c[start..i].iter().collect()));
        } else if ch == '[' {
            let start = i + 1;
            while i < c.len() && c[i] != ']' {
                i += 1;
            }
            out.push(Tok::Ident(c[start..i.min(c.len())].iter().collect()));
            i += 1;
        } else if ch.is_alphabetic() || ch == '_' || ch == '@' || ch == '$' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '.' || c[i] == '$' || c[i] == '@') {
                i += 1;
            }
            out.push(Tok::Ident(c[start..i].iter().collect()));
        } else {
            let two: String = c[i..(i + 2).min(c.len())].iter().collect();
            let sym = ["<>", "!=", ">=", "<="].into_iter().find(|s| *s == two);
            if let Some(s) = sym {
                out.push(Tok::Sym(s));
                i += 2;
            } else {
                let s = match ch {
                    '=' => "=",
                    '<' => "<",
                    '>' => ">",
                    '(' => "(",
                    ')' => ")",
                    ',' => ",",
                    '+' => "+",
                    '-' => "-",
                    '*' => "*",
                    '/' => "/",
                    '%' => "%",
                    ';' => ";",
                    other => return Err(format!("Unexpected character '{other}' in the SQL expression.")),
                };
                out.push(Tok::Sym(s));
                i += 1;
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Lit(V),
    Prop(String),
    Exists(String),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(&'static str, Box<Expr>, Box<Expr>),
    Arith(&'static str, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    IsNull(Box<Expr>, bool),
    In(Box<Expr>, Vec<Expr>, bool),
    Like(Box<Expr>, String, Option<char>, bool),
    Func(String, Vec<Expr>),
}

struct P {
    t: Vec<Tok>,
    i: usize,
    /// Nesting depth, counting each operator of a chain (`a OR b OR c`).
    depth: usize,
}

/// The deepest SQL expression a filter or action may hold: deeper ones would
/// overflow the stack when parsed, evaluated or dropped, aborting the emulator.
pub const MAX_SQL_DEPTH: usize = 512;

impl P {
    fn bump(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_SQL_DEPTH {
            return Err(format!("The SQL expression nests more than {MAX_SQL_DEPTH} levels deep."));
        }
        Ok(())
    }
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn kw(&mut self, k: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(w)) if w.eq_ignore_ascii_case(k)) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn sym(&mut self, s: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Sym(x)) if *x == s) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.sym(s) {
            Ok(())
        } else {
            Err(format!("Expected '{s}' in the SQL expression."))
        }
    }
    fn or(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.and()?;
        while self.kw("OR") {
            self.bump()?;
            l = Expr::Or(Box::new(l), Box::new(self.and()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.not()?;
        while self.kw("AND") {
            self.bump()?;
            l = Expr::And(Box::new(l), Box::new(self.not()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.not_inner();
        self.depth -= 1;
        out
    }
    fn not_inner(&mut self) -> Result<Expr, String> {
        if self.kw("NOT") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, String> {
        let l = self.add()?;
        for op in ["=", "<>", "!=", ">=", "<=", ">", "<"] {
            if self.sym(op) {
                let op = if op == "!=" { "<>" } else { op };
                let op: &'static str = ["=", "<>", ">=", "<=", ">", "<"].into_iter().find(|o| *o == op).expect("known");
                return Ok(Expr::Cmp(op, Box::new(l), Box::new(self.add()?)));
            }
        }
        if self.kw("IS") {
            let neg = self.kw("NOT");
            if !self.kw("NULL") {
                return Err("Expected NULL after IS.".into());
            }
            return Ok(Expr::IsNull(Box::new(l), neg));
        }
        let neg = self.kw("NOT");
        if self.kw("IN") {
            self.expect("(")?;
            let mut items = vec![self.add()?];
            while self.sym(",") {
                items.push(self.add()?);
            }
            self.expect(")")?;
            return Ok(Expr::In(Box::new(l), items, neg));
        }
        if self.kw("LIKE") {
            let pat = match self.t.get(self.i).cloned() {
                Some(Tok::Str(s)) => s,
                _ => return Err("LIKE needs a string pattern.".into()),
            };
            self.i += 1;
            let esc = if self.kw("ESCAPE") {
                match self.t.get(self.i).cloned() {
                    Some(Tok::Str(s)) => {
                        self.i += 1;
                        s.chars().next()
                    }
                    _ => return Err("ESCAPE needs a character.".into()),
                }
            } else {
                None
            };
            return Ok(Expr::Like(Box::new(l), pat, esc, neg));
        }
        if neg {
            return Err("Expected IN or LIKE after NOT.".into());
        }
        Ok(l)
    }
    fn add(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.mul()?;
        loop {
            let op = if self.sym("+") {
                "+"
            } else if self.sym("-") {
                "-"
            } else {
                self.depth = depth_at_entry;
                return Ok(l);
            };
            self.bump()?;
            l = Expr::Arith(op, Box::new(l), Box::new(self.mul()?));
        }
    }
    fn mul(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.unary()?;
        loop {
            let op = if self.sym("*") {
                "*"
            } else if self.sym("/") {
                "/"
            } else if self.sym("%") {
                "%"
            } else {
                self.depth = depth_at_entry;
                return Ok(l);
            };
            self.bump()?;
            l = Expr::Arith(op, Box::new(l), Box::new(self.unary()?));
        }
    }
    fn unary(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.unary_inner();
        self.depth -= 1;
        out
    }
    fn unary_inner(&mut self) -> Result<Expr, String> {
        if self.sym("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.sym("+") {
            return self.unary();
        }
        self.primary()
    }
    fn primary(&mut self) -> Result<Expr, String> {
        let t = self.t.get(self.i).cloned().ok_or("The SQL expression ended unexpectedly.")?;
        self.i += 1;
        Ok(match t {
            Tok::Num(n) => {
                let n = n.trim_end_matches(['L', 'l', 'f', 'F', 'd', 'D', 'm', 'M']);
                if n.contains(['.', 'e', 'E']) {
                    Expr::Lit(V::Float(n.parse().map_err(|_| format!("'{n}' is not a number."))?))
                } else {
                    Expr::Lit(V::Int(n.parse().map_err(|_| format!("'{n}' is not a number."))?))
                }
            }
            Tok::Str(s) => Expr::Lit(V::Str(s)),
            Tok::Sym("(") => {
                let e = self.or()?;
                self.expect(")")?;
                e
            }
            Tok::Ident(w) if w.eq_ignore_ascii_case("TRUE") => Expr::Lit(V::Bool(true)),
            Tok::Ident(w) if w.eq_ignore_ascii_case("FALSE") => Expr::Lit(V::Bool(false)),
            Tok::Ident(w) if w.eq_ignore_ascii_case("NULL") => Expr::Lit(V::Null),
            Tok::Ident(w) if w.eq_ignore_ascii_case("EXISTS") => {
                self.expect("(")?;
                let name = match self.t.get(self.i).cloned() {
                    Some(Tok::Ident(n)) => n,
                    _ => return Err("EXISTS needs a property name.".into()),
                };
                self.i += 1;
                self.expect(")")?;
                Expr::Exists(name)
            }
            Tok::Ident(w) if self.sym("(") => {
                let mut args = vec![];
                if !self.sym(")") {
                    args.push(self.or()?);
                    while self.sym(",") {
                        args.push(self.or()?);
                    }
                    self.expect(")")?;
                }
                Expr::Func(w.to_ascii_lowercase(), args)
            }
            Tok::Ident(w) => Expr::Prop(w),
            Tok::Sym(s) => return Err(format!("Unexpected '{s}' in the SQL expression.")),
        })
    }
}

pub fn parse(expr: &str) -> Result<Expr, String> {
    let mut p = P { t: lex(expr)?, i: 0, depth: 0 };
    let e = p.or()?;
    if p.i != p.t.len() {
        return Err(format!("Unexpected text after position {} in the SQL expression.", p.i));
    }
    Ok(e)
}

/// The value of a property: `sys.X`, `user.x` or a bare name (a user property).
fn prop(m: &Message, sys: &SysProps, name: &str) -> Option<V> {
    let lower = name.to_ascii_lowercase();
    if let Some(s) = lower.strip_prefix("sys.") {
        let p = &m.properties;
        let v = match s {
            "messageid" => p.message_id(),
            "correlationid" => p.correlation_id(),
            "to" => p.to(),
            "replyto" => p.reply_to(),
            "label" | "subject" => p.subject(),
            "sessionid" => p.group_id(),
            "replytosessionid" => p.reply_to_group_id(),
            "contenttype" => p.content_type(),
            "sequencenumber" => return Some(V::Int(sys.sequence_number)),
            "enqueuedtimeutc" => return Some(V::Int(sys.enqueued_time)),
            "deliverycount" => return Some(V::Int(sys.delivery_count)),
            "size" => return Some(V::Int(sys.size)),
            "scheduledenqueuetimeutc" => return m.annotation("x-opt-scheduled-enqueue-time").map(V::from_amqp),
            "partitionkey" => return m.annotation("x-opt-partition-key").map(V::from_amqp),
            "timetolive" => return m.header.as_ref().and_then(|h| h.ttl).map(|t| V::Int(t as i64)),
            _ => return None,
        };
        return (!v.is_null()).then(|| V::from_amqp(v));
    }
    let key = name.strip_prefix("user.").or_else(|| name.strip_prefix("User.")).unwrap_or(name);
    m.application_properties.iter().find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(key))).map(|(_, v)| V::from_amqp(v))
}

fn num(v: &V) -> Option<f64> {
    match v {
        V::Int(i) => Some(*i as f64),
        V::Float(f) => Some(*f),
        _ => None,
    }
}

fn compare(a: &V, b: &V) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (V::Null, _) | (_, V::Null) => None,
        (V::Int(x), V::Int(y)) => Some(x.cmp(y)),
        (V::Str(x), V::Str(y)) => Some(x.cmp(y)),
        (V::Bool(x), V::Bool(y)) => Some(x.cmp(y)),
        _ => num(a).zip(num(b)).and_then(|(x, y)| x.partial_cmp(&y)),
    }
}

fn like(s: &str, pat: &str, esc: Option<char>) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    fn go(p: &[char], t: &[char], esc: Option<char>) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(c) if Some(*c) == esc && p.len() > 1 => t.first() == Some(&p[1]) && go(&p[2..], &t[1..], esc),
            Some('%') => (0..=t.len()).any(|i| go(&p[1..], &t[i..], esc)),
            Some('_') => !t.is_empty() && go(&p[1..], &t[1..], esc),
            Some(c) => t.first() == Some(c) && go(&p[1..], &t[1..], esc),
        }
    }
    go(&p, &t, esc)
}

pub fn eval(e: &Expr, m: &Message, sys: &SysProps) -> V {
    match e {
        Expr::Lit(v) => v.clone(),
        Expr::Prop(n) => prop(m, sys, n).unwrap_or(V::Null),
        Expr::Exists(n) => V::Bool(prop(m, sys, n).is_some()),
        Expr::Not(x) => match eval(x, m, sys).truthy() {
            Some(b) => V::Bool(!b),
            None => V::Null,
        },
        Expr::And(a, b) => match (eval(a, m, sys).truthy(), eval(b, m, sys).truthy()) {
            (Some(false), _) | (_, Some(false)) => V::Bool(false),
            (Some(true), Some(true)) => V::Bool(true),
            _ => V::Null,
        },
        Expr::Or(a, b) => match (eval(a, m, sys).truthy(), eval(b, m, sys).truthy()) {
            (Some(true), _) | (_, Some(true)) => V::Bool(true),
            (Some(false), Some(false)) => V::Bool(false),
            _ => V::Null,
        },
        Expr::Cmp(op, a, b) => {
            let (a, b) = (eval(a, m, sys), eval(b, m, sys));
            match compare(&a, &b) {
                None => V::Null,
                Some(o) => V::Bool(match *op {
                    "=" => o.is_eq(),
                    "<>" => o.is_ne(),
                    ">" => o.is_gt(),
                    ">=" => o.is_ge(),
                    "<" => o.is_lt(),
                    _ => o.is_le(),
                }),
            }
        }
        Expr::Arith(op, a, b) => {
            let (a, b) = (eval(a, m, sys), eval(b, m, sys));
            match (&a, &b, *op) {
                (V::Str(x), V::Str(y), "+") => V::Str(format!("{x}{y}")),
                (V::Int(x), V::Int(y), _) => match *op {
                    "+" => V::Int(x.wrapping_add(*y)),
                    "-" => V::Int(x.wrapping_sub(*y)),
                    "*" => V::Int(x.wrapping_mul(*y)),
                    "/" if *y != 0 => V::Int(x / y),
                    "%" if *y != 0 => V::Int(x % y),
                    _ => V::Null,
                },
                _ => match (num(&a), num(&b)) {
                    (Some(x), Some(y)) => V::Float(match *op {
                        "+" => x + y,
                        "-" => x - y,
                        "*" => x * y,
                        "/" => x / y,
                        _ => x % y,
                    }),
                    _ => V::Null,
                },
            }
        }
        Expr::Neg(x) => match eval(x, m, sys) {
            V::Int(i) => V::Int(-i),
            V::Float(f) => V::Float(-f),
            _ => V::Null,
        },
        Expr::IsNull(x, neg) => V::Bool((eval(x, m, sys) == V::Null) != *neg),
        Expr::In(x, items, neg) => {
            let v = eval(x, m, sys);
            if v == V::Null {
                return V::Null;
            }
            let found = items.iter().any(|i| compare(&v, &eval(i, m, sys)).is_some_and(|o| o.is_eq()));
            V::Bool(found != *neg)
        }
        Expr::Like(x, pat, esc, neg) => match eval(x, m, sys) {
            V::Str(s) => V::Bool(like(&s, pat, *esc) != *neg),
            _ => V::Null,
        },
        Expr::Func(name, args) => match name.as_str() {
            "newid" => V::Str(uuid::Uuid::new_v4().to_string()),
            "getdate" | "getutcdate" => V::Int(chrono::Utc::now().timestamp_millis()),
            "lower" => match args.first().map(|a| eval(a, m, sys)) {
                Some(V::Str(s)) => V::Str(s.to_lowercase()),
                _ => V::Null,
            },
            "upper" => match args.first().map(|a| eval(a, m, sys)) {
                Some(V::Str(s)) => V::Str(s.to_uppercase()),
                _ => V::Null,
            },
            _ => V::Null,
        },
    }
}

pub fn matches(e: &Expr, m: &Message, sys: &SysProps) -> bool {
    eval(e, m, sys) == V::Bool(true)
}

// ---------------------------------------------------------------------------
// Actions.

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Set(String, Expr),
    Remove(String),
}

pub fn parse_action(s: &str) -> Result<Vec<Stmt>, String> {
    let mut p = P { t: lex(s)?, i: 0, depth: 0 };
    let mut out = vec![];
    while p.i < p.t.len() {
        if p.sym(";") {
            continue;
        }
        if p.kw("SET") {
            let name = match p.t.get(p.i).cloned() {
                Some(Tok::Ident(n)) => n,
                _ => return Err("SET needs a property name.".into()),
            };
            p.i += 1;
            p.expect("=")?;
            out.push(Stmt::Set(name, p.or()?));
        } else if p.kw("REMOVE") {
            let name = match p.t.get(p.i).cloned() {
                Some(Tok::Ident(n)) => n,
                _ => return Err("REMOVE needs a property name.".into()),
            };
            p.i += 1;
            out.push(Stmt::Remove(name));
        } else {
            return Err("A rule action is a list of SET and REMOVE statements.".into());
        }
        p.sym(",");
    }
    Ok(out)
}

pub fn apply_action(stmts: &[Stmt], m: &mut Message, sys: &SysProps) {
    for s in stmts {
        match s {
            Stmt::Set(name, e) => {
                let v = eval(e, m, sys);
                set_prop(m, name, v.to_amqp());
            }
            Stmt::Remove(name) => set_prop(m, name, Value::Null),
        }
    }
}

fn set_prop(m: &mut Message, name: &str, v: Value) {
    let lower = name.to_ascii_lowercase();
    if let Some(s) = lower.strip_prefix("sys.") {
        let p = &mut m.properties;
        let as_str = |v: Value| match v {
            Value::Long(i) => Value::String(i.to_string()),
            Value::Double(f) => Value::String(f.to_string()),
            other => other,
        };
        match s {
            "messageid" => p.set_message_id(as_str(v)),
            "correlationid" => p.set_correlation_id(as_str(v)),
            "to" => p.set_to(as_str(v)),
            "replyto" => p.set_reply_to(as_str(v)),
            "label" | "subject" => p.set_subject(as_str(v)),
            "sessionid" => p.set_group_id(as_str(v)),
            "replytosessionid" => p.set_reply_to_group_id(as_str(v)),
            "contenttype" => p.set_content_type(match as_str(v) {
                Value::String(s) => Value::Symbol(s),
                o => o,
            }),
            _ => {}
        }
        return;
    }
    let key = name.strip_prefix("user.").or_else(|| name.strip_prefix("User.")).unwrap_or(name).to_string();
    m.application_properties.retain(|(k, _)| !k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(&key)));
    if !v.is_null() {
        m.application_properties.push((Value::String(key), v));
    }
}

// ---------------------------------------------------------------------------
// Rules.

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Correlation {
    pub correlation_id: Option<String>,
    pub message_id: Option<String>,
    pub to: Option<String>,
    pub reply_to: Option<String>,
    pub subject: Option<String>,
    pub session_id: Option<String>,
    pub reply_to_session_id: Option<String>,
    pub content_type: Option<String>,
    pub properties: Vec<(String, Value)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    Sql(String),
    Correlation(Correlation),
    True,
    False,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub filter: Filter,
    pub action: Option<String>,
    pub created: i64,
}

impl Rule {
    pub fn default_rule() -> Rule {
        Rule { name: "$Default".into(), filter: Filter::True, action: None, created: chrono::Utc::now().timestamp_millis() }
    }

    /// Check that the filter and action parse.
    pub fn validate(&self) -> Result<(), String> {
        if let Filter::Sql(s) = &self.filter {
            parse(s)?;
        }
        if let Some(a) = &self.action {
            parse_action(a)?;
        }
        Ok(())
    }

    pub fn matches(&self, m: &Message, sys: &SysProps) -> bool {
        match &self.filter {
            Filter::True => true,
            Filter::False => false,
            Filter::Sql(s) => {
                let t = s.trim();
                if t == "1=1" || t.eq_ignore_ascii_case("1 = 1") {
                    return true;
                }
                parse(s).map(|e| matches(&e, m, sys)).unwrap_or(false)
            }
            Filter::Correlation(c) => {
                let p = &m.properties;
                let eq = |want: &Option<String>, have: &Value| want.as_ref().is_none_or(|w| V::from_amqp(have) == V::Str(w.clone()));
                eq(&c.correlation_id, p.correlation_id())
                    && eq(&c.message_id, p.message_id())
                    && eq(&c.to, p.to())
                    && eq(&c.reply_to, p.reply_to())
                    && eq(&c.subject, p.subject())
                    && eq(&c.session_id, p.group_id())
                    && eq(&c.reply_to_session_id, p.reply_to_group_id())
                    && eq(&c.content_type, p.content_type())
                    && c.properties.iter().all(|(k, v)| m.app_property(k).is_some_and(|have| compare(&V::from_amqp(have), &V::from_amqp(v)).is_some_and(|o| o.is_eq())))
            }
        }
    }

    pub fn apply(&self, m: &mut Message, sys: &SysProps) {
        if let Some(a) = &self.action {
            if let Ok(stmts) = parse_action(a) {
                apply_action(&stmts, m, sys);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg() -> Message {
        let mut m = Message::default();
        m.properties.set_subject(Value::str("orders"));
        m.set_app_property("color", Value::str("red"));
        m.set_app_property("qty", Value::Long(5));
        m
    }

    #[test]
    fn filters() {
        let sys = SysProps::default();
        let m = msg();
        let t = |s: &str| matches(&parse(s).unwrap(), &m, &sys);
        assert!(t("sys.Label = 'orders' AND color IN ('red', 'blue')"));
        assert!(t("qty > 3 AND qty * 2 = 10"));
        assert!(t("color LIKE 'r%' AND NOT (qty < 1)"));
        assert!(t("missing IS NULL AND EXISTS(color)"));
        assert!(!t("missing = 1"));
        assert!(t("user.color <> 'blue'"));
        let mut m2 = m.clone();
        apply_action(&parse_action("SET qty = qty + 1; REMOVE color; SET sys.Label = 'x'").unwrap(), &mut m2, &sys);
        assert_eq!(m2.app_property("qty"), Some(&Value::Long(6)));
        assert!(m2.app_property("color").is_none());
        assert_eq!(m2.properties.subject(), &Value::str("x"));
    }

    /// Debug builds use far larger stack frames than release ones: run deep
    /// inputs on a thread with room to spare, as the emulator's own workers have.
    fn with_big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    #[test]
    fn deep_expressions_are_refused_not_a_stack_overflow() {
        with_big_stack(|| {
            let nested = format!("{}a = 1{}", "(".repeat(50_000), ")".repeat(50_000));
            assert!(parse(&nested).unwrap_err().contains("levels deep"));
            let nots = format!("{}a = 1", "NOT ".repeat(50_000));
            assert!(parse(&nots).unwrap_err().contains("levels deep"));
            let negs = format!("a = {}1", "-".repeat(50_000));
            assert!(parse(&negs).unwrap_err().contains("levels deep"));
            let chain = vec!["a = 1"; 50_000].join(" OR ");
            assert!(parse(&chain).unwrap_err().contains("levels deep"));
            let sum = format!("a = {}", vec!["1"; 50_000].join(" + "));
            assert!(parse(&sum).unwrap_err().contains("levels deep"));
            let action = format!("SET a = {}1{}", "(".repeat(50_000), ")".repeat(50_000));
            assert!(parse_action(&action).is_err());
            assert!(parse(&vec!["a = 1"; 400].join(" OR ")).is_ok());
        });
    }

}
