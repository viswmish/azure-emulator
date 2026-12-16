// SPDX-License-Identifier: CC0-1.0

//! The Cosmos DB for NoSQL query language.
//!
//! Supported: `SELECT [DISTINCT] [TOP n] [VALUE] … FROM … [JOIN …] [WHERE …]
//! [GROUP BY …] [ORDER BY …] [OFFSET n LIMIT m]`; `FROM root`, container names,
//! `alias IN path`, subqueries in `FROM` and `JOIN`; `EXISTS`, `ARRAY` and scalar
//! subqueries; parameters; property paths and indexers; arithmetic, string
//! concatenation (`||`), comparisons, `AND`/`OR`/`NOT`, `IN`, `BETWEEN`, `LIKE …
//! ESCAPE`, `?:`, `??`, bitwise operators; object and array literals; the
//! aggregates `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`; and the common type-checking,
//! string, array, math, date and time functions, plus `VectorDistance`.
//!
//! Values follow the service's rules: `undefined` is distinct from `null`,
//! comparisons across types are `undefined`, and undefined properties are left out
//! of projections.

use serde_json::{json, Map, Number, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

/// A value or `undefined` (`None`).
pub type V = Option<Value>;

// ---------------------------------------------------------------------------
// Lexer.

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(f64, String),
    Str(String),
    Param(String),
    Sym(&'static str),
}

const SYMBOLS: &[&str] = &[">>>", "<<", ">>", "<=", ">=", "!=", "<>", "||", "??", "(", ")", "[", "]", "{", "}", ",", ".", ":", "?", "+", "-", "*", "/", "%", "=", "<", ">", "&", "|", "^", "~"];

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = vec![];
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '-' && chars.get(i + 1) == Some(&'-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '\'' || c == '"' {
            let q = c;
            let mut v = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err("Syntax error, unterminated string literal.".into()),
                    Some('\\') => {
                        let n = chars.get(i + 1).copied().ok_or("Syntax error, bad escape.")?;
                        i += 2;
                        match n {
                            'n' => v.push('\n'),
                            't' => v.push('\t'),
                            'r' => v.push('\r'),
                            'b' => v.push('\u{8}'),
                            'f' => v.push('\u{c}'),
                            'u' => {
                                let hex: String = chars.get(i..i + 4).ok_or("Syntax error, bad unicode escape.")?.iter().collect();
                                let code = u32::from_str_radix(&hex, 16).map_err(|_| "Syntax error, bad unicode escape.")?;
                                v.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                                i += 4;
                            }
                            other => v.push(other),
                        }
                    }
                    Some(ch) if *ch == q => {
                        i += 1;
                        break;
                    }
                    Some(ch) => {
                        v.push(*ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Str(v));
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = i;
            if c == '0' && matches!(chars.get(i + 1), Some('x') | Some('X')) {
                i += 2;
                while i < chars.len() && chars[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let n = i64::from_str_radix(&text[2..], 16).map_err(|_| format!("Syntax error, bad number '{text}'."))?;
                out.push(Tok::Num(n as f64, text));
                continue;
            }
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            if i < chars.len() && matches!(chars[i], 'e' | 'E') {
                i += 1;
                if i < chars.len() && matches!(chars[i], '+' | '-') {
                    i += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let text: String = chars[start..i].iter().collect();
            let n: f64 = text.parse().map_err(|_| format!("Syntax error, bad number '{text}'."))?;
            out.push(Tok::Num(n, text));
            continue;
        }
        if c == '@' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Tok::Param(chars[start..i].iter().collect()));
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$') {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
            continue;
        }
        let rest: String = chars[i..chars.len().min(i + 3)].iter().collect();
        match SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
            Some(s) => {
                out.push(Tok::Sym(s));
                i += s.chars().count();
            }
            None => return Err(format!("Syntax error, incorrect syntax near '{c}'.")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// AST.

#[derive(Debug, Clone)]
pub enum Expr {
    Lit(Value),
    Undefined,
    Param(String),
    Ident(String),
    Prop(Box<Expr>, String),
    Index(Box<Expr>, Box<Expr>),
    Unary(&'static str, Box<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Between(Box<Expr>, Box<Expr>, Box<Expr>, bool),
    In(Box<Expr>, Vec<Expr>, bool),
    Like(Box<Expr>, Box<Expr>, Option<Box<Expr>>, bool),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    Exists(Box<Query>),
    ArraySub(Box<Query>),
    Scalar(Box<Query>),
}

#[derive(Debug, Clone)]
pub enum Select {
    Star,
    Value(Expr),
    Items(Vec<(Expr, Option<String>)>),
}

#[derive(Debug, Clone)]
pub enum Source {
    /// The container itself (`ROOT`, or its name).
    Root,
    /// A path from an alias already in scope, or from the container.
    Path(Expr),
    Sub(Box<Query>),
}

#[derive(Debug, Clone)]
pub struct FromClause {
    pub alias: String,
    pub source: Source,
    /// `alias IN source`: iterate the array.
    pub iterate: bool,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub distinct: bool,
    pub top: Option<Expr>,
    pub select: Select,
    pub from: Option<FromClause>,
    pub joins: Vec<FromClause>,
    pub filter: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub order_by: Vec<(Expr, bool)>,
    pub offset: Option<Expr>,
    pub limit: Option<Expr>,
}

impl Query {
    pub fn has_aggregates(&self) -> bool {
        match &self.select {
            Select::Star => false,
            Select::Value(e) => has_agg(e),
            Select::Items(items) => items.iter().any(|(e, _)| has_agg(e)),
        }
    }
}

const AGGREGATES: &[&str] = &["COUNT", "SUM", "AVG", "MIN", "MAX"];

fn has_agg(e: &Expr) -> bool {
    match e {
        Expr::Call(n, args) => AGGREGATES.contains(&n.as_str()) || args.iter().any(has_agg),
        Expr::Prop(a, _) | Expr::Unary(_, a) => has_agg(a),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => has_agg(a) || has_agg(b),
        Expr::Ternary(a, b, c) | Expr::Between(a, b, c, _) => has_agg(a) || has_agg(b) || has_agg(c),
        Expr::Array(items) => items.iter().any(has_agg),
        Expr::Object(items) => items.iter().any(|(_, e)| has_agg(e)),
        Expr::In(a, list, _) => has_agg(a) || list.iter().any(has_agg),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Parser.

const RESERVED: &[&str] = &[
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "BETWEEN", "LIKE", "ESCAPE", "AS", "JOIN", "ORDER", "BY", "ASC", "DESC", "GROUP", "TOP", "DISTINCT", "VALUE", "OFFSET", "LIMIT",
    "EXISTS", "ARRAY", "TRUE", "FALSE", "NULL", "UNDEFINED",
];

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// How deep the expression being parsed nests, counting each operator of a
    /// chain (`a OR b OR c` builds a left-deep tree), so the tree it builds stays
    /// shallow enough to evaluate and drop without overflowing the stack.
    depth: usize,
}

/// The deepest expression a query may hold. Crafted queries nested deeper than
/// this would otherwise overflow the stack and abort the emulator.
pub const MAX_QUERY_DEPTH: usize = 600;

impl Parser {
    fn bump(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_QUERY_DEPTH {
            return Err(format!("The query is too complex: its expressions nest more than {MAX_QUERY_DEPTH} levels deep."));
        }
        Ok(())
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn peek_kw_at(&self, off: usize, kw: &str) -> bool {
        matches!(self.toks.get(self.pos + off), Some(Tok::Ident(w)) if w.eq_ignore_ascii_case(kw))
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    fn peek_sym(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Sym(x)) if *x == s)
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        if self.peek_sym(s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, s: &str) -> Result<(), String> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    fn error(&self) -> String {
        match self.peek() {
            None => "Syntax error, unexpected end-of-file.".into(),
            Some(Tok::Ident(w)) | Some(Tok::Str(w)) | Some(Tok::Param(w)) => format!("Syntax error, incorrect syntax near '{w}'."),
            Some(Tok::Num(_, t)) => format!("Syntax error, incorrect syntax near '{t}'."),
            Some(Tok::Sym(s)) => format!("Syntax error, incorrect syntax near '{s}'."),
        }
    }

    fn ident(&mut self) -> Result<String, String> {
        match self.peek().cloned() {
            Some(Tok::Ident(w)) if !RESERVED.iter().any(|r| r.eq_ignore_ascii_case(&w)) => {
                self.pos += 1;
                Ok(w)
            }
            _ => Err(self.error()),
        }
    }

    /// An identifier after `.`: keywords are allowed (`c.value`).
    fn prop_name(&mut self) -> Result<String, String> {
        match self.peek().cloned() {
            Some(Tok::Ident(w)) => {
                self.pos += 1;
                Ok(w)
            }
            _ => Err(self.error()),
        }
    }

    fn query(&mut self) -> Result<Query, String> {
        self.bump()?;
        let out = self.query_inner();
        self.depth -= 1;
        out
    }

    fn query_inner(&mut self) -> Result<Query, String> {
        self.expect_kw("SELECT")?;
        let distinct = self.eat_kw("DISTINCT");
        let top = if self.eat_kw("TOP") { Some(self.primary()?) } else { None };
        let select = if self.eat_sym("*") {
            Select::Star
        } else if self.eat_kw("VALUE") {
            Select::Value(self.expr()?)
        } else {
            let mut items = vec![];
            loop {
                let e = self.expr()?;
                let alias = if self.eat_kw("AS") || matches!(self.peek(), Some(Tok::Ident(w)) if !RESERVED.iter().any(|r| r.eq_ignore_ascii_case(w))) {
                    Some(self.ident()?)
                } else {
                    None
                };
                items.push((e, alias));
                if !self.eat_sym(",") {
                    break;
                }
            }
            Select::Items(items)
        };
        let mut from = None;
        let mut joins = vec![];
        if self.eat_kw("FROM") {
            from = Some(self.parse_from_clause(true)?);
            while self.eat_kw("JOIN") {
                joins.push(self.parse_from_clause(false)?);
            }
        }
        let filter = if self.eat_kw("WHERE") { Some(self.expr()?) } else { None };
        let mut group_by = vec![];
        if self.peek_kw("GROUP") {
            self.pos += 1;
            self.expect_kw("BY")?;
            loop {
                group_by.push(self.expr()?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        let mut order_by = vec![];
        if self.peek_kw("ORDER") {
            self.pos += 1;
            self.expect_kw("BY")?;
            loop {
                let e = self.expr()?;
                let desc = if self.eat_kw("DESC") {
                    true
                } else {
                    self.eat_kw("ASC");
                    false
                };
                order_by.push((e, desc));
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        let (mut offset, mut limit) = (None, None);
        if self.eat_kw("OFFSET") {
            offset = Some(self.primary()?);
            self.expect_kw("LIMIT")?;
            limit = Some(self.primary()?);
        }
        Ok(Query { distinct, top, select, from, joins, filter, group_by, order_by, offset, limit })
    }

    fn parse_from_clause(&mut self, first: bool) -> Result<FromClause, String> {
        // `alias IN source`
        if matches!(self.peek(), Some(Tok::Ident(_))) && self.peek_kw_at(1, "IN") {
            let alias = self.ident()?;
            self.pos += 1;
            let source = self.source(first)?;
            return Ok(FromClause { alias, source, iterate: true });
        }
        let lone = match (self.peek().cloned(), self.toks.get(self.pos + 1)) {
            (Some(Tok::Ident(w)), next) if !matches!(next, Some(Tok::Sym(".")) | Some(Tok::Sym("["))) => Some(w),
            _ => None,
        };
        let source = self.source(first)?;
        let alias = if self.eat_kw("AS") || matches!(self.peek(), Some(Tok::Ident(w)) if !RESERVED.iter().any(|r| r.eq_ignore_ascii_case(w))) {
            Some(self.ident()?)
        } else {
            None
        };
        let alias = match (alias, &source) {
            (Some(a), _) => a,
            (None, Source::Path(Expr::Prop(_, name))) => name.clone(),
            (None, Source::Path(Expr::Ident(name))) => name.clone(),
            (None, Source::Root) => lone.unwrap_or_else(|| "root".into()),
            _ => return Err("Syntax error: the input set needs an alias.".into()),
        };
        Ok(FromClause { alias, source, iterate: false })
    }

    fn source(&mut self, first: bool) -> Result<Source, String> {
        if self.peek_sym("(") && self.peek_kw_at(1, "SELECT") {
            self.pos += 1;
            let q = self.query()?;
            self.expect_sym(")")?;
            return Ok(Source::Sub(Box::new(q)));
        }
        let e = self.postfix()?;
        // In the first FROM, a bare identifier names the container.
        if first {
            if let Expr::Ident(_) = e {
                return Ok(Source::Root);
            }
        }
        Ok(Source::Path(e))
    }

    fn expr(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.expr_inner();
        self.depth -= 1;
        out
    }

    fn expr_inner(&mut self) -> Result<Expr, String> {
        let cond = self.coalesce()?;
        if self.eat_sym("?") {
            let a = self.expr()?;
            self.expect_sym(":")?;
            let b = self.expr()?;
            return Ok(Expr::Ternary(Box::new(cond), Box::new(a), Box::new(b)));
        }
        Ok(cond)
    }

    fn coalesce(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.or()?;
        while self.eat_sym("??") {
            self.bump()?;
            l = Expr::Binary("??", Box::new(l), Box::new(self.or()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn or(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.and()?;
        while self.eat_kw("OR") {
            self.bump()?;
            l = Expr::Binary("OR", Box::new(l), Box::new(self.and()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.not()?;
        while self.eat_kw("AND") {
            self.bump()?;
            l = Expr::Binary("AND", Box::new(l), Box::new(self.not()?));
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
        if self.peek_kw("NOT") && !self.peek_kw_at(1, "IN") && !self.peek_kw_at(1, "BETWEEN") && !self.peek_kw_at(1, "LIKE") {
            self.pos += 1;
            return Ok(Expr::Unary("NOT", Box::new(self.not()?)));
        }
        self.predicate()
    }

    fn predicate(&mut self) -> Result<Expr, String> {
        let l = self.comparison()?;
        let negated = if self.peek_kw("NOT") && (self.peek_kw_at(1, "IN") || self.peek_kw_at(1, "BETWEEN") || self.peek_kw_at(1, "LIKE")) {
            self.pos += 1;
            true
        } else {
            false
        };
        if self.eat_kw("IN") {
            self.expect_sym("(")?;
            let mut list = vec![];
            if !self.peek_sym(")") {
                loop {
                    list.push(self.expr()?);
                    if !self.eat_sym(",") {
                        break;
                    }
                }
            }
            self.expect_sym(")")?;
            return Ok(Expr::In(Box::new(l), list, negated));
        }
        if self.eat_kw("BETWEEN") {
            let lo = self.comparison()?;
            self.expect_kw("AND")?;
            let hi = self.comparison()?;
            return Ok(Expr::Between(Box::new(l), Box::new(lo), Box::new(hi), negated));
        }
        if self.eat_kw("LIKE") {
            let pat = self.comparison()?;
            let esc = if self.eat_kw("ESCAPE") { Some(Box::new(self.comparison()?)) } else { None };
            return Ok(Expr::Like(Box::new(l), Box::new(pat), esc, negated));
        }
        if negated {
            return Err(self.error());
        }
        Ok(l)
    }

    fn comparison(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.bit_or()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym(s)) if matches!(*s, "=" | "!=" | "<>" | "<" | ">" | "<=" | ">=") => *s,
                _ => break,
            };
            self.pos += 1;
            let op = if op == "<>" { "!=" } else { op };
            self.bump()?;
            l = Expr::Binary(op, Box::new(l), Box::new(self.bit_or()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn bit_or(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.bit_xor()?;
        while self.peek_sym("|") {
            self.pos += 1;
            self.bump()?;
            l = Expr::Binary("|", Box::new(l), Box::new(self.bit_xor()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn bit_xor(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.bit_and()?;
        while self.eat_sym("^") {
            self.bump()?;
            l = Expr::Binary("^", Box::new(l), Box::new(self.bit_and()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn bit_and(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.shift()?;
        while self.eat_sym("&") {
            self.bump()?;
            l = Expr::Binary("&", Box::new(l), Box::new(self.shift()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn shift(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.additive()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym(s)) if matches!(*s, "<<" | ">>" | ">>>") => *s,
                _ => break,
            };
            self.pos += 1;
            self.bump()?;
            l = Expr::Binary(op, Box::new(l), Box::new(self.additive()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn additive(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym(s)) if matches!(*s, "+" | "-" | "||") => *s,
                _ => break,
            };
            self.pos += 1;
            self.bump()?;
            l = Expr::Binary(op, Box::new(l), Box::new(self.multiplicative()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn multiplicative(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut l = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym(s)) if matches!(*s, "*" | "/" | "%") => *s,
                _ => break,
            };
            self.pos += 1;
            self.bump()?;
            l = Expr::Binary(op, Box::new(l), Box::new(self.unary()?));
        }
        self.depth = depth_at_entry;
        Ok(l)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.unary_inner();
        self.depth -= 1;
        out
    }

    fn unary_inner(&mut self) -> Result<Expr, String> {
        for op in ["-", "+", "~"] {
            if self.eat_sym(op) {
                let e = self.unary()?;
                return Ok(match (op, e) {
                    ("-", Expr::Lit(Value::Number(n))) => Expr::Lit(num(-n.as_f64().unwrap_or(0.0)).unwrap_or(Value::Null)),
                    (op, e) => Expr::Unary(op, Box::new(e)),
                });
            }
        }
        if self.peek_kw("NOT") {
            self.pos += 1;
            return Ok(Expr::Unary("NOT", Box::new(self.unary()?)));
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut e = self.primary()?;
        loop {
            if self.eat_sym(".") {
                let name = self.prop_name()?;
                self.bump()?;
                e = Expr::Prop(Box::new(e), name);
            } else if self.eat_sym("[") {
                let idx = self.expr()?;
                self.expect_sym("]")?;
                self.bump()?;
                e = Expr::Index(Box::new(e), Box::new(idx));
            } else {
                break;
            }
        }
        self.depth = depth_at_entry;
        Ok(e)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(Tok::Num(n, _)) => {
                self.pos += 1;
                Ok(Expr::Lit(num(n).unwrap_or(Value::Null)))
            }
            Some(Tok::Str(s)) => {
                self.pos += 1;
                Ok(Expr::Lit(Value::String(s)))
            }
            Some(Tok::Param(p)) => {
                self.pos += 1;
                Ok(Expr::Param(p))
            }
            Some(Tok::Sym("(")) => {
                self.pos += 1;
                if self.peek_kw("SELECT") {
                    let q = self.query()?;
                    self.expect_sym(")")?;
                    return Ok(Expr::Scalar(Box::new(q)));
                }
                let e = self.expr()?;
                self.expect_sym(")")?;
                Ok(e)
            }
            Some(Tok::Sym("[")) => {
                self.pos += 1;
                let mut items = vec![];
                if !self.peek_sym("]") {
                    loop {
                        items.push(self.expr()?);
                        if !self.eat_sym(",") {
                            break;
                        }
                    }
                }
                self.expect_sym("]")?;
                Ok(Expr::Array(items))
            }
            Some(Tok::Sym("{")) => {
                self.pos += 1;
                let mut items = vec![];
                if !self.peek_sym("}") {
                    loop {
                        let k = match self.peek().cloned() {
                            Some(Tok::Ident(w)) | Some(Tok::Str(w)) => {
                                self.pos += 1;
                                w
                            }
                            _ => return Err(self.error()),
                        };
                        self.expect_sym(":")?;
                        items.push((k, self.expr()?));
                        if !self.eat_sym(",") {
                            break;
                        }
                    }
                }
                self.expect_sym("}")?;
                Ok(Expr::Object(items))
            }
            Some(Tok::Ident(w)) => {
                let upper = w.to_ascii_uppercase();
                match upper.as_str() {
                    "TRUE" => {
                        self.pos += 1;
                        return Ok(Expr::Lit(Value::Bool(true)));
                    }
                    "FALSE" => {
                        self.pos += 1;
                        return Ok(Expr::Lit(Value::Bool(false)));
                    }
                    "NULL" => {
                        self.pos += 1;
                        return Ok(Expr::Lit(Value::Null));
                    }
                    "UNDEFINED" => {
                        self.pos += 1;
                        return Ok(Expr::Undefined);
                    }
                    "EXISTS" | "ARRAY" if matches!(self.toks.get(self.pos + 1), Some(Tok::Sym("("))) && self.peek_kw_at(2, "SELECT") => {
                        self.pos += 2;
                        let q = self.query()?;
                        self.expect_sym(")")?;
                        return Ok(if upper == "EXISTS" { Expr::Exists(Box::new(q)) } else { Expr::ArraySub(Box::new(q)) });
                    }
                    _ => {}
                }
                self.pos += 1;
                // `udf.name(...)` and built-in calls.
                if upper == "UDF" && self.peek_sym(".") {
                    return Err("User-defined functions are not supported by the Azure emulator.".into());
                }
                if self.eat_sym("(") {
                    let mut args = vec![];
                    if !self.peek_sym(")") {
                        loop {
                            args.push(self.expr()?);
                            if !self.eat_sym(",") {
                                break;
                            }
                        }
                    }
                    self.expect_sym(")")?;
                    return Ok(Expr::Call(upper, args));
                }
                if RESERVED.contains(&upper.as_str()) {
                    self.pos -= 1;
                    return Err(self.error());
                }
                Ok(Expr::Ident(w))
            }
            _ => Err(self.error()),
        }
    }
}

pub fn parse(q: &str) -> Result<Query, String> {
    let mut p = Parser { toks: lex(q)?, pos: 0, depth: 0 };
    let query = p.query()?;
    if p.pos != p.toks.len() {
        return Err(p.error());
    }
    Ok(query)
}

// ---------------------------------------------------------------------------
// Values.

pub fn num(f: f64) -> Option<Value> {
    if !f.is_finite() {
        return None;
    }
    if f.fract() == 0.0 && f.abs() < 9.0e15 {
        Some(Value::Number(Number::from(f as i64)))
    } else {
        Number::from_f64(f).map(Value::Number)
    }
}

fn type_rank(v: &V) -> u8 {
    match v {
        None => 0,
        Some(Value::Null) => 1,
        Some(Value::Bool(_)) => 2,
        Some(Value::Number(_)) => 3,
        Some(Value::String(_)) => 4,
        Some(Value::Array(_)) => 5,
        Some(Value::Object(_)) => 6,
    }
}

/// The total order `ORDER BY`, `MIN` and `MAX` use.
pub fn order(a: &V, b: &V) -> Ordering {
    let (ra, rb) = (type_rank(a), type_rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x.cmp(y),
        (Some(Value::Number(x)), Some(Value::Number(y))) => x.as_f64().unwrap_or(0.0).partial_cmp(&y.as_f64().unwrap_or(0.0)).unwrap_or(Ordering::Equal),
        (Some(Value::String(x)), Some(Value::String(y))) => x.cmp(y),
        (Some(Value::Array(x)), Some(Value::Array(y))) => {
            for (p, q) in x.iter().zip(y) {
                let o = order(&Some(p.clone()), &Some(q.clone()));
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
        (Some(Value::Object(_)), Some(Value::Object(_))) => canonical(a).cmp(&canonical(b)),
        _ => Ordering::Equal,
    }
}

/// Deep equality with numeric comparison (`1 = 1.0`).
fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equal(p, q)),
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| equal(v, w))),
        _ => a == b,
    }
}

/// A canonical string for DISTINCT and GROUP BY keys.
pub fn canonical(v: &V) -> String {
    fn walk(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let sorted: BTreeMap<&String, &Value> = m.iter().collect();
                out.push('{');
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                    out.push(':');
                    walk(v, out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    walk(x, out);
                }
                out.push(']');
            }
            Value::Number(n) => out.push_str(&n.as_f64().map(|f| f.to_string()).unwrap_or_default()),
            other => out.push_str(&other.to_string()),
        }
    }
    match v {
        None => "undefined".into(),
        Some(v) => {
            let mut s = String::new();
            walk(v, &mut s);
            s
        }
    }
}

fn truthy(v: &V) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

fn as_f64(v: &V) -> Option<f64> {
    v.as_ref().and_then(Value::as_f64)
}

fn as_str(v: &V) -> Option<&str> {
    v.as_ref().and_then(Value::as_str)
}

// ---------------------------------------------------------------------------
// Evaluation.

pub struct Env<'a> {
    pub params: &'a HashMap<String, Value>,
}

/// Bindings of the aliases in scope.
type Scope = Vec<(String, Value)>;

fn lookup<'s>(scope: &'s Scope, name: &str) -> Option<&'s Value> {
    scope.iter().rev().find(|(a, _)| a == name).map(|(_, v)| v)
}

struct Ctx<'a, 'e> {
    env: &'a Env<'e>,
    scope: &'a Scope,
    /// The rows of the current group, when evaluating aggregates.
    group: Option<&'a [Scope]>,
}

fn eval(e: &Expr, c: &Ctx<'_, '_>) -> Result<V, String> {
    Ok(match e {
        Expr::Lit(v) => Some(v.clone()),
        Expr::Undefined => None,
        Expr::Param(p) => Some(c.env.params.get(p).cloned().ok_or_else(|| format!("The parameter '{p}' is not defined."))?),
        Expr::Ident(name) => Some(lookup(c.scope, name).cloned().ok_or_else(|| format!("Identifier '{name}' could not be resolved."))?),
        Expr::Prop(base, name) => match eval(base, c)? {
            Some(Value::Object(m)) => m.get(name).cloned(),
            _ => None,
        },
        Expr::Index(base, idx) => {
            let b = eval(base, c)?;
            let i = eval(idx, c)?;
            match (b, i) {
                (Some(Value::Object(m)), Some(Value::String(k))) => m.get(&k).cloned(),
                (Some(Value::Array(a)), Some(Value::Number(n))) => n.as_f64().filter(|f| *f >= 0.0 && f.fract() == 0.0).and_then(|f| a.get(f as usize).cloned()),
                _ => None,
            }
        }
        Expr::Unary(op, a) => {
            let v = eval(a, c)?;
            match (*op, v) {
                ("NOT", Some(Value::Bool(b))) => Some(Value::Bool(!b)),
                ("-", Some(Value::Number(n))) => num(-n.as_f64().unwrap_or(0.0)),
                ("+", Some(Value::Number(n))) => Some(Value::Number(n)),
                ("~", Some(Value::Number(n))) => n.as_f64().map(|f| json!(!(f as i64))),
                _ => None,
            }
        }
        Expr::Binary(op, a, b) => binary(op, a, b, c)?,
        Expr::Between(x, lo, hi, neg) => {
            let (x, lo, hi) = (eval(x, c)?, eval(lo, c)?, eval(hi, c)?);
            match (compare(&x, &lo), compare(&x, &hi)) {
                (Some(a), Some(b)) => Some(Value::Bool((a != Ordering::Less && b != Ordering::Greater) != *neg)),
                _ => None,
            }
        }
        Expr::In(x, list, neg) => {
            let x = eval(x, c)?;
            let Some(xv) = x else { return Ok(None) };
            let mut found = false;
            for item in list {
                if let Some(v) = eval(item, c)? {
                    if equal(&xv, &v) {
                        found = true;
                        break;
                    }
                }
            }
            Some(Value::Bool(found != *neg))
        }
        Expr::Like(x, pat, esc, neg) => {
            let (x, pat) = (eval(x, c)?, eval(pat, c)?);
            let esc = match esc {
                Some(e) => as_str(&eval(e, c)?).and_then(|s| s.chars().next()),
                None => None,
            };
            match (as_str(&x), as_str(&pat)) {
                (Some(s), Some(p)) => Some(Value::Bool(like(s, p, esc) != *neg)),
                _ => None,
            }
        }
        Expr::Ternary(cond, a, b) => {
            if truthy(&eval(cond, c)?) {
                eval(a, c)?
            } else {
                eval(b, c)?
            }
        }
        Expr::Array(items) => {
            let mut out = vec![];
            for i in items {
                if let Some(v) = eval(i, c)? {
                    out.push(v);
                }
            }
            Some(Value::Array(out))
        }
        Expr::Object(items) => {
            let mut m = Map::new();
            for (k, e) in items {
                if let Some(v) = eval(e, c)? {
                    m.insert(k.clone(), v);
                }
            }
            Some(Value::Object(m))
        }
        Expr::Call(name, args) => call(name, args, c)?,
        Expr::Exists(q) => Some(Value::Bool(!run_sub(q, c)?.is_empty())),
        Expr::ArraySub(q) => Some(Value::Array(run_sub(q, c)?)),
        Expr::Scalar(q) => run_sub(q, c)?.into_iter().next(),
    })
}

fn run_sub(q: &Query, c: &Ctx<'_, '_>) -> Result<Vec<Value>, String> {
    execute_in(q, None, c.env, c.scope)
}

/// `<`, `>`, `<=`, `>=`: defined only within numbers, strings and booleans.
fn compare(a: &V, b: &V) -> Option<Ordering> {
    match (a, b) {
        (Some(Value::Number(_)), Some(Value::Number(_))) | (Some(Value::String(_)), Some(Value::String(_))) | (Some(Value::Bool(_)), Some(Value::Bool(_))) => Some(order(a, b)),
        (Some(Value::Null), Some(Value::Null)) => Some(Ordering::Equal),
        _ => None,
    }
}

fn binary(op: &str, a: &Expr, b: &Expr, c: &Ctx<'_, '_>) -> Result<V, String> {
    match op {
        "AND" => {
            let l = eval(a, c)?;
            if l == Some(Value::Bool(false)) {
                return Ok(Some(Value::Bool(false)));
            }
            let r = eval(b, c)?;
            return Ok(match (l, r) {
                (_, Some(Value::Bool(false))) => Some(Value::Bool(false)),
                (Some(Value::Bool(true)), Some(Value::Bool(true))) => Some(Value::Bool(true)),
                _ => None,
            });
        }
        "OR" => {
            let l = eval(a, c)?;
            if l == Some(Value::Bool(true)) {
                return Ok(Some(Value::Bool(true)));
            }
            let r = eval(b, c)?;
            return Ok(match (l, r) {
                (_, Some(Value::Bool(true))) => Some(Value::Bool(true)),
                (Some(Value::Bool(false)), Some(Value::Bool(false))) => Some(Value::Bool(false)),
                _ => None,
            });
        }
        "??" => {
            let l = eval(a, c)?;
            return if l.is_some() { Ok(l) } else { eval(b, c) };
        }
        _ => {}
    }
    let (l, r) = (eval(a, c)?, eval(b, c)?);
    Ok(match op {
        "=" | "!=" => match (&l, &r) {
            (Some(x), Some(y)) if type_rank(&l) == type_rank(&r) => Some(Value::Bool(equal(x, y) == (op == "="))),
            (Some(_), Some(_)) => None,
            _ => None,
        },
        "<" | ">" | "<=" | ">=" => compare(&l, &r).map(|o| {
            Value::Bool(match op {
                "<" => o == Ordering::Less,
                ">" => o == Ordering::Greater,
                "<=" => o != Ordering::Greater,
                _ => o != Ordering::Less,
            })
        }),
        "||" => match (as_str(&l), as_str(&r)) {
            (Some(x), Some(y)) => Some(Value::String(format!("{x}{y}"))),
            _ => None,
        },
        "+" | "-" | "*" | "/" | "%" => match (as_f64(&l), as_f64(&r)) {
            (Some(x), Some(y)) if l.as_ref().is_some_and(Value::is_number) && r.as_ref().is_some_and(Value::is_number) => num(match op {
                "+" => x + y,
                "-" => x - y,
                "*" => x * y,
                "/" => x / y,
                _ => x % y,
            }),
            _ => None,
        },
        "&" | "|" | "^" | "<<" | ">>" | ">>>" => match (as_f64(&l), as_f64(&r)) {
            (Some(x), Some(y)) => {
                let (x, y) = (x as i64, y as i64);
                Some(json!(match op {
                    "&" => x & y,
                    "|" => x | y,
                    "^" => x ^ y,
                    "<<" => ((x as i32) << (y & 31)) as i64,
                    ">>" => ((x as i32) >> (y & 31)) as i64,
                    _ => ((x as u32) >> (y & 31)) as i64,
                }))
            }
            _ => None,
        },
        _ => return Err(format!("Unsupported operator {op}")),
    })
}

fn like(s: &str, pattern: &str, esc: Option<char>) -> bool {
    // Translate to a token list, then match with backtracking.
    #[derive(Clone, Copy)]
    enum P {
        Any,
        One,
        Ch(char),
        Set(usize),
    }
    let pc: Vec<char> = pattern.chars().collect();
    let mut toks = vec![];
    let mut sets: Vec<(bool, Vec<(char, char)>)> = vec![];
    let mut i = 0;
    while i < pc.len() {
        let ch = pc[i];
        if Some(ch) == esc && i + 1 < pc.len() {
            toks.push(P::Ch(pc[i + 1]));
            i += 2;
            continue;
        }
        match ch {
            '%' => toks.push(P::Any),
            '_' => toks.push(P::One),
            '[' => {
                if let Some(end) = pc[i + 1..].iter().position(|&x| x == ']') {
                    let body = &pc[i + 1..i + 1 + end];
                    let (neg, body) = if body.first() == Some(&'^') { (true, &body[1..]) } else { (false, body) };
                    let mut ranges = vec![];
                    let mut j = 0;
                    while j < body.len() {
                        if j + 2 < body.len() && body[j + 1] == '-' {
                            ranges.push((body[j], body[j + 2]));
                            j += 3;
                        } else {
                            ranges.push((body[j], body[j]));
                            j += 1;
                        }
                    }
                    sets.push((neg, ranges));
                    toks.push(P::Set(sets.len() - 1));
                    i += end + 2;
                    continue;
                }
                toks.push(P::Ch('['));
            }
            c => toks.push(P::Ch(c)),
        }
        i += 1;
    }
    let sc: Vec<char> = s.chars().collect();
    fn m(sc: &[char], toks: &[P], sets: &[(bool, Vec<(char, char)>)]) -> bool {
        match toks.first() {
            None => sc.is_empty(),
            Some(P::Any) => (0..=sc.len()).any(|k| m(&sc[k..], &toks[1..], sets)),
            Some(P::One) => !sc.is_empty() && m(&sc[1..], &toks[1..], sets),
            Some(P::Ch(c)) => sc.first() == Some(c) && m(&sc[1..], &toks[1..], sets),
            Some(P::Set(i)) => {
                let Some(&ch) = sc.first() else { return false };
                let (neg, ranges) = &sets[*i];
                let hit = ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&ch));
                hit != *neg && m(&sc[1..], &toks[1..], sets)
            }
        }
    }
    m(&sc, &toks, &sets)
}

fn arg(args: &[Expr], i: usize, c: &Ctx<'_, '_>) -> Result<V, String> {
    match args.get(i) {
        Some(e) => eval(e, c),
        None => Ok(None),
    }
}

fn want(name: &str, args: &[Expr], min: usize, max: usize) -> Result<(), String> {
    if args.len() < min || args.len() > max {
        return Err(format!("The {name} function requires {} argument(s).", if min == max { min.to_string() } else { format!("{min} to {max}") }));
    }
    Ok(())
}

fn aggregate(name: &str, args: &[Expr], c: &Ctx<'_, '_>) -> Result<V, String> {
    want(name, args, 1, 1)?;
    let rows: Vec<Scope> = match c.group {
        Some(g) => g.to_vec(),
        None => return Err(format!("The {name} aggregate cannot be used here.")),
    };
    let mut vals = vec![];
    for row in &rows {
        let rc = Ctx { env: c.env, scope: row, group: None };
        if let Some(v) = eval(&args[0], &rc)? {
            vals.push(v);
        }
    }
    Ok(match name {
        "COUNT" => Some(json!(vals.len())),
        "SUM" => {
            if vals.iter().all(Value::is_number) {
                num(vals.iter().filter_map(Value::as_f64).sum())
            } else {
                None
            }
        }
        "AVG" => {
            if !vals.is_empty() && vals.iter().all(Value::is_number) {
                num(vals.iter().filter_map(Value::as_f64).sum::<f64>() / vals.len() as f64)
            } else {
                None
            }
        }
        "MIN" => vals.into_iter().map(Some).min_by(order).flatten(),
        _ => vals.into_iter().map(Some).max_by(order).flatten(),
    })
}

fn date_parse(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&chrono::Utc))
}

fn date_fmt(d: chrono::DateTime<chrono::Utc>) -> String {
    d.format("%Y-%m-%dT%H:%M:%S%.7fZ").to_string()
}

fn date_part_secs(part: &str) -> Option<f64> {
    Some(match part.to_ascii_lowercase().as_str() {
        "day" | "dd" | "d" => 86400.0,
        "hour" | "hh" => 3600.0,
        "minute" | "mi" | "n" => 60.0,
        "second" | "ss" | "s" => 1.0,
        "millisecond" | "ms" => 0.001,
        "microsecond" | "mcs" => 0.000001,
        "nanosecond" | "ns" => 0.000000001,
        _ => return None,
    })
}

fn call(name: &str, args: &[Expr], c: &Ctx<'_, '_>) -> Result<V, String> {
    if AGGREGATES.contains(&name) {
        return aggregate(name, args, c);
    }
    let a = |i: usize| arg(args, i, c);
    let s = |v: &V| as_str(v).map(str::to_string);
    let n = |v: &V| as_f64(v);
    let b = |v: V| Some(Value::Bool(v.is_some()));
    let _ = b;
    let math1 = |f: fn(f64) -> f64| -> Result<V, String> {
        want(name, args, 1, 1)?;
        Ok(n(&a(0)?).and_then(|x| num(f(x))))
    };
    Ok(match name {
        "IS_DEFINED" => Some(Value::Bool(a(0)?.is_some())),
        "IS_NULL" => Some(Value::Bool(matches!(a(0)?, Some(Value::Null)))),
        "IS_STRING" => Some(Value::Bool(matches!(a(0)?, Some(Value::String(_))))),
        "IS_NUMBER" => Some(Value::Bool(matches!(a(0)?, Some(Value::Number(_))))),
        "IS_FINITE_NUMBER" => Some(Value::Bool(matches!(a(0)?, Some(Value::Number(_))))),
        "IS_INTEGER" => Some(Value::Bool(matches!(a(0)?, Some(Value::Number(ref x)) if x.is_i64() || x.is_u64()))),
        "IS_BOOL" => Some(Value::Bool(matches!(a(0)?, Some(Value::Bool(_))))),
        "IS_ARRAY" => Some(Value::Bool(matches!(a(0)?, Some(Value::Array(_))))),
        "IS_OBJECT" => Some(Value::Bool(matches!(a(0)?, Some(Value::Object(_))))),
        "IS_PRIMITIVE" => Some(Value::Bool(matches!(a(0)?, Some(Value::Null) | Some(Value::Bool(_)) | Some(Value::Number(_)) | Some(Value::String(_))))),
        // Strings.
        "CONCAT" => {
            let mut out = String::new();
            for i in 0..args.len() {
                match s(&a(i)?) {
                    Some(x) => out.push_str(&x),
                    None => return Ok(None),
                }
            }
            Some(Value::String(out))
        }
        "CONTAINS" | "STARTSWITH" | "ENDSWITH" | "STRINGEQUALS" => {
            want(name, args, 2, 3)?;
            let ci = truthy(&a(2)?);
            match (s(&a(0)?), s(&a(1)?)) {
                (Some(x), Some(y)) => {
                    let (x, y) = if ci { (x.to_lowercase(), y.to_lowercase()) } else { (x, y) };
                    Some(Value::Bool(match name {
                        "CONTAINS" => x.contains(&y),
                        "STARTSWITH" => x.starts_with(&y),
                        "ENDSWITH" => x.ends_with(&y),
                        _ => x == y,
                    }))
                }
                _ => None,
            }
        }
        "UPPER" => s(&a(0)?).map(|x| Value::String(x.to_uppercase())),
        "LOWER" => s(&a(0)?).map(|x| Value::String(x.to_lowercase())),
        "LTRIM" => s(&a(0)?).map(|x| Value::String(x.trim_start().to_string())),
        "RTRIM" => s(&a(0)?).map(|x| Value::String(x.trim_end().to_string())),
        "TRIM" => s(&a(0)?).map(|x| Value::String(x.trim().to_string())),
        "REVERSE" => s(&a(0)?).map(|x| Value::String(x.chars().rev().collect())),
        "LENGTH" => s(&a(0)?).map(|x| json!(x.chars().count())),
        "TOSTRING" => a(0)?.map(|v| match v {
            Value::String(x) => Value::String(x),
            other => Value::String(other.to_string()),
        }),
        "STRINGTONUMBER" => s(&a(0)?).and_then(|x| x.trim().parse::<f64>().ok()).and_then(num),
        "STRINGTOBOOLEAN" => match s(&a(0)?).as_deref().map(str::trim) {
            Some("true") => Some(Value::Bool(true)),
            Some("false") => Some(Value::Bool(false)),
            _ => None,
        },
        "STRINGTONULL" => match s(&a(0)?).as_deref().map(str::trim) {
            Some("null") => Some(Value::Null),
            _ => None,
        },
        "STRINGTOARRAY" | "STRINGTOOBJECT" => s(&a(0)?).and_then(|x| serde_json::from_str::<Value>(&x).ok()).filter(|v| if name == "STRINGTOARRAY" { v.is_array() } else { v.is_object() }),
        "INDEX_OF" => match (s(&a(0)?), s(&a(1)?)) {
            (Some(x), Some(y)) => {
                let start = n(&a(2)?).unwrap_or(0.0).max(0.0) as usize;
                let xs: Vec<char> = x.chars().collect();
                let hay: String = xs.iter().skip(start).collect();
                Some(json!(hay.find(&y).map(|byte| hay[..byte].chars().count() as i64 + start as i64).unwrap_or(-1)))
            }
            _ => None,
        },
        "SUBSTRING" => match (s(&a(0)?), n(&a(1)?), n(&a(2)?)) {
            (Some(x), Some(start), Some(len)) => Some(Value::String(x.chars().skip(start.max(0.0) as usize).take(len.max(0.0) as usize).collect())),
            _ => None,
        },
        "LEFT" => match (s(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(k)) => Some(Value::String(x.chars().take(k.max(0.0) as usize).collect())),
            _ => None,
        },
        "RIGHT" => match (s(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(k)) => {
                let cs: Vec<char> = x.chars().collect();
                let k = (k.max(0.0) as usize).min(cs.len());
                Some(Value::String(cs[cs.len() - k..].iter().collect()))
            }
            _ => None,
        },
        "REPLACE" => match (s(&a(0)?), s(&a(1)?), s(&a(2)?)) {
            (Some(x), Some(from), Some(to)) if !from.is_empty() => Some(Value::String(x.replace(&from, &to))),
            (Some(x), Some(_), Some(_)) => Some(Value::String(x)),
            _ => None,
        },
        "REPLICATE" => match (s(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(k)) if k >= 0.0 && (x.len() as f64 * k) <= 10_000.0 => Some(Value::String(x.repeat(k as usize))),
            _ => None,
        },
        "REGEXMATCH" => return Err("RegexMatch is not supported by the Azure emulator.".into()),
        // Arrays.
        "ARRAY_LENGTH" => match a(0)? {
            Some(Value::Array(x)) => Some(json!(x.len())),
            _ => None,
        },
        "ARRAY_CONCAT" => {
            let mut out = vec![];
            for i in 0..args.len() {
                match a(i)? {
                    Some(Value::Array(x)) => out.extend(x),
                    _ => return Ok(None),
                }
            }
            Some(Value::Array(out))
        }
        "ARRAY_CONTAINS" => {
            want(name, args, 2, 3)?;
            let partial = truthy(&a(2)?);
            match (a(0)?, a(1)?) {
                (Some(Value::Array(arr)), Some(needle)) => Some(Value::Bool(arr.iter().any(|x| {
                    if partial {
                        match (x, &needle) {
                            (Value::Object(xm), Value::Object(nm)) => nm.iter().all(|(k, v)| xm.get(k).is_some_and(|w| equal(v, w))),
                            _ => equal(x, &needle),
                        }
                    } else {
                        equal(x, &needle)
                    }
                }))),
                _ => None,
            }
        }
        "ARRAY_CONTAINS_ANY" | "ARRAY_CONTAINS_ALL" => match a(0)? {
            Some(Value::Array(arr)) => {
                let mut needles = vec![];
                for i in 1..args.len() {
                    if let Some(v) = a(i)? {
                        needles.push(v);
                    }
                }
                let hit = |nd: &Value| arr.iter().any(|x| equal(x, nd));
                Some(Value::Bool(if name == "ARRAY_CONTAINS_ANY" { needles.iter().any(hit) } else { needles.iter().all(hit) }))
            }
            _ => None,
        },
        "ARRAY_SLICE" => match (a(0)?, n(&a(1)?)) {
            (Some(Value::Array(arr)), Some(start)) => {
                let len = arr.len() as i64;
                let mut st = start as i64;
                if st < 0 {
                    st = (len + st).max(0);
                }
                let st = st.min(len) as usize;
                let take = match n(&a(2)?) {
                    Some(l) if l >= 0.0 => l as usize,
                    Some(_) => 0,
                    None => arr.len(),
                };
                Some(Value::Array(arr.into_iter().skip(st).take(take).collect()))
            }
            _ => None,
        },
        "SETINTERSECT" | "SETUNION" => match (a(0)?, a(1)?) {
            (Some(Value::Array(x)), Some(Value::Array(y))) => {
                let mut out: Vec<Value> = vec![];
                let push = |v: &Value, out: &mut Vec<Value>| {
                    if !out.iter().any(|o| equal(o, v)) {
                        out.push(v.clone());
                    }
                };
                if name == "SETUNION" {
                    for v in x.iter().chain(y.iter()) {
                        push(v, &mut out);
                    }
                } else {
                    for v in x.iter().filter(|v| y.iter().any(|w| equal(v, w))) {
                        push(v, &mut out);
                    }
                }
                Some(Value::Array(out))
            }
            _ => None,
        },
        // Math.
        "ABS" => math1(f64::abs)?,
        "CEILING" => math1(f64::ceil)?,
        "FLOOR" => math1(f64::floor)?,
        "ROUND" => math1(|x| x.round())?,
        "TRUNC" => math1(f64::trunc)?,
        "SQRT" => math1(f64::sqrt)?,
        "SQUARE" => math1(|x| x * x)?,
        "EXP" => math1(f64::exp)?,
        "LOG10" => math1(f64::log10)?,
        "SIGN" => math1(|x| if x > 0.0 { 1.0 } else if x < 0.0 { -1.0 } else { 0.0 })?,
        "SIN" => math1(f64::sin)?,
        "COS" => math1(f64::cos)?,
        "TAN" => math1(f64::tan)?,
        "ASIN" => math1(f64::asin)?,
        "ACOS" => math1(f64::acos)?,
        "ATAN" => math1(f64::atan)?,
        "DEGREES" => math1(f64::to_degrees)?,
        "RADIANS" => math1(f64::to_radians)?,
        "PI" => num(std::f64::consts::PI),
        "LOG" => match (n(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(base)) => num(x.log(base)),
            (Some(x), None) => num(x.ln()),
            _ => None,
        },
        "POWER" => match (n(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(y)) => num(x.powf(y)),
            _ => None,
        },
        "ATN2" => match (n(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(y)) => num(y.atan2(x)),
            _ => None,
        },
        "NUMBERBIN" => match (n(&a(0)?), n(&a(1)?).or(Some(1.0))) {
            (Some(x), Some(bin)) if bin != 0.0 => num((x / bin).floor() * bin),
            _ => None,
        },
        "INTADD" | "INTSUB" | "INTMUL" | "INTDIV" | "INTMOD" => match (n(&a(0)?), n(&a(1)?)) {
            (Some(x), Some(y)) => {
                let (x, y) = (x as i64, y as i64);
                match name {
                    "INTADD" => Some(json!(x.wrapping_add(y))),
                    "INTSUB" => Some(json!(x.wrapping_sub(y))),
                    "INTMUL" => Some(json!(x.wrapping_mul(y))),
                    _ if y == 0 => None,
                    "INTDIV" => Some(json!(x / y)),
                    _ => Some(json!(x % y)),
                }
            }
            _ => None,
        },
        "RAND" => num(rand_f64()),
        // Dates.
        "GETCURRENTDATETIME" | "GETCURRENTDATETIMESTATIC" => Some(Value::String(date_fmt(chrono::Utc::now()))),
        "GETCURRENTTIMESTAMP" | "GETCURRENTTIMESTAMPSTATIC" => Some(json!(chrono::Utc::now().timestamp_millis())),
        "GETCURRENTTICKS" | "GETCURRENTTICKSSTATIC" => Some(json!(chrono::Utc::now().timestamp_micros() * 10 + 621_355_968_000_000_000)),
        "DATETIMETOTIMESTAMP" => s(&a(0)?).and_then(|x| date_parse(&x)).map(|d| json!(d.timestamp_millis())),
        "DATETIMETOTICKS" => s(&a(0)?).and_then(|x| date_parse(&x)).map(|d| json!(d.timestamp_micros() * 10 + 621_355_968_000_000_000)),
        "TIMESTAMPTODATETIME" => n(&a(0)?).and_then(|ms| chrono::DateTime::from_timestamp_millis(ms as i64)).map(|d| Value::String(date_fmt(d))),
        "TICKSTODATETIME" => n(&a(0)?).and_then(|t| chrono::DateTime::from_timestamp_micros(((t as i64) - 621_355_968_000_000_000) / 10)).map(|d| Value::String(date_fmt(d))),
        "DATETIMEADD" => match (s(&a(0)?), n(&a(1)?), s(&a(2)?)) {
            (Some(part), Some(k), Some(dt)) => {
                let d = date_parse(&dt);
                match (d, part.to_ascii_lowercase().as_str()) {
                    (Some(d), "year" | "yyyy" | "yy") => d.checked_add_months(chrono::Months::new(0)).and_then(|d| add_months(d, (k as i32) * 12)),
                    (Some(d), "month" | "mm" | "m") => add_months(d, k as i32),
                    (Some(d), p) => date_part_secs(p).and_then(|secs| d.checked_add_signed(chrono::Duration::nanoseconds((k * secs * 1e9) as i64))),
                    _ => None,
                }
                .map(|d| Value::String(date_fmt(d)))
            }
            _ => None,
        },
        "DATETIMEDIFF" => match (s(&a(0)?), s(&a(1)?).and_then(|x| date_parse(&x)), s(&a(2)?).and_then(|x| date_parse(&x))) {
            (Some(part), Some(start), Some(end)) => match part.to_ascii_lowercase().as_str() {
                "year" | "yyyy" | "yy" => Some(json!(end.format("%Y").to_string().parse::<i64>().unwrap_or(0) - start.format("%Y").to_string().parse::<i64>().unwrap_or(0))),
                "month" | "mm" | "m" => {
                    let months = |d: &chrono::DateTime<chrono::Utc>| d.format("%Y").to_string().parse::<i64>().unwrap_or(0) * 12 + d.format("%m").to_string().parse::<i64>().unwrap_or(0);
                    Some(json!(months(&end) - months(&start)))
                }
                p => date_part_secs(p).map(|secs| json!(((end - start).num_nanoseconds().unwrap_or(0) as f64 / 1e9 / secs) as i64)),
            },
            _ => None,
        },
        "DATETIMEPART" => match (s(&a(0)?), s(&a(1)?).and_then(|x| date_parse(&x))) {
            (Some(part), Some(d)) => {
                let f = |fmt: &str| d.format(fmt).to_string().parse::<i64>().ok();
                match part.to_ascii_lowercase().as_str() {
                    "year" | "yyyy" | "yy" => f("%Y"),
                    "month" | "mm" | "m" => f("%m"),
                    "day" | "dd" | "d" => f("%d"),
                    "hour" | "hh" => f("%H"),
                    "minute" | "mi" | "n" => f("%M"),
                    "second" | "ss" | "s" => f("%S"),
                    "millisecond" | "ms" => f("%3f"),
                    "microsecond" | "mcs" => f("%6f"),
                    "nanosecond" | "ns" => f("%9f"),
                    _ => None,
                }
                .map(|x| json!(x))
            }
            _ => None,
        },
        "DATETIMEFROMPARTS" => {
            let mut p = vec![];
            for i in 0..args.len() {
                p.push(n(&a(i)?).unwrap_or(0.0) as u32);
            }
            if p.len() < 3 {
                return Ok(None);
            }
            use chrono::TimeZone;
            chrono::Utc
                .with_ymd_and_hms(p[0] as i32, p[1], p[2], *p.get(3).unwrap_or(&0), *p.get(4).unwrap_or(&0), *p.get(5).unwrap_or(&0))
                .single()
                .map(|d| d + chrono::Duration::nanoseconds(*p.get(6).unwrap_or(&0) as i64 * 100))
                .map(|d| Value::String(date_fmt(d)))
        }
        "DATETIMEBIN" => return Err("DateTimeBin is not supported by the Azure emulator.".into()),
        // Vectors.
        "VECTORDISTANCE" => {
            want(name, args, 2, 4)?;
            let vec_of = |v: V| -> Option<Vec<f64>> { v.and_then(|v| v.as_array().map(|a| a.iter().filter_map(Value::as_f64).collect())) };
            let (Some(x), Some(y)) = (vec_of(a(0)?), vec_of(a(1)?)) else { return Ok(None) };
            if x.len() != y.len() || x.is_empty() {
                return Ok(None);
            }
            let func = a(3)?.and_then(|o| o.get("distanceFunction").and_then(Value::as_str).map(str::to_ascii_lowercase)).unwrap_or_else(|| "cosine".into());
            let dot: f64 = x.iter().zip(&y).map(|(p, q)| p * q).sum();
            match func.as_str() {
                "dotproduct" => num(dot),
                "euclidean" => num(x.iter().zip(&y).map(|(p, q)| (p - q).powi(2)).sum::<f64>().sqrt()),
                _ => {
                    let nx = x.iter().map(|p| p * p).sum::<f64>().sqrt();
                    let ny = y.iter().map(|q| q * q).sum::<f64>().sqrt();
                    if nx == 0.0 || ny == 0.0 {
                        None
                    } else {
                        num(dot / (nx * ny))
                    }
                }
            }
        }
        n if n.starts_with("ST_") => return Err(format!("The spatial function {n} is not supported by the Azure emulator.")),
        "FULLTEXTCONTAINS" | "FULLTEXTCONTAINSALL" | "FULLTEXTCONTAINSANY" | "FULLTEXTSCORE" | "RRF" => return Err(format!("The full-text function {name} is not supported by the Azure emulator.")),
        other => return Err(format!("'{other}' is not a recognized built-in function name.")),
    })
}

fn add_months(d: chrono::DateTime<chrono::Utc>, k: i32) -> Option<chrono::DateTime<chrono::Utc>> {
    if k >= 0 {
        d.checked_add_months(chrono::Months::new(k as u32))
    } else {
        d.checked_sub_months(chrono::Months::new((-k) as u32))
    }
}

fn rand_f64() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    (n % 1_000_000) as f64 / 1_000_000.0
}

// ---------------------------------------------------------------------------
// Execution.

/// The rows of the FROM clause and joins, as scopes.
fn rows(q: &Query, docs: Option<&mut dyn Iterator<Item = &Value>>, env: &Env<'_>, outer: &Scope) -> Result<Vec<Scope>, String> {
    let mut out: Vec<Scope> = vec![];
    match &q.from {
        None => out.push(outer.clone()),
        Some(f) => {
            let mut bases: Vec<Value> = vec![];
            match (&f.source, docs) {
                (Source::Root, Some(docs)) => bases.extend(docs.cloned()),
                (Source::Root, None) => {
                    // A subquery's `FROM x` names an alias of the outer query.
                    return Err("A subquery must iterate over a path of the outer query.".into());
                }
                (Source::Sub(sub), docs) => {
                    let inner = match docs {
                        Some(d) => execute_in(sub, Some(d), env, outer)?,
                        None => execute_in(sub, None, env, outer)?,
                    };
                    bases.extend(inner);
                }
                (Source::Path(p), Some(docs)) => {
                    // `FROM c.children ch`: the path starts at the container.
                    let root_alias = path_root(p);
                    for d in docs {
                        let mut scope = outer.clone();
                        scope.push((root_alias.clone(), d.clone()));
                        let c = Ctx { env, scope: &scope, group: None };
                        if let Some(v) = eval(p, &c)? {
                            bases.push(v);
                        }
                    }
                }
                (Source::Path(p), None) => {
                    let c = Ctx { env, scope: outer, group: None };
                    if let Some(v) = eval(p, &c)? {
                        bases.push(v);
                    }
                }
            }
            for b in bases {
                if f.iterate {
                    if let Value::Array(items) = b {
                        for it in items {
                            let mut s = outer.clone();
                            s.push((f.alias.clone(), it));
                            out.push(s);
                        }
                    }
                } else {
                    let mut s = outer.clone();
                    s.push((f.alias.clone(), b));
                    out.push(s);
                }
            }
        }
    }
    for j in &q.joins {
        let mut next = vec![];
        for row in out {
            let vals: Vec<Value> = match &j.source {
                Source::Sub(sub) => execute_in(sub, None, env, &row)?,
                Source::Path(p) => {
                    let c = Ctx { env, scope: &row, group: None };
                    eval(p, &c)?.into_iter().collect()
                }
                Source::Root => return Err("JOIN must name a path.".into()),
            };
            for v in vals {
                let items = match (j.iterate, v) {
                    (true, Value::Array(a)) => a,
                    (true, _) => vec![],
                    (false, Value::Array(a)) if !matches!(j.source, Source::Sub(_)) => a,
                    (false, v) => vec![v],
                };
                for it in items {
                    let mut s = row.clone();
                    s.push((j.alias.clone(), it));
                    next.push(s);
                }
            }
        }
        out = next;
    }
    Ok(out)
}

fn path_root(e: &Expr) -> String {
    match e {
        Expr::Ident(n) => n.clone(),
        Expr::Prop(b, _) | Expr::Index(b, _) => path_root(b),
        _ => "root".into(),
    }
}

fn count_arg(e: &Option<Expr>, env: &Env<'_>, what: &str) -> Result<Option<usize>, String> {
    let Some(e) = e else { return Ok(None) };
    let scope = vec![];
    let c = Ctx { env, scope: &scope, group: None };
    match eval(e, &c)? {
        Some(Value::Number(n)) if n.as_f64().is_some_and(|f| f >= 0.0 && f.fract() == 0.0) => Ok(Some(n.as_f64().unwrap_or(0.0) as usize)),
        _ => Err(format!("The {what} value must be a non-negative integer.")),
    }
}

fn project(q: &Query, c: &Ctx<'_, '_>) -> Result<V, String> {
    Ok(match &q.select {
        Select::Star => {
            let aliases: Vec<&(String, Value)> = c.scope.iter().collect();
            if q.joins.is_empty() {
                aliases.last().map(|(_, v)| v.clone())
            } else {
                return Err("'SELECT *' is only valid with a single input set.".into());
            }
        }
        Select::Value(e) => eval(e, c)?,
        Select::Items(items) => {
            let mut m = Map::new();
            let mut unnamed = 0;
            for (e, alias) in items {
                let key = match (alias, e) {
                    (Some(a), _) => a.clone(),
                    (None, Expr::Prop(_, n)) => n.clone(),
                    (None, Expr::Ident(n)) => n.clone(),
                    (None, Expr::Index(_, i)) if matches!(**i, Expr::Lit(Value::String(_))) => match &**i {
                        Expr::Lit(Value::String(s)) => s.clone(),
                        _ => unreachable!(),
                    },
                    _ => {
                        unnamed += 1;
                        format!("${unnamed}")
                    }
                };
                if let Some(v) = eval(e, c)? {
                    m.insert(key, v);
                }
            }
            Some(Value::Object(m))
        }
    })
}

fn execute_in(q: &Query, docs: Option<&mut dyn Iterator<Item = &Value>>, env: &Env<'_>, outer: &Scope) -> Result<Vec<Value>, String> {
    let mut rs = rows(q, docs, env, outer)?;
    if let Some(f) = &q.filter {
        let mut kept = vec![];
        for r in rs {
            let c = Ctx { env, scope: &r, group: None };
            if truthy(&eval(f, &c)?) {
                kept.push(r);
            }
        }
        rs = kept;
    }
    let grouped = !q.group_by.is_empty() || q.has_aggregates();
    // Each output: (sort keys, value).
    let mut out: Vec<(Vec<V>, V)> = vec![];
    if grouped {
        let mut groups: Vec<(String, Vec<Scope>)> = vec![];
        let mut index: HashMap<String, usize> = HashMap::new();
        for r in rs {
            let c = Ctx { env, scope: &r, group: None };
            let mut key = String::new();
            for g in &q.group_by {
                key.push_str(&canonical(&eval(g, &c)?));
                key.push('\u{1}');
            }
            match index.get(&key) {
                Some(&i) => groups[i].1.push(r),
                None => {
                    index.insert(key.clone(), groups.len());
                    groups.push((key, vec![r]));
                }
            }
        }
        if groups.is_empty() && q.group_by.is_empty() {
            groups.push((String::new(), vec![]));
        }
        for (_, rows) in &groups {
            let first = rows.first().cloned().unwrap_or_else(|| outer.clone());
            let c = Ctx { env, scope: &first, group: Some(rows) };
            let v = project(q, &c)?;
            let mut keys = vec![];
            for (e, _) in &q.order_by {
                keys.push(eval(e, &c)?);
            }
            out.push((keys, v));
        }
    } else {
        for r in &rs {
            let c = Ctx { env, scope: r, group: None };
            let v = project(q, &c)?;
            let mut keys = vec![];
            for (e, _) in &q.order_by {
                keys.push(eval(e, &c)?);
            }
            out.push((keys, v));
        }
    }
    if !q.order_by.is_empty() {
        out.sort_by(|a, b| {
            for (i, (_, desc)) in q.order_by.iter().enumerate() {
                let o = order(&a.0[i], &b.0[i]);
                if o != Ordering::Equal {
                    return if *desc { o.reverse() } else { o };
                }
            }
            Ordering::Equal
        });
    }
    let mut values: Vec<Value> = out.into_iter().filter_map(|(_, v)| v).collect();
    if q.distinct {
        let mut seen = std::collections::HashSet::new();
        values.retain(|v| seen.insert(canonical(&Some(v.clone()))));
    }
    let offset = count_arg(&q.offset, env, "OFFSET")?.unwrap_or(0);
    let limit = count_arg(&q.limit, env, "LIMIT")?;
    let top = count_arg(&q.top, env, "TOP")?;
    let mut values: Vec<Value> = values.into_iter().skip(offset).collect();
    if let Some(l) = limit {
        values.truncate(l);
    }
    if let Some(t) = top {
        values.truncate(t);
    }
    Ok(values)
}

/// Run a query over documents.
pub fn execute<'d>(q: &Query, docs: impl Iterator<Item = &'d Value>, params: &HashMap<String, Value>) -> Result<Vec<Value>, String> {
    let env = Env { params };
    let mut docs = docs;
    execute_in(q, Some(&mut docs as &mut dyn Iterator<Item = &Value>), &env, &vec![])
}

/// Parameters from `[{"name": "@x", "value": ...}]`.
pub fn params(v: &Value) -> HashMap<String, Value> {
    v.as_array()
        .map(|a| a.iter().filter_map(|p| Some((p.get("name")?.as_str()?.to_string(), p.get("value").cloned().unwrap_or(Value::Null)))).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docs() -> Vec<Value> {
        vec![
            json!({"id": "1", "name": "Ann", "age": 30, "city": "Paris", "tags": ["a", "b"], "kids": [{"n": "x", "g": 1}, {"n": "y", "g": 3}]}),
            json!({"id": "2", "name": "bob", "age": 25, "city": "Rome", "tags": ["b"], "kids": []}),
            json!({"id": "3", "name": "Cid", "age": 41, "city": "Paris", "tags": [], "nick": null}),
        ]
    }

    fn q(s: &str) -> Vec<Value> {
        q_with(s, &HashMap::new())
    }

    fn q_with(s: &str, p: &HashMap<String, Value>) -> Vec<Value> {
        let parsed = parse(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        execute(&parsed, docs().iter(), p).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn basics() {
        assert_eq!(q("SELECT * FROM c").len(), 3);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.age > 26 ORDER BY c.age DESC"), vec![json!("3"), json!("1")]);
        assert_eq!(q("SELECT c.name, c.age + 1 AS next FROM Families c WHERE c.id = '2'"), vec![json!({"name": "bob", "next": 26})]);
        assert_eq!(q("SELECT VALUE COUNT(1) FROM c"), vec![json!(3)]);
        assert_eq!(q("SELECT COUNT(1) FROM c WHERE c.city = 'Nowhere'"), vec![json!({"$1": 0})]);
        assert_eq!(q("SELECT VALUE MAX(c.age) FROM c"), vec![json!(41)]);
        assert_eq!(q("SELECT VALUE AVG(c.age) FROM c WHERE c.city = 'Paris'"), vec![json!(35.5)]);
        assert_eq!(q("SELECT c.city, COUNT(1) AS n FROM c GROUP BY c.city").len(), 2);
        assert_eq!(q("SELECT DISTINCT VALUE c.city FROM c").len(), 2);
        assert_eq!(q("SELECT TOP 1 c.id FROM c ORDER BY c.name"), vec![json!({"id": "1"})]);
        assert_eq!(q("SELECT VALUE c.id FROM c ORDER BY c.id OFFSET 1 LIMIT 1"), vec![json!("2")]);
        assert_eq!(q("SELECT VALUE k.n FROM c JOIN k IN c.kids WHERE k.g > 1"), vec![json!("y")]);
        assert_eq!(q("SELECT VALUE t FROM t IN c.tags").len(), 3);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE ARRAY_CONTAINS(c.tags, 'a')"), vec![json!("1")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE IS_DEFINED(c.nick)"), vec![json!("3")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.nick = null"), vec![json!("3")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.name LIKE 'A%'"), vec![json!("1")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE CONTAINS(c.name, 'B', true)"), vec![json!("2")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.age BETWEEN 26 AND 40"), vec![json!("1")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.id IN ('1', '3') AND NOT (c.age < 35)"), vec![json!("3")]);
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE EXISTS(SELECT VALUE k FROM k IN c.kids WHERE k.g = 3)"), vec![json!("1")]);
        assert_eq!(q("SELECT c.id, ARRAY(SELECT VALUE k.n FROM k IN c.kids) AS names FROM c WHERE c.id = '1'"), vec![json!({"id": "1", "names": ["x", "y"]})]);
        assert_eq!(q("SELECT VALUE {\"n\": c.name, \"x\": c.missing} FROM c WHERE c.id = '2'"), vec![json!({"n": "bob"})]);
        assert_eq!(q("SELECT VALUE c[\"name\"] FROM c WHERE c.age = 30"), vec![json!("Ann")]);
        assert_eq!(q("SELECT VALUE c.age > 26 ? 'old' : 'young' FROM c WHERE c.id = '2'"), vec![json!("young")]);
        assert_eq!(q("SELECT VALUE c.missing ?? 'dflt' FROM c WHERE c.id = '2'"), vec![json!("dflt")]);
        assert_eq!(q("SELECT VALUE UPPER(c.name) || '!' FROM c WHERE c.id = '2'"), vec![json!("BOB!")]);
        // Mixed-type comparisons are undefined.
        assert_eq!(q("SELECT VALUE c.id FROM c WHERE c.age = '30'"), Vec::<Value>::new());
        let mut p = HashMap::new();
        p.insert("@city".to_string(), json!("Rome"));
        assert_eq!(q_with("SELECT VALUE c.id FROM c WHERE c.city = @city", &p), vec![json!("2")]);
        assert_eq!(q("SELECT VALUE COUNT(1) FROM root r WHERE r.resource = 'x'"), vec![json!(0)]);
        assert_eq!(q("SELECT * FROM (SELECT VALUE c.age FROM c) a WHERE a > 26").len(), 2);
        assert!(parse("SELECT FROM c").is_err());
        assert!(parse("SELECT * FROM c WHERE").is_err());
    }

    /// Debug builds use far larger stack frames than release ones: run deep
    /// inputs on a thread with room to spare, as the emulator's own workers have.
    fn with_big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    #[test]
    fn deep_queries_are_refused_not_a_stack_overflow() {
        with_big_stack(|| {
            let deep = |open: &str, close: &str, n: usize| format!("SELECT * FROM c WHERE {}1{}", open.repeat(n), close.repeat(n));
            for q in [deep("(", ")", 50_000), deep("NOT ", "", 50_000), deep("- ", "", 50_000), deep("(SELECT VALUE ", ")", 20_000)] {
                let err = parse(&q).unwrap_err();
                assert!(err.contains("too complex"), "{err}");
            }
            let chain = format!("SELECT * FROM c WHERE {}", vec!["c.a = 1"; 50_000].join(" OR "));
            assert!(parse(&chain).unwrap_err().contains("too complex"));
            let props = format!("SELECT * FROM c WHERE c{} = 1", ".a".repeat(50_000));
            assert!(parse(&props).unwrap_err().contains("too complex"));
        });
    }

    #[test]
    fn queries_near_the_limit_still_run() {
        with_big_stack(|| {
            let chain = format!("SELECT * FROM c WHERE {}", vec!["c.a = 1"; 500].join(" OR "));
            let q = parse(&chain).unwrap();
            let docs = [serde_json::json!({"a": 1}), serde_json::json!({"a": 2})];
            assert_eq!(execute(&q, docs.iter(), &HashMap::new()).unwrap().len(), 1);
            let nested = format!("SELECT * FROM c WHERE {}c.a = 1{}", "(".repeat(150), ")".repeat(150));
            let q = parse(&nested).unwrap();
            assert_eq!(execute(&q, docs.iter(), &HashMap::new()).unwrap().len(), 1);
        });
    }

}
