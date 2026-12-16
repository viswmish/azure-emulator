// SPDX-License-Identifier: CC0-1.0

//! The OData `$filter` subset Table storage accepts: comparisons (`eq`, `ne`,
//! `gt`, `ge`, `lt`, `le`), `and`, `or`, `not`, parentheses, and typed literals
//! (`'string'`, `42`, `42L`, `1.5`, `true`, `datetime'…'`, `guid'…'`, `X'…'` /
//! `binary'…'`).

use chrono::{DateTime, Utc};
use std::cmp::Ordering;

/// A typed value, from a literal or an entity property.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Int(i64),
    Double(f64),
    Bool(bool),
    DateTime(DateTime<Utc>),
    Guid(String),
    Binary(Vec<u8>),
    Null,
}

impl Val {
    fn cmp(&self, other: &Val) -> Option<Ordering> {
        match (self, other) {
            (Val::Str(a), Val::Str(b)) => Some(a.cmp(b)),
            (Val::Int(a), Val::Int(b)) => Some(a.cmp(b)),
            (Val::Int(a), Val::Double(b)) => (*a as f64).partial_cmp(b),
            (Val::Double(a), Val::Int(b)) => a.partial_cmp(&(*b as f64)),
            (Val::Double(a), Val::Double(b)) => a.partial_cmp(b),
            (Val::Bool(a), Val::Bool(b)) => Some(a.cmp(b)),
            (Val::DateTime(a), Val::DateTime(b)) => Some(a.cmp(b)),
            (Val::Guid(a), Val::Guid(b)) => Some(a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase())),
            (Val::Binary(a), Val::Binary(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Cmp(Box<Operand>, CmpOp, Box<Operand>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// A bare boolean property or literal.
    Value(Box<Operand>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Prop(String),
    Lit(Val),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Lit(Val),
    LParen,
    RParen,
}

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    let quoted = |i: &mut usize| -> Result<String, String> {
        // chars[*i] == '\''
        let mut v = String::new();
        *i += 1;
        loop {
            match chars.get(*i) {
                None => return Err("unterminated string literal".into()),
                Some('\'') if chars.get(*i + 1) == Some(&'\'') => {
                    v.push('\'');
                    *i += 2;
                }
                Some('\'') => {
                    *i += 1;
                    return Ok(v);
                }
                Some(c) => {
                    v.push(*c);
                    *i += 1;
                }
            }
        }
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' {
            out.push(Tok::LParen);
            i += 1;
        } else if c == ')' {
            out.push(Tok::RParen);
            i += 1;
        } else if c == '\'' {
            out.push(Tok::Lit(Val::Str(quoted(&mut i)?)));
        } else if c.is_ascii_digit() || (c == '-' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '+' || (chars[i] == '-' && matches!(chars[i - 1], 'e' | 'E'))) {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let val = if let Some(n) = text.strip_suffix('L').or_else(|| text.strip_suffix('l')) {
                Val::Int(n.parse().map_err(|_| format!("bad Int64 literal {text}"))?)
            } else if text.contains('.') || text.contains('e') || text.contains('E') {
                Val::Double(text.trim_end_matches(['d', 'D']).parse().map_err(|_| format!("bad Double literal {text}"))?)
            } else {
                Val::Int(text.parse().map_err(|_| format!("bad Int32 literal {text}"))?)
            };
            out.push(Tok::Lit(val));
        } else if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if chars.get(i) == Some(&'\'') {
                let raw = quoted(&mut i)?;
                let val = match word.to_ascii_lowercase().as_str() {
                    "datetime" => Val::DateTime(emulator_server::util::parse_iso8601(&raw).ok_or_else(|| format!("bad datetime literal {raw}"))?),
                    "guid" => Val::Guid(raw),
                    "x" | "binary" => Val::Binary(hex(&raw).ok_or_else(|| format!("bad binary literal {raw}"))?),
                    _ => return Err(format!("unknown literal prefix {word}")),
                };
                out.push(Tok::Lit(val));
            } else {
                match word.as_str() {
                    "true" => out.push(Tok::Lit(Val::Bool(true))),
                    "false" => out.push(Tok::Lit(Val::Bool(false))),
                    "null" => out.push(Tok::Lit(Val::Null)),
                    _ => out.push(Tok::Ident(word)),
                }
            }
        } else {
            return Err(format!("unexpected character '{c}'"));
        }
    }
    Ok(out)
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Nesting depth, counting each operator of an `and`/`or` chain.
    depth: usize,
}

/// The deepest filter accepted: deeper ones would overflow the stack when parsed,
/// evaluated or dropped, aborting the emulator.
pub const MAX_FILTER_DEPTH: usize = 512;

impl Parser {
    fn bump(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_FILTER_DEPTH {
            return Err(format!("the filter nests more than {MAX_FILTER_DEPTH} levels deep"));
        }
        Ok(())
    }

    fn peek_word(&self) -> Option<String> {
        match self.toks.get(self.pos) {
            Some(Tok::Ident(w)) => Some(w.to_ascii_lowercase()),
            _ => None,
        }
    }

    fn or(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut left = self.and()?;
        while self.peek_word().as_deref() == Some("or") {
            self.pos += 1;
            self.bump()?;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        self.depth = depth_at_entry;
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let depth_at_entry = self.depth;
        let mut left = self.unary()?;
        while self.peek_word().as_deref() == Some("and") {
            self.pos += 1;
            self.bump()?;
            left = Expr::And(Box::new(left), Box::new(self.unary()?));
        }
        self.depth = depth_at_entry;
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.unary_inner();
        self.depth -= 1;
        out
    }

    fn unary_inner(&mut self) -> Result<Expr, String> {
        if self.peek_word().as_deref() == Some("not") {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Expr, String> {
        self.bump()?;
        let out = self.comparison_inner();
        self.depth -= 1;
        out
    }

    fn comparison_inner(&mut self) -> Result<Expr, String> {
        if self.toks.get(self.pos) == Some(&Tok::LParen) {
            self.pos += 1;
            let e = self.or()?;
            if self.toks.get(self.pos) != Some(&Tok::RParen) {
                return Err("expected ')'".into());
            }
            self.pos += 1;
            return Ok(e);
        }
        let left = self.operand()?;
        let op = match self.peek_word().as_deref() {
            Some("eq") => CmpOp::Eq,
            Some("ne") => CmpOp::Ne,
            Some("gt") => CmpOp::Gt,
            Some("ge") => CmpOp::Ge,
            Some("lt") => CmpOp::Lt,
            Some("le") => CmpOp::Le,
            _ => return Ok(Expr::Value(Box::new(left))),
        };
        self.pos += 1;
        let right = self.operand()?;
        Ok(Expr::Cmp(Box::new(left), op, Box::new(right)))
    }

    fn operand(&mut self) -> Result<Operand, String> {
        match self.toks.get(self.pos).cloned() {
            Some(Tok::Ident(w)) if !matches!(w.to_ascii_lowercase().as_str(), "and" | "or" | "not" | "eq" | "ne" | "gt" | "ge" | "lt" | "le") => {
                self.pos += 1;
                Ok(Operand::Prop(w))
            }
            Some(Tok::Lit(v)) => {
                self.pos += 1;
                Ok(Operand::Lit(v))
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }
}

pub fn parse(s: &str) -> Result<Expr, String> {
    let toks = tokenize(s)?;
    if toks.is_empty() {
        return Err("empty filter".into());
    }
    let mut p = Parser { toks, pos: 0, depth: 0 };
    let e = p.or()?;
    if p.pos != p.toks.len() {
        return Err("unexpected trailing tokens".into());
    }
    Ok(e)
}

/// Evaluate against an entity, given a property lookup.
pub fn eval(e: &Expr, get: &dyn Fn(&str) -> Val) -> bool {
    let operand = |o: &Operand| match o {
        Operand::Prop(p) => get(p),
        Operand::Lit(v) => v.clone(),
    };
    match e {
        Expr::And(a, b) => eval(a, get) && eval(b, get),
        Expr::Or(a, b) => eval(a, get) || eval(b, get),
        Expr::Not(a) => !eval(a, get),
        Expr::Value(o) => operand(o) == Val::Bool(true),
        Expr::Cmp(l, op, r) => {
            let (l, r) = (operand(l), operand(r));
            if l == Val::Null || r == Val::Null {
                return match op {
                    CmpOp::Eq => l == r,
                    CmpOp::Ne => l != r,
                    _ => false,
                };
            }
            match l.cmp(&r) {
                None => *op == CmpOp::Ne && false,
                Some(o) => match op {
                    CmpOp::Eq => o == Ordering::Equal,
                    CmpOp::Ne => o != Ordering::Equal,
                    CmpOp::Gt => o == Ordering::Greater,
                    CmpOp::Ge => o != Ordering::Less,
                    CmpOp::Lt => o == Ordering::Less,
                    CmpOp::Le => o != Ordering::Greater,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn props(name: &str) -> Val {
        match name {
            "PartitionKey" => Val::Str("p1".into()),
            "Age" => Val::Int(30),
            "Big" => Val::Int(1 << 40),
            "Score" => Val::Double(2.5),
            "Active" => Val::Bool(true),
            "When" => Val::DateTime(emulator_server::util::parse_iso8601("2024-01-02T00:00:00Z").unwrap()),
            _ => Val::Null,
        }
    }

    fn t(f: &str) -> bool {
        eval(&parse(f).unwrap(), &props)
    }

    #[test]
    fn filters() {
        assert!(t("PartitionKey eq 'p1'"));
        assert!(t("PartitionKey eq 'p1' and Age ge 18"));
        assert!(!t("PartitionKey eq 'p2' or Age lt 18"));
        assert!(t("not (Age lt 18)"));
        assert!(t("Big gt 1000L"));
        assert!(t("Score gt 2.0 and Active"));
        assert!(t("Active eq true"));
        assert!(t("When lt datetime'2025-01-01T00:00:00Z'"));
        assert!(!t("Missing eq 'x'"));
        assert!(t("(PartitionKey eq 'p1') and ((Age gt 1))"));
        assert!(parse("Age eq").is_err());
        assert!(t("PartitionKey eq 'p''1'") == false);
    }

    /// Debug builds use far larger stack frames than release ones: run deep
    /// inputs on a thread with room to spare, as the emulator's own workers have.
    fn with_big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
    }

    #[test]
    fn deep_filters_are_refused_not_a_stack_overflow() {
        with_big_stack(|| {
            let nested = format!("{}a eq 1{}", "(".repeat(50_000), ")".repeat(50_000));
            assert!(parse(&nested).unwrap_err().contains("levels deep"));
            let nots = format!("{}a eq 1", "not ".repeat(50_000));
            assert!(parse(&nots).unwrap_err().contains("levels deep"));
            let chain = vec!["a eq 1"; 50_000].join(" or ");
            assert!(parse(&chain).unwrap_err().contains("levels deep"));
            let ok = vec!["a eq 1"; 400].join(" or ");
            let e = parse(&ok).unwrap();
            assert!(eval(&e, &|_| Val::Int(1)));
        });
    }

}
