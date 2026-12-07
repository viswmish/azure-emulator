// SPDX-License-Identifier: CC0-1.0

//! Azure App Configuration.
//!
//! * Key-values addressed by key and label, with content types, tags, ETags and
//!   conditional requests (`If-Match`, `If-None-Match`).
//! * Listing with the service's key, label and tag filters (`*` suffixes, comma
//!   lists, `\` escapes, `%00` for no label), `$select`, and paging (`After`,
//!   `@nextLink`, `Link`).
//! * Locks, the revision history, and point-in-time reads (`Accept-Datetime`).
//! * Snapshots (`key` and `key_label` composition, archive and recover) with the
//!   long-running-operation flow the SDKs poll.
//! * `/keys` and `/labels`, `Sync-Token` headers.
//! * HMAC-SHA256 access keys (read-only keys cannot write) and Entra ID tokens.
//!
//! Feature flags and Key Vault references are key-values with special content
//! types and need nothing more here.

pub mod rp;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use emulator_server::auth::{AuthFailure, AuthRequirement, Identity};
use emulator_server::util::{b64, b64_decode, iso8601, parse_iso8601, parse_rfc1123, percent_decode, percent_encode, rfc1123};
use emulator_server::{set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

const PAGE: usize = 100;
const MAX_FILTERS: usize = 5;
/// Default snapshot retention once archived: 30 days.
const DEFAULT_RETENTION: i64 = 2_592_000;

type Id = (String, Option<String>);

#[derive(Debug, Clone, PartialEq)]
pub struct KeyValue {
    pub key: String,
    pub label: Option<String>,
    pub value: Option<String>,
    pub content_type: Option<String>,
    pub tags: Map<String, Value>,
    pub locked: bool,
    pub etag: String,
    pub last_modified: DateTime<Utc>,
    pub description: Option<String>,
}

impl KeyValue {
    fn id(&self) -> Id {
        (self.key.clone(), self.label.clone())
    }

    pub fn to_json(&self) -> Value {
        let mut o = json!({
            "etag": self.etag,
            "key": self.key,
            "label": self.label,
            "content_type": self.content_type,
            "value": self.value,
            "tags": self.tags,
            "locked": self.locked,
            "last_modified": iso8601(self.last_modified),
        });
        if let Some(d) = &self.description {
            o["description"] = json!(d);
        }
        o
    }
}

/// One change, for revisions and point-in-time reads.
#[derive(Debug, Clone)]
struct Change {
    at: DateTime<Utc>,
    kv: KeyValue,
    deleted: bool,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub name: String,
    pub status: String,
    pub filters: Value,
    pub composition_type: String,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub retention_period: i64,
    pub tags: Map<String, Value>,
    pub etag: String,
    pub items: Vec<KeyValue>,
}

impl Snapshot {
    fn size(&self) -> usize {
        self.items.iter().map(|k| serde_json::to_vec(&k.to_json()).map(|v| v.len()).unwrap_or(0)).sum()
    }

    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "status": self.status,
            "filters": self.filters,
            "composition_type": self.composition_type,
            "created": iso8601(self.created),
            "expires": self.expires.map(iso8601),
            "retention_period": self.retention_period,
            "size": self.size(),
            "items_count": self.items.len(),
            "tags": self.tags,
            "etag": self.etag,
        })
    }
}

#[derive(Debug, Default)]
pub struct Store {
    pub kvs: BTreeMap<Id, KeyValue>,
    history: Vec<Change>,
    pub snapshots: BTreeMap<String, Snapshot>,
    seq: u64,
}

impl Store {
    fn record(&mut self, kv: &KeyValue, deleted: bool) {
        self.seq += 1;
        self.history.push(Change { at: kv.last_modified, kv: kv.clone(), deleted });
    }

    /// The key-values as they were at `t`.
    fn at(&self, t: DateTime<Utc>) -> BTreeMap<Id, KeyValue> {
        let mut out = BTreeMap::new();
        for c in self.history.iter().filter(|c| c.at <= t) {
            if c.deleted {
                out.remove(&c.kv.id());
            } else {
                out.insert(c.kv.id(), c.kv.clone());
            }
        }
        out
    }

    /// Insert or replace a key-value (also used by the ARM hook).
    pub fn put(&mut self, kv: KeyValue) -> KeyValue {
        self.record(&kv, false);
        self.kvs.insert(kv.id(), kv.clone());
        kv
    }

    pub fn delete(&mut self, key: &str, label: Option<&str>) -> Option<KeyValue> {
        let id = (key.to_string(), label.map(str::to_string));
        let mut kv = self.kvs.remove(&id)?;
        let returned = kv.clone();
        kv.last_modified = now();
        self.record(&kv, true);
        Some(returned)
    }
}

#[derive(Debug, Default)]
pub struct AppConfigState {
    pub stores: HashMap<String, Store>,
}

impl AppConfigState {
    pub fn store(&mut self, name: &str) -> &mut Store {
        self.stores.entry(name.to_ascii_lowercase()).or_default()
    }
}

/// Timestamps strictly increase, so point-in-time reads can tell changes apart.
fn now() -> DateTime<Utc> {
    use std::sync::Mutex;
    static LAST: Mutex<Option<DateTime<Utc>>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let mut t = Utc::now();
    if let Some(l) = *last {
        if t <= l {
            t = l + chrono::Duration::microseconds(1);
        }
    }
    *last = Some(t);
    t
}

pub fn new_etag() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

// ---------------------------------------------------------------------------
// Errors.

#[derive(Debug)]
pub struct Problem {
    status: StatusCode,
    kind: &'static str,
    title: String,
    name: Option<String>,
    detail: Option<String>,
}

impl Problem {
    fn new(status: StatusCode, kind: &'static str, title: impl Into<String>) -> Self {
        Problem { status, kind, title: title.into(), name: None, detail: None }
    }

    fn invalid(name: &str, detail: impl Into<String>) -> Self {
        Problem { name: Some(name.to_string()), detail: Some(detail.into()), ..Self::new(StatusCode::BAD_REQUEST, "invalid-argument", format!("Invalid request parameter '{name}'")) }
    }

    fn precondition() -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, "precondition-failed", "The precondition in the request failed.")
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not-found", "The requested resource was not found.")
    }

    fn into_response(self) -> Response {
        let mut body = json!({ "type": format!("https://azconfig.io/errors/{}", self.kind), "title": self.title, "status": self.status.as_u16() });
        if let Some(n) = self.name {
            body["name"] = json!(n);
        }
        if let Some(d) = self.detail {
            body["detail"] = json!(d);
        }
        typed(self.status, "application/problem+json; charset=utf-8", &body)
    }
}

type Res<T> = Result<T, Problem>;

fn typed(status: StatusCode, content_type: &str, v: &Value) -> Response {
    let mut r = emulator_server::json_response(status, v);
    set_header(&mut r, "content-type", content_type);
    r
}

// ---------------------------------------------------------------------------
// Filters.

/// One alternative of a key or label filter.
#[derive(Debug, Clone, PartialEq)]
enum Pattern {
    Any,
    Exact(String),
    Prefix(String),
    /// `%00`: no label.
    Null,
}

/// Parse a filter: comma-separated alternatives, `*` suffix wildcards, `\` escapes.
fn parse_filter(name: &str, raw: Option<&str>, allow_null: bool) -> Res<Vec<Pattern>> {
    let Some(raw) = raw else { return Ok(vec![Pattern::Any]) };
    if raw == "*" || raw.is_empty() && !allow_null {
        return Ok(vec![Pattern::Any]);
    }
    let mut out = vec![];
    let mut cur = String::new();
    let mut star = false;
    let mut chars = raw.chars().enumerate().peekable();
    let push = |cur: &mut String, star: &mut bool, out: &mut Vec<Pattern>| {
        let p = if allow_null && cur == "\0" && !*star {
            Pattern::Null
        } else if *star {
            if cur.is_empty() { Pattern::Any } else { Pattern::Prefix(std::mem::take(cur)) }
        } else {
            Pattern::Exact(std::mem::take(cur))
        };
        cur.clear();
        *star = false;
        out.push(p);
    };
    while let Some((i, c)) = chars.next() {
        if star && c != ',' {
            return Err(Problem::invalid(name, format!("{name}({}): Invalid character", i + 1)));
        }
        match c {
            '\\' => match chars.next() {
                Some((_, n)) => cur.push(n),
                None => return Err(Problem::invalid(name, format!("{name}({}): Invalid escape sequence", i + 1))),
            },
            '*' => star = true,
            ',' => push(&mut cur, &mut star, &mut out),
            c => cur.push(c),
        }
    }
    push(&mut cur, &mut star, &mut out);
    if out.len() > MAX_FILTERS {
        return Err(Problem::invalid(name, format!("{name}: Up to {MAX_FILTERS} comma separated values are allowed")));
    }
    Ok(out)
}

fn matches(patterns: &[Pattern], v: Option<&str>) -> bool {
    patterns.iter().any(|p| match (p, v) {
        (Pattern::Any, _) => true,
        (Pattern::Null, None) => true,
        (Pattern::Exact(e), Some(s)) => e == s,
        (Pattern::Exact(e), None) => e.is_empty(),
        (Pattern::Prefix(pre), Some(s)) => s.starts_with(pre.as_str()),
        _ => false,
    })
}

/// `tags=name=value` filters: every one must match.
fn parse_tags(raw: &[String]) -> Res<Vec<(String, Option<String>)>> {
    let raw: Vec<&String> = raw.iter().filter(|t| !t.is_empty()).collect();
    if raw.len() > MAX_FILTERS {
        return Err(Problem::invalid("tags", format!("Up to {MAX_FILTERS} tag filters are allowed")));
    }
    raw.iter()
        .map(|t| {
            let (k, v) = t.split_once('=').ok_or_else(|| Problem::invalid("tags", format!("Invalid tag filter '{t}': expected name=value")))?;
            let unescape = |s: &str| s.replace("\\=", "=").replace("\\\\", "\\");
            Ok((unescape(k), if v == "\0" { None } else { Some(unescape(v)) }))
        })
        .collect()
}

fn tags_match(filters: &[(String, Option<String>)], tags: &Map<String, Value>) -> bool {
    filters.iter().all(|(k, v)| match (tags.get(k), v) {
        (Some(Value::Null), None) => true,
        (Some(Value::String(s)), Some(want)) => s == want,
        _ => false,
    })
}

// ---------------------------------------------------------------------------
// Requests.

struct Ctx<'a> {
    engine: &'a InMemoryEngine,
    req: &'a ServiceRequest,
    store: String,
}

impl Ctx<'_> {
    fn with<R>(&self, f: impl FnOnce(&mut Store) -> Res<R>) -> Res<R> {
        let st = self.engine.state::<AppConfigState>();
        let mut st = st.lock();
        f(st.store(&self.store))
    }

    /// A query parameter, case-insensitively (the SDKs send `After` and `$Select`).
    fn q(&self, name: &str) -> Option<String> {
        self.req.query.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
    }

    fn q_all(&self, name: &str) -> Vec<String> {
        self.req.query.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
    }

    fn label(&self) -> Option<String> {
        self.q("label").filter(|l| !l.is_empty() && l != "\0")
    }

    fn select(&self) -> Option<BTreeSet<String>> {
        self.q("$select").map(|s| s.split(',').map(|f| f.trim().to_ascii_lowercase()).filter(|f| !f.is_empty()).collect())
    }

    fn body(&self) -> Res<Value> {
        let v = self.req.body_json().map_err(|e| Problem::invalid("body", format!("The request body is not valid JSON: {e}")))?;
        Ok(if v.is_null() { json!({}) } else { v })
    }

    fn read_only(&self) -> bool {
        matches!(self.req.identity, Identity::AppConfigKey { read_only: true, .. })
    }

    fn check_write(&self) -> Res<()> {
        if self.read_only() {
            return Err(Problem::new(StatusCode::FORBIDDEN, "forbidden", "The access key is read-only."));
        }
        Ok(())
    }
}

fn project(v: Value, select: &Option<BTreeSet<String>>) -> Value {
    match (select, v) {
        (Some(fields), Value::Object(m)) => Value::Object(m.into_iter().filter(|(k, _)| fields.contains(&k.to_ascii_lowercase())).collect()),
        (_, v) => v,
    }
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("W/").unwrap_or(s);
    s.trim_matches('"')
}

/// `If-Match` / `If-None-Match` against the current ETag.
fn check_preconditions(req: &ServiceRequest, current: Option<&str>, read: bool) -> Res<()> {
    if let Some(im) = req.h("if-match") {
        let ok = match current {
            None => false,
            Some(e) => im.split(',').any(|t| unquote(t) == "*" || unquote(t) == e),
        };
        if !ok {
            return Err(Problem::precondition());
        }
    }
    if let Some(inm) = req.h("if-none-match") {
        let hit = match current {
            None => false,
            Some(e) => inm.split(',').any(|t| unquote(t) == "*" || unquote(t) == e),
        };
        if hit {
            return Err(if read { Problem::new(StatusCode::NOT_MODIFIED, "not-modified", "Not modified") } else { Problem::precondition() });
        }
    }
    Ok(())
}

fn kv_response(status: StatusCode, kv: &KeyValue, select: &Option<BTreeSet<String>>) -> Response {
    let mut r = typed(status, "application/vnd.microsoft.appconfig.kv+json; charset=utf-8", &project(kv.to_json(), select));
    set_header(&mut r, "etag", format!("\"{}\"", kv.etag));
    set_header(&mut r, "last-modified", rfc1123(kv.last_modified));
    r
}

/// One page of `items` with `@nextLink` and `Link` when more remain.
fn page(ctx: &Ctx<'_>, content_type: &str, items: Vec<Value>, etag_of_page: bool) -> Res<Response> {
    let skip = match ctx.q("after") {
        Some(a) => b64_decode(&a).and_then(|b| String::from_utf8(b).ok()).and_then(|s| s.parse::<usize>().ok()).ok_or_else(|| Problem::invalid("After", "Invalid continuation token"))?,
        None => 0,
    };
    let total = items.len();
    let page: Vec<Value> = items.into_iter().skip(skip).take(PAGE).collect();
    let mut body = json!({ "items": page });
    let next = if skip + PAGE < total {
        let token = b64((skip + PAGE).to_string());
        let mut q: Vec<String> = ctx.req.query.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("after")).map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v))).collect();
        q.push(format!("After={}", percent_encode(&token)));
        let path = ctx.req.full_path.split('?').next().unwrap_or("/").to_string();
        Some(format!("{path}?{}", q.join("&")))
    } else {
        None
    };
    if let Some(n) = &next {
        body["@nextLink"] = json!(n);
    }
    // A page ETag lets clients poll lists conditionally.
    let etag = format!("{:x}", u64_hash(&serde_json::to_vec(&body["items"]).unwrap_or_default()));
    if etag_of_page {
        check_preconditions(ctx.req, Some(&etag), true)?;
        body["etag"] = json!(etag);
    }
    let mut r = typed(StatusCode::OK, content_type, &body);
    if let Some(n) = next {
        set_header(&mut r, "link", format!("<{n}>; rel=\"next\""));
    }
    if etag_of_page {
        set_header(&mut r, "etag", format!("\"{etag}\""));
    }
    Ok(r)
}

/// `Accept-Datetime`: RFC 1123 as the docs say, or ISO 8601 as some SDKs send.
fn parse_when(t: &str) -> Res<DateTime<Utc>> {
    parse_rfc1123(t)
        .or_else(|| parse_iso8601(t))
        .or_else(|| parse_iso8601(&t.replacen(' ', "T", 1)))
        .ok_or_else(|| Problem::invalid("Accept-Datetime", "Invalid date format"))
}

fn u64_hash(b: &[u8]) -> u64 {
    // FNV-1a.
    b.iter().fold(0xcbf29ce484222325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100000001b3))
}

fn valid_key(key: &str) -> Res<()> {
    if key.is_empty() || key == "." || key == ".." || key.contains('%') {
        return Err(Problem::invalid("key", format!("Invalid key name '{key}'")));
    }
    if key.len() > 10_000 {
        return Err(Problem::invalid("key", "The key is too long"));
    }
    Ok(())
}

/// The decoded key of `/kv/{key}` or `/locks/{key}` (keys may contain `/`).
fn path_key(req: &ServiceRequest, collection: &str) -> String {
    let raw = req.path.trim_start_matches('/');
    let rest = raw.split_once('/').map(|(_, r)| r).unwrap_or("");
    let _ = collection;
    percent_decode(rest)
}

fn list_kvs(ctx: &Ctx<'_>) -> Res<Response> {
    let select = ctx.select();
    let items: Vec<Value> = if let Some(snap) = ctx.q("snapshot") {
        if ctx.q("key").is_some() || ctx.q("label").is_some() {
            return Err(Problem::invalid("snapshot", "Filters cannot be combined with a snapshot"));
        }
        ctx.with(|s| {
            let sn = s.snapshots.get(&snap).ok_or_else(Problem::not_found)?;
            if sn.status == "archived" && sn.expires.is_some_and(|e| e < Utc::now()) {
                return Err(Problem::not_found());
            }
            Ok(sn.items.iter().map(|k| project(k.to_json(), &select)).collect())
        })?
    } else {
        let keys = parse_filter("key", ctx.q("key").as_deref(), false)?;
        let labels = parse_filter("label", ctx.q("label").as_deref(), true)?;
        let tags = parse_tags(&ctx.q_all("tags"))?;
        let at = match ctx.req.h("accept-datetime") {
            Some(t) => Some(parse_when(t)?),
            None => None,
        };
        ctx.with(|s| {
            let view = match at {
                Some(t) => s.at(t),
                None => s.kvs.clone(),
            };
            Ok(view.values().filter(|k| matches(&keys, Some(&k.key)) && matches(&labels, k.label.as_deref()) && tags_match(&tags, &k.tags)).map(|k| project(k.to_json(), &select)).collect())
        })?
    };
    let mut r = page(ctx, "application/vnd.microsoft.appconfig.kvset+json; charset=utf-8", items, true)?;
    if let Some(t) = ctx.req.h("accept-datetime") {
        set_header(&mut r, "memento-datetime", t);
    }
    Ok(r)
}

fn get_kv(ctx: &Ctx<'_>, key: &str) -> Res<Response> {
    let label = ctx.label();
    let select = ctx.select();
    let at = match ctx.req.h("accept-datetime") {
        Some(t) => Some(parse_when(t)?),
        None => None,
    };
    let tags = parse_tags(&ctx.q_all("tags"))?;
    let kv = ctx.with(|s| {
        let id = (key.to_string(), label.clone());
        let kv = match at {
            Some(t) => s.at(t).remove(&id),
            None => s.kvs.get(&id).cloned(),
        };
        kv.filter(|k| tags_match(&tags, &k.tags)).ok_or_else(Problem::not_found)
    })?;
    check_preconditions(ctx.req, Some(&kv.etag), true)?;
    let mut r = kv_response(StatusCode::OK, &kv, &select);
    if let Some(t) = ctx.req.h("accept-datetime") {
        set_header(&mut r, "memento-datetime", t);
    }
    Ok(r)
}

fn locked_error(key: &str) -> Problem {
    Problem {
        name: Some(key.to_string()),
        detail: Some("The key is read-only. To allow modification unlock it first.".into()),
        ..Problem::new(StatusCode::CONFLICT, "key-locked", format!("Modifying key '{key}' is not allowed"))
    }
}

fn put_kv(ctx: &Ctx<'_>, key: &str) -> Res<Response> {
    ctx.check_write()?;
    valid_key(key)?;
    let label = ctx.label();
    let body = ctx.body()?;
    let str_field = |f: &str| body.get(f).and_then(Value::as_str).map(str::to_string);
    let tags = match body.get("tags") {
        Some(Value::Object(m)) => m.clone(),
        Some(Value::Null) | None => Map::new(),
        Some(_) => return Err(Problem::invalid("tags", "Tags must be an object")),
    };
    let kv = ctx.with(|s| {
        let id = (key.to_string(), label.clone());
        let cur = s.kvs.get(&id);
        check_preconditions(ctx.req, cur.map(|k| k.etag.as_str()), false)?;
        if cur.is_some_and(|k| k.locked) {
            return Err(locked_error(key));
        }
        let kv = KeyValue {
            key: key.to_string(),
            label: label.clone(),
            value: str_field("value"),
            content_type: str_field("content_type"),
            tags,
            locked: false,
            etag: new_etag(),
            last_modified: now(),
            description: str_field("description"),
        };
        Ok(s.put(kv))
    })?;
    Ok(kv_response(StatusCode::OK, &kv, &None))
}

fn delete_kv(ctx: &Ctx<'_>, key: &str) -> Res<Response> {
    ctx.check_write()?;
    let label = ctx.label();
    let kv = ctx.with(|s| {
        let id = (key.to_string(), label.clone());
        let cur = s.kvs.get(&id);
        check_preconditions(ctx.req, cur.map(|k| k.etag.as_str()), false)?;
        if cur.is_some_and(|k| k.locked) {
            return Err(locked_error(key));
        }
        Ok(s.delete(key, label.as_deref()))
    })?;
    Ok(match kv {
        Some(kv) => kv_response(StatusCode::OK, &kv, &None),
        None => emulator_server::empty(StatusCode::NO_CONTENT),
    })
}

fn lock(ctx: &Ctx<'_>, key: &str, locked: bool) -> Res<Response> {
    ctx.check_write()?;
    let label = ctx.label();
    let kv = ctx.with(|s| {
        let id = (key.to_string(), label.clone());
        let cur = s.kvs.get(&id).cloned().ok_or_else(Problem::not_found)?;
        check_preconditions(ctx.req, Some(&cur.etag), false)?;
        let mut kv = cur;
        kv.locked = locked;
        kv.etag = new_etag();
        kv.last_modified = now();
        Ok(s.put(kv))
    })?;
    Ok(kv_response(StatusCode::OK, &kv, &None))
}

fn names(ctx: &Ctx<'_>, labels: bool) -> Res<Response> {
    let filter = parse_filter("name", ctx.q("name").as_deref(), labels)?;
    let select = ctx.select();
    let at = match ctx.req.h("accept-datetime") {
        Some(t) => Some(parse_when(t)?),
        None => None,
    };
    let items = ctx.with(|s| {
        let view = match at {
            Some(t) => s.at(t),
            None => s.kvs.clone(),
        };
        let mut seen: BTreeSet<Option<String>> = BTreeSet::new();
        for k in view.values() {
            let n = if labels { k.label.clone() } else { Some(k.key.clone()) };
            if matches(&filter, n.as_deref()) {
                seen.insert(n);
            }
        }
        Ok(seen.into_iter().map(|n| project(json!({ "name": n }), &select)).collect::<Vec<_>>())
    })?;
    let ct = if labels { "application/vnd.microsoft.appconfig.labelset+json; charset=utf-8" } else { "application/vnd.microsoft.appconfig.keyset+json; charset=utf-8" };
    page(ctx, ct, items, false)
}

fn revisions(ctx: &Ctx<'_>) -> Res<Response> {
    let keys = parse_filter("key", ctx.q("key").as_deref(), false)?;
    let labels = parse_filter("label", ctx.q("label").as_deref(), true)?;
    let tags = parse_tags(&ctx.q_all("tags"))?;
    let select = ctx.select();
    let at = match ctx.req.h("accept-datetime") {
        Some(t) => Some(parse_when(t)?),
        None => None,
    };
    let items = ctx.with(|s| {
        Ok(s.history
            .iter()
            .rev()
            .filter(|c| !c.deleted && at.is_none_or(|t| c.at <= t))
            .filter(|c| matches(&keys, Some(&c.kv.key)) && matches(&labels, c.kv.label.as_deref()) && tags_match(&tags, &c.kv.tags))
            .map(|c| project(c.kv.to_json(), &select))
            .collect::<Vec<_>>())
    })?;
    page(ctx, "application/vnd.microsoft.appconfig.kvset+json; charset=utf-8", items, false)
}

// ---------------------------------------------------------------------------
// Snapshots.

fn snapshot_response(status: StatusCode, sn: &Snapshot, select: &Option<BTreeSet<String>>) -> Response {
    let mut r = typed(status, "application/vnd.microsoft.appconfig.snapshot+json; charset=utf-8", &project(sn.to_json(), select));
    set_header(&mut r, "etag", format!("\"{}\"", sn.etag));
    r
}

fn valid_snapshot_name(name: &str) -> bool {
    (1..=256).contains(&name.len()) && !name.contains('%') && name != "." && name != ".."
}

fn create_snapshot(ctx: &Ctx<'_>, name: &str) -> Res<Response> {
    ctx.check_write()?;
    if !valid_snapshot_name(name) {
        return Err(Problem::invalid("name", format!("Invalid snapshot name '{name}'")));
    }
    let body = ctx.body()?;
    let filters = body.get("filters").and_then(Value::as_array).cloned().unwrap_or_default();
    if filters.is_empty() || filters.len() > 3 {
        return Err(Problem::invalid("filters", "A snapshot needs between one and three filters"));
    }
    let composition = body.get("composition_type").and_then(Value::as_str).unwrap_or("key").to_string();
    if composition != "key" && composition != "key_label" {
        return Err(Problem::invalid("composition_type", format!("Invalid composition type '{composition}'")));
    }
    let retention = body.get("retention_period").and_then(Value::as_i64).unwrap_or(DEFAULT_RETENTION);
    if !(3600..=7_776_000).contains(&retention) {
        return Err(Problem::invalid("retention_period", "The retention period must be between one hour and 90 days"));
    }
    let tags = body.get("tags").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut parsed = vec![];
    let mut norm_filters = vec![];
    for f in &filters {
        let key = f.get("key").and_then(Value::as_str).ok_or_else(|| Problem::invalid("filters", "Each filter needs a key"))?;
        let label = f.get("label").and_then(Value::as_str);
        let tag_list: Vec<String> = f.get("tags").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
        if composition == "key" && label.is_some_and(|l| l.contains('*') || l.contains(',')) {
            return Err(Problem::invalid("filters", "With the 'key' composition, label filters cannot use wildcards or lists"));
        }
        parsed.push((parse_filter("key", Some(key), false)?, parse_filter("label", Some(label.unwrap_or("\0")), true)?, parse_tags(&tag_list)?));
        let mut nf = json!({ "key": key, "label": label.unwrap_or("\0") });
        if !tag_list.is_empty() {
            nf["tags"] = json!(tag_list);
        }
        norm_filters.push(nf);
    }
    let sn = ctx.with(|s| {
        if s.snapshots.contains_key(name) {
            return Err(Problem { name: Some(name.to_string()), ..Problem::new(StatusCode::CONFLICT, "already-exists", format!("A snapshot named '{name}' already exists")) });
        }
        // `key`: one item per key, later filters winning; `key_label`: every match.
        let mut by_key: BTreeMap<String, KeyValue> = BTreeMap::new();
        let mut by_id: BTreeMap<Id, KeyValue> = BTreeMap::new();
        for (keys, labels, tags) in &parsed {
            for k in s.kvs.values().filter(|k| matches(keys, Some(&k.key)) && matches(labels, k.label.as_deref()) && tags_match(tags, &k.tags)) {
                by_key.insert(k.key.clone(), k.clone());
                by_id.insert(k.id(), k.clone());
            }
        }
        let items: Vec<KeyValue> = if composition == "key" { by_key.into_values().collect() } else { by_id.into_values().collect() };
        let sn = Snapshot {
            name: name.to_string(),
            status: "ready".into(),
            filters: json!(norm_filters),
            composition_type: composition.clone(),
            created: now(),
            expires: None,
            retention_period: retention,
            tags: tags.clone(),
            etag: new_etag(),
            items,
        };
        s.snapshots.insert(name.to_string(), sn.clone());
        s.seq += 1;
        Ok(sn)
    })?;
    let mut r = snapshot_response(StatusCode::CREATED, &sn, &None);
    let api = ctx.q("api-version").unwrap_or_else(|| "2023-10-01".into());
    set_header(&mut r, "operation-location", format!("{}/operations?snapshot={}&api-version={api}", ctx.req.base_url.trim_end_matches('/'), percent_encode(name)));
    Ok(r)
}

fn update_snapshot(ctx: &Ctx<'_>, name: &str) -> Res<Response> {
    ctx.check_write()?;
    let body = ctx.body()?;
    let status = body.get("status").and_then(Value::as_str).ok_or_else(|| Problem::invalid("status", "The status is required"))?.to_string();
    let sn = ctx.with(|s| {
        let sn = s.snapshots.get_mut(name).ok_or_else(Problem::not_found)?;
        check_preconditions(ctx.req, Some(&sn.etag), false)?;
        match status.as_str() {
            "archived" if sn.status == "ready" => {
                sn.status = "archived".into();
                sn.expires = Some(Utc::now() + chrono::Duration::seconds(sn.retention_period));
            }
            "ready" if sn.status == "archived" => {
                sn.status = "ready".into();
                sn.expires = None;
            }
            "archived" | "ready" => {}
            other => return Err(Problem::invalid("status", format!("Invalid status '{other}'"))),
        }
        sn.etag = new_etag();
        Ok(sn.clone())
    })?;
    Ok(snapshot_response(StatusCode::OK, &sn, &None))
}

fn list_snapshots(ctx: &Ctx<'_>) -> Res<Response> {
    let names = parse_filter("name", ctx.q("name").as_deref(), false)?;
    let statuses: Option<Vec<String>> = ctx.q("status").map(|s| s.split(',').map(|x| x.trim().to_ascii_lowercase()).collect());
    let select = ctx.select();
    let items = ctx.with(|s| {
        Ok(s.snapshots
            .values()
            .filter(|sn| matches(&names, Some(&sn.name)) && statuses.as_ref().is_none_or(|st| st.contains(&sn.status)))
            .map(|sn| project(sn.to_json(), &select))
            .collect::<Vec<_>>())
    })?;
    page(ctx, "application/vnd.microsoft.appconfig.snapshotset+json; charset=utf-8", items, false)
}

// ---------------------------------------------------------------------------

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        rp::register(&engine);
        Service { engine }
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "appconfig"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::AppConfig]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    fn auth_failure(&self, _req: &ServiceRequest, failure: &AuthFailure) -> Response {
        let mut r = Problem::new(StatusCode::UNAUTHORIZED, "unauthorized", failure.message.clone()).into_response();
        set_header(&mut r, "www-authenticate", "HMAC-SHA256, Bearer");
        r
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let ctx = Ctx { engine: &self.engine, req: &req, store: req.resource() };
        let mut r = dispatch(&ctx).unwrap_or_else(Problem::into_response);
        let seq = ctx.with(|s| Ok(s.seq)).unwrap_or(0);
        set_header(&mut r, "sync-token", format!("emu0={};sn={seq}", b64(seq.to_string())));
        r
    }
}

fn dispatch(ctx: &Ctx<'_>) -> Res<Response> {
    let segs = ctx.req.segments();
    let first = segs.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let m = &ctx.req.method;
    let get = *m == Method::GET || *m == Method::HEAD;
    match first.as_str() {
        "kv" if segs.len() == 1 && get => list_kvs(ctx),
        "kv" if segs.len() > 1 => {
            let key = path_key(ctx.req, "kv");
            match *m {
                Method::GET | Method::HEAD => get_kv(ctx, &key),
                Method::PUT => put_kv(ctx, &key),
                Method::DELETE => delete_kv(ctx, &key),
                _ => Err(Problem::new(StatusCode::METHOD_NOT_ALLOWED, "method-not-allowed", "Method not allowed")),
            }
        }
        "locks" if segs.len() > 1 => {
            let key = path_key(ctx.req, "locks");
            match *m {
                Method::PUT => lock(ctx, &key, true),
                Method::DELETE => lock(ctx, &key, false),
                _ => Err(Problem::new(StatusCode::METHOD_NOT_ALLOWED, "method-not-allowed", "Method not allowed")),
            }
        }
        "keys" if get => names(ctx, false),
        "labels" if get => names(ctx, true),
        "revisions" if get => revisions(ctx),
        "snapshots" if segs.len() == 1 && get => list_snapshots(ctx),
        "snapshots" if segs.len() == 2 => {
            let name = &segs[1];
            match *m {
                Method::GET | Method::HEAD => {
                    let select = ctx.select();
                    let sn = ctx.with(|s| s.snapshots.get(name).cloned().ok_or_else(Problem::not_found))?;
                    check_preconditions(ctx.req, Some(&sn.etag), true)?;
                    Ok(snapshot_response(StatusCode::OK, &sn, &select))
                }
                Method::PUT => create_snapshot(ctx, name),
                Method::PATCH => update_snapshot(ctx, name),
                _ => Err(Problem::new(StatusCode::METHOD_NOT_ALLOWED, "method-not-allowed", "Method not allowed")),
            }
        }
        "operations" if get => {
            let name = ctx.q("snapshot").ok_or_else(|| Problem::invalid("snapshot", "The snapshot parameter is required"))?;
            ctx.with(|s| s.snapshots.get(&name).map(|_| ()).ok_or_else(Problem::not_found))?;
            Ok(emulator_server::json_response(StatusCode::OK, &json!({ "id": name, "status": "Succeeded" })))
        }
        _ => Err(Problem::not_found()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters() {
        let f = parse_filter("key", Some("app*,exact"), false).unwrap();
        assert!(matches(&f, Some("app1")) && matches(&f, Some("exact")) && !matches(&f, Some("other")));
        let f = parse_filter("key", Some("a\\*b"), false).unwrap();
        assert_eq!(f, vec![Pattern::Exact("a*b".into())]);
        let f = parse_filter("label", Some("\0"), true).unwrap();
        assert!(matches(&f, None) && !matches(&f, Some("x")));
        let f = parse_filter("label", Some("\0,prod"), true).unwrap();
        assert!(matches(&f, None) && matches(&f, Some("prod")));
        assert!(parse_filter("key", Some("a*b"), false).is_err());
        assert!(parse_filter("key", Some("a,b,c,d,e,f"), false).is_err());
        assert!(matches(&parse_filter("key", None, false).unwrap(), Some("x")));
    }

    #[test]
    fn point_in_time() {
        let mut s = Store::default();
        let mk = |v: &str| KeyValue { key: "k".into(), label: None, value: Some(v.into()), content_type: None, tags: Map::new(), locked: false, etag: new_etag(), last_modified: now(), description: None };
        s.put(mk("1"));
        let t1 = now();
        s.put(mk("2"));
        let t2 = now();
        s.delete("k", None);
        assert_eq!(s.at(t1).values().next().unwrap().value.as_deref(), Some("1"));
        assert_eq!(s.at(t2).values().next().unwrap().value.as_deref(), Some("2"));
        assert!(s.at(now()).is_empty());
    }
}
