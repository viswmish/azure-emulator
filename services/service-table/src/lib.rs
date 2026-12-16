// SPDX-License-Identifier: CC0-1.0

//! Azure Table Storage.
//!
//! Tables; entities with typed properties (`Edm.String`, `Int32`, `Int64`,
//! `Double`, `Boolean`, `DateTime`, `Guid`, `Binary`); insert, replace, merge,
//! insert-or-replace, insert-or-merge and delete with ETag concurrency; queries
//! with `$filter`, `$select`, `$top` and continuation tokens; the three JSON
//! metadata levels; atomic batch transactions (`$batch` changesets); table ACLs;
//! table SAS with partition/row ranges; service properties.

pub mod odata;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use emulator_server::arm::{register_hook, ArmContext, ArmError, ResourceProviderHook};
use emulator_server::auth::{AuthFailure, AuthRequirement, Identity};
use emulator_server::util::{self, percent_decode, percent_encode};
use emulator_server::{set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use odata::Val;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use storage_common::{self as sc, AccessPolicy, Denied, Need, ServiceProperties};

type Result<T> = std::result::Result<T, Denied>;

const PAGE_LIMIT: usize = 1000;
const MAX_BATCH: usize = 100;
const MAX_PROPERTIES: usize = 252;

#[derive(Debug, Clone)]
pub struct Prop {
    pub name: String,
    pub value: Value,
    pub ty: &'static str,
}

#[derive(Debug, Clone)]
pub struct Entity {
    pub pk: String,
    pub rk: String,
    pub props: Vec<Prop>,
    pub timestamp: DateTime<Utc>,
    pub etag: String,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    pub acl: Vec<AccessPolicy>,
    pub entities: BTreeMap<(String, String), Entity>,
}

#[derive(Debug)]
pub struct Account {
    pub props: ServiceProperties,
    /// Keyed by lowercase name (table names are case-insensitive).
    pub tables: BTreeMap<String, Table>,
}

#[derive(Debug, Default)]
pub struct TableState {
    pub accounts: HashMap<String, Account>,
}

impl TableState {
    pub fn account(&mut self, name: &str) -> &mut Account {
        self.accounts
            .entry(name.to_ascii_lowercase())
            .or_insert_with(|| Account { props: ServiceProperties::new(RouteKey::Table), tables: BTreeMap::new() })
    }
}

fn err(status: StatusCode, code: &str, msg: &str) -> Denied {
    Denied::new(status, code, msg)
}

fn table_not_found() -> Denied {
    err(StatusCode::NOT_FOUND, "TableNotFound", "The table specified does not exist.")
}

fn entity_not_found() -> Denied {
    err(StatusCode::NOT_FOUND, "ResourceNotFound", "The specified resource does not exist.")
}

fn invalid_input(msg: &str) -> Denied {
    err(StatusCode::BAD_REQUEST, "InvalidInput", &format!("One of the request inputs is not valid. {msg}").trim().to_string())
}

fn condition_failed() -> Denied {
    err(StatusCode::PRECONDITION_FAILED, "UpdateConditionNotSatisfied", "The update condition specified in the request was not satisfied.")
}

pub fn valid_table_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
        && !name.eq_ignore_ascii_case("tables")
}

fn valid_key(k: &str) -> bool {
    k.len() <= 1024 && !k.chars().any(|c| matches!(c, '/' | '\\' | '#' | '?') || c.is_control())
}

fn etag_for(t: DateTime<Utc>) -> String {
    format!("W/\"datetime'{}'\"", percent_encode(&util::iso8601(t)))
}

/// Monotonic timestamps so every write gets a distinct ETag.
fn next_timestamp(engine: &InMemoryEngine) -> DateTime<Utc> {
    #[derive(Default)]
    struct Clock(Option<DateTime<Utc>>);
    let st = engine.state::<Clock>();
    let mut c = st.lock();
    let mut t = util::now();
    if let Some(last) = c.0 {
        if t <= last {
            t = last + chrono::Duration::microseconds(1);
        }
    }
    c.0 = Some(t);
    t
}

// ------------------------------------------------------------------ entity JSON

fn parse_props(obj: &Map<String, Value>) -> Result<(Option<String>, Option<String>, Vec<Prop>)> {
    let mut pk = None;
    let mut rk = None;
    let mut props = Vec::new();
    for (k, v) in obj {
        if k.ends_with("@odata.type") || k.starts_with("odata.") || k == "Timestamp" {
            continue;
        }
        let declared = obj.get(&format!("{k}@odata.type")).and_then(Value::as_str);
        if k == "PartitionKey" || k == "RowKey" {
            let s = v.as_str().ok_or_else(|| invalid_input(&format!("The {k} must be a string.")))?.to_string();
            if !valid_key(&s) {
                return Err(err(StatusCode::BAD_REQUEST, "OutOfRangeInput", &format!("The '{k}' parameter of value '{s}' is out of range.")));
            }
            if k == "PartitionKey" { pk = Some(s) } else { rk = Some(s) }
            continue;
        }
        if v.is_null() {
            continue;
        }
        if k.len() > 255 || !k.chars().next().is_some_and(|c| c.is_alphabetic() || c == '_') || !k.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return Err(err(StatusCode::BAD_REQUEST, "PropertyNameInvalid", &format!("The property name '{k}' is invalid.")));
        }
        let bad = || err(StatusCode::BAD_REQUEST, "InvalidInput", &format!("An error occurred while processing this request. The value of property '{k}' is invalid."));
        let (value, ty): (Value, &'static str) = match declared {
            Some("Edm.String") => (json!(v.as_str().ok_or_else(bad)?), "Edm.String"),
            Some("Edm.Int64") => {
                let n: i64 = match v {
                    Value::String(s) => s.parse().map_err(|_| bad())?,
                    Value::Number(n) => n.as_i64().ok_or_else(bad)?,
                    _ => return Err(bad()),
                };
                (json!(n.to_string()), "Edm.Int64")
            }
            Some("Edm.Int32") => {
                let n = v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).filter(|n| i32::try_from(*n).is_ok()).ok_or_else(bad)?;
                (json!(n), "Edm.Int32")
            }
            Some("Edm.Double") => match v {
                Value::Number(n) => (json!(n.as_f64().ok_or_else(bad)?), "Edm.Double"),
                Value::String(s) if matches!(s.as_str(), "NaN" | "Infinity" | "-Infinity") => (json!(s), "Edm.Double"),
                Value::String(s) => (json!(s.parse::<f64>().map_err(|_| bad())?), "Edm.Double"),
                _ => return Err(bad()),
            },
            Some("Edm.Boolean") => (json!(v.as_bool().ok_or_else(bad)?), "Edm.Boolean"),
            Some("Edm.DateTime") => {
                let s = v.as_str().ok_or_else(bad)?;
                let t = util::parse_iso8601(s).ok_or_else(bad)?;
                (json!(util::iso8601(t)), "Edm.DateTime")
            }
            Some("Edm.Guid") => {
                let s = v.as_str().ok_or_else(bad)?;
                if s.len() != 36 {
                    return Err(bad());
                }
                (json!(s), "Edm.Guid")
            }
            Some("Edm.Binary") => {
                let s = v.as_str().ok_or_else(bad)?;
                base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| bad())?;
                (json!(s), "Edm.Binary")
            }
            Some(other) => return Err(invalid_input(&format!("The type '{other}' is not supported."))),
            None => match v {
                Value::String(s) => (json!(s), "Edm.String"),
                Value::Bool(b) => (json!(b), "Edm.Boolean"),
                Value::Number(n) if n.is_i64() && i32::try_from(n.as_i64().unwrap_or(0)).is_ok() => (json!(n), "Edm.Int32"),
                Value::Number(n) => (json!(n.as_f64().unwrap_or(0.0)), "Edm.Double"),
                _ => return Err(err(StatusCode::BAD_REQUEST, "InvalidInput", &format!("The value of property '{k}' is of an unsupported type."))),
            },
        };
        props.push(Prop { name: k.clone(), value, ty });
    }
    if props.len() > MAX_PROPERTIES {
        return Err(err(StatusCode::BAD_REQUEST, "TooManyProperties", "The entity contains more properties than allowed."));
    }
    Ok((pk, rk, props))
}

fn prop_val(p: &Prop) -> Val {
    match p.ty {
        "Edm.String" => Val::Str(p.value.as_str().unwrap_or("").to_string()),
        "Edm.Int32" => Val::Int(p.value.as_i64().unwrap_or(0)),
        "Edm.Int64" => Val::Int(p.value.as_str().and_then(|s| s.parse().ok()).unwrap_or(0)),
        "Edm.Double" => Val::Double(p.value.as_f64().unwrap_or_else(|| match p.value.as_str() {
            Some("Infinity") => f64::INFINITY,
            Some("-Infinity") => f64::NEG_INFINITY,
            _ => f64::NAN,
        })),
        "Edm.Boolean" => Val::Bool(p.value.as_bool().unwrap_or(false)),
        "Edm.DateTime" => p.value.as_str().and_then(util::parse_iso8601).map(Val::DateTime).unwrap_or(Val::Null),
        "Edm.Guid" => Val::Guid(p.value.as_str().unwrap_or("").to_string()),
        "Edm.Binary" => Val::Binary(p.value.as_str().and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok()).unwrap_or_default()),
        _ => Val::Null,
    }
}

fn entity_val(e: &Entity, name: &str) -> Val {
    match name {
        "PartitionKey" => Val::Str(e.pk.clone()),
        "RowKey" => Val::Str(e.rk.clone()),
        "Timestamp" => Val::DateTime(e.timestamp),
        _ => e.props.iter().find(|p| p.name == name).map(prop_val).unwrap_or(Val::Null),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Meta {
    None,
    Minimal,
    Full,
}

fn meta_level(req: &ServiceRequest) -> Meta {
    let accept = req.h("accept").unwrap_or("").to_ascii_lowercase();
    if accept.contains("odata=nometadata") {
        Meta::None
    } else if accept.contains("odata=fullmetadata") {
        Meta::Full
    } else {
        Meta::Minimal
    }
}

fn key_path(table: &str, pk: &str, rk: &str) -> String {
    format!("{table}(PartitionKey='{}',RowKey='{}')", percent_encode(&pk.replace('\'', "''")), percent_encode(&rk.replace('\'', "''")))
}

fn entity_json(req: &ServiceRequest, account: &str, table: &str, e: &Entity, meta: Meta, select: Option<&[String]>, single: bool) -> Value {
    let mut o = Map::new();
    let base = req.base_url.trim_end_matches('/');
    if meta != Meta::None && single {
        o.insert("odata.metadata".into(), json!(format!("{base}/$metadata#{table}/@Element")));
    }
    if meta == Meta::Full {
        o.insert("odata.type".into(), json!(format!("{account}.{table}")));
        o.insert("odata.id".into(), json!(format!("{base}/{}", key_path(table, &e.pk, &e.rk))));
    }
    if meta != Meta::None {
        o.insert("odata.etag".into(), json!(e.etag));
    }
    if meta == Meta::Full {
        o.insert("odata.editLink".into(), json!(key_path(table, &e.pk, &e.rk)));
    }
    let wanted = |n: &str| select.is_none_or(|s| s.iter().any(|x| x == n));
    if wanted("PartitionKey") {
        o.insert("PartitionKey".into(), json!(e.pk));
    }
    if wanted("RowKey") {
        o.insert("RowKey".into(), json!(e.rk));
    }
    if wanted("Timestamp") {
        if meta != Meta::None {
            o.insert("Timestamp@odata.type".into(), json!("Edm.DateTime"));
        }
        o.insert("Timestamp".into(), json!(util::iso8601(e.timestamp)));
    }
    for p in &e.props {
        if !wanted(&p.name) {
            continue;
        }
        let annotate = match p.ty {
            "Edm.Int64" | "Edm.DateTime" | "Edm.Guid" | "Edm.Binary" => true,
            "Edm.Double" => p.value.is_string() || meta == Meta::Full,
            "Edm.Int32" => meta == Meta::Full,
            _ => false,
        };
        if annotate && meta != Meta::None {
            o.insert(format!("{}@odata.type", p.name), json!(p.ty));
        }
        o.insert(p.name.clone(), p.value.clone());
    }
    if let Some(sel) = select {
        for s in sel {
            if !o.contains_key(s) {
                o.insert(s.clone(), Value::Null);
            }
        }
    }
    Value::Object(o)
}

fn json_resp(req: &ServiceRequest, status: StatusCode, v: &Value) -> Response {
    let meta = match meta_level(req) {
        Meta::None => "nometadata",
        Meta::Minimal => "minimalmetadata",
        Meta::Full => "fullmetadata",
    };
    let mut r = emulator_server::response(status, &format!("application/json;odata={meta};streaming=true;charset=utf-8"), Bytes::from(serde_json::to_vec(v).unwrap_or_default()));
    sc::finish(req, &mut r);
    set_header(&mut r, "x-content-type-options", "nosniff");
    set_header(&mut r, "cache-control", "no-cache");
    r
}

fn empty(req: &ServiceRequest, status: StatusCode) -> Response {
    let mut r = sc::empty(req, status);
    set_header(&mut r, "x-content-type-options", "nosniff");
    set_header(&mut r, "cache-control", "no-cache");
    r
}

fn prefers_no_content(req: &ServiceRequest) -> bool {
    req.h("prefer").is_some_and(|p| p.to_ascii_lowercase().contains("return-no-content"))
}

// ------------------------------------------------------------------ path parsing

/// `name(PartitionKey='a',RowKey='b')`, `name()`, `name`, `Tables('x')`.
struct Seg {
    name: String,
    keys: Option<Vec<(Option<String>, String)>>,
}

fn parse_segment(raw: &str) -> Result<Seg> {
    let s = percent_decode(raw);
    let Some(open) = s.find('(') else { return Ok(Seg { name: s, keys: None }) };
    if !s.ends_with(')') {
        return Err(invalid_input("Malformed resource path."));
    }
    let name = s[..open].to_string();
    let inner = &s[open + 1..s.len() - 1];
    let mut keys = Vec::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ',' || chars[i].is_whitespace()) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut label = None;
        if chars[i] != '\'' {
            let start = i;
            while i < chars.len() && chars[i] != '=' {
                i += 1;
            }
            label = Some(chars[start..i].iter().collect::<String>().trim().to_string());
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
        }
        if chars.get(i) != Some(&'\'') {
            return Err(invalid_input("Malformed key."));
        }
        i += 1;
        let mut v = String::new();
        loop {
            match chars.get(i) {
                None => return Err(invalid_input("Unterminated key.")),
                Some('\'') if chars.get(i + 1) == Some(&'\'') => {
                    v.push('\'');
                    i += 2;
                }
                Some('\'') => {
                    i += 1;
                    break;
                }
                Some(c) => {
                    v.push(*c);
                    i += 1;
                }
            }
        }
        keys.push((label, v));
    }
    Ok(Seg { name, keys: Some(keys) })
}

// ------------------------------------------------------------------ service

pub struct Service {
    engine: Arc<InMemoryEngine>,
}

impl Service {
    pub fn new(engine: Arc<InMemoryEngine>) -> Self {
        register_hook(&engine, Arc::new(TableHook));
        Service { engine }
    }

    fn state(&self) -> engine::ServiceState<TableState> {
        self.engine.state::<TableState>()
    }
}

#[async_trait]
impl EmulatedService for Service {
    fn name(&self) -> &'static str {
        "table"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Table]
    }

    fn auth_requirement(&self, req: &ServiceRequest) -> AuthRequirement {
        if req.method == Method::OPTIONS {
            AuthRequirement::None
        } else {
            AuthRequirement::Required
        }
    }

    fn auth_failure(&self, req: &ServiceRequest, failure: &AuthFailure) -> Response {
        let d = Denied::new(failure.status, &failure.code, failure.message.clone());
        let mut r = if is_xml_op(req) { d.xml(req) } else { d.json(req) };
        if failure.missing {
            set_header(&mut r, "www-authenticate", "Bearer authorization_uri=https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/oauth2/authorize resource_id=https://storage.azure.com");
        }
        r
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let account = sc::account_name(&req);
        let mut resp = match self.dispatch(&req, &account) {
            Ok(r) => r,
            Err(d) => {
                if is_xml_op(&req) {
                    d.xml(&req)
                } else {
                    d.json(&req)
                }
            }
        };
        if req.method != Method::OPTIONS {
            let rules = self.state().lock().account(&account).props.cors_rules();
            sc::apply_cors(&req, &rules, &mut resp);
        }
        resp
    }
}

/// Service properties, stats and ACLs speak XML; everything else JSON.
fn is_xml_op(req: &ServiceRequest) -> bool {
    req.q("comp").is_some() || req.q("restype").is_some()
}

impl Service {
    fn sas_range_ok(req: &ServiceRequest, pk: &str, rk: &str) -> bool {
        let Identity::StorageSas(g) = &req.identity else { return true };
        let [spk, srk, epk, erk] = &g.table_range;
        let key = (pk.to_string(), rk.to_string());
        let lo_ok = match (spk, srk) {
            (Some(p), Some(r)) => key >= (p.clone(), r.clone()),
            (Some(p), None) => pk >= p.as_str(),
            _ => true,
        };
        let hi_ok = match (epk, erk) {
            (Some(p), Some(r)) => key <= (p.clone(), r.clone()),
            (Some(p), None) => pk <= p.as_str(),
            _ => true,
        };
        lo_ok && hi_ok
    }

    fn authorize(&self, req: &ServiceRequest, account: &str, table: Option<&str>, perm: char, rtype: char) -> Result<()> {
        let acl = table
            .and_then(|t| self.state().lock().account(account).tables.get(&t.to_ascii_lowercase()).map(|t| t.acl.clone()))
            .unwrap_or_default();
        let need = Need { perm, rtype, container: table, object: None };
        sc::authorize(req, &need, false, &|si| acl.iter().find(|p| p.id == si).cloned())
    }

    fn dispatch(&self, req: &ServiceRequest, account: &str) -> Result<Response> {
        if sc::is_secondary(req) && !matches!(req.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Err(err(StatusCode::FORBIDDEN, "WriteOperationNotSupportedOnSecondary", "Write operations are not allowed on the secondary location."));
        }
        if req.method == Method::OPTIONS {
            let rules = self.state().lock().account(account).props.cors_rules();
            return Ok(sc::preflight(req, &rules));
        }
        let raw = req.raw_segments();
        let raw: Vec<&str> = raw.into_iter().filter(|s| !s.is_empty()).collect();
        let comp = req.q("comp").map(str::to_ascii_lowercase);
        let restype = req.q("restype").map(str::to_ascii_lowercase);
        if raw.is_empty() {
            return match (&req.method, restype.as_deref(), comp.as_deref()) {
                (&Method::GET, Some("service"), Some("properties")) => {
                    self.authorize(req, account, None, 'r', 's')?;
                    let xml = self.state().lock().account(account).props.to_xml();
                    Ok(sc::xml_response(req, StatusCode::OK, xml))
                }
                (&Method::PUT, Some("service"), Some("properties")) => {
                    self.authorize(req, account, None, 'w', 's')?;
                    self.state().lock().account(account).props.apply(&req.body)?;
                    Ok(sc::empty(req, StatusCode::ACCEPTED))
                }
                (&Method::GET, Some("service"), Some("stats")) => {
                    self.authorize(req, account, None, 'r', 's')?;
                    Ok(sc::service_stats(req))
                }
                _ => Err(err(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")),
            };
        }
        if raw.len() > 1 {
            return Err(invalid_input("The requested URI does not represent any resource on the server."));
        }
        let seg = parse_segment(raw[0])?;
        if seg.name == "$batch" {
            return self.batch(req, account);
        }
        if seg.name.eq_ignore_ascii_case("Tables") {
            return self.tables_op(req, account, seg);
        }
        if let Some(c) = comp.as_deref() {
            return self.table_acl(req, account, &seg.name, c);
        }
        self.entity_op(req, account, &seg)
    }

    fn tables_op(&self, req: &ServiceRequest, account: &str, seg: Seg) -> Result<Response> {
        let base = req.base_url.trim_end_matches('/').to_string();
        match (&req.method, seg.keys.as_deref()) {
            (&Method::POST, None | Some([])) => {
                self.authorize(req, account, None, 'c', 'c')?;
                let body = req.body_json().map_err(|_| invalid_input("The request body is not valid JSON."))?;
                let name = body.get("TableName").and_then(Value::as_str).ok_or_else(|| err(StatusCode::BAD_REQUEST, "PropertiesNeedValue", "The values are not specified for all properties in the entity."))?.to_string();
                if !valid_table_name(&name) {
                    return Err(err(StatusCode::BAD_REQUEST, "InvalidResourceName", "The specifed resource name contains invalid characters."));
                }
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                if acct.tables.contains_key(&name.to_ascii_lowercase()) {
                    return Err(err(StatusCode::CONFLICT, "TableAlreadyExists", "The table specified already exists."));
                }
                acct.tables.insert(name.to_ascii_lowercase(), Table { name: name.clone(), acl: vec![], entities: BTreeMap::new() });
                if prefers_no_content(req) {
                    let mut r = empty(req, StatusCode::NO_CONTENT);
                    set_header(&mut r, "preference-applied", "return-no-content");
                    set_header(&mut r, "location", format!("{base}/Tables('{name}')"));
                    return Ok(r);
                }
                let mut v = json!({ "TableName": name });
                match meta_level(req) {
                    Meta::None => {}
                    Meta::Minimal => {
                        v["odata.metadata"] = json!(format!("{base}/$metadata#Tables/@Element"));
                    }
                    Meta::Full => {
                        v["odata.metadata"] = json!(format!("{base}/$metadata#Tables/@Element"));
                        v["odata.type"] = json!(format!("{account}.Tables"));
                        v["odata.id"] = json!(format!("{base}/Tables('{name}')"));
                        v["odata.editLink"] = json!(format!("Tables('{name}')"));
                    }
                }
                let mut r = json_resp(req, StatusCode::CREATED, &v);
                set_header(&mut r, "preference-applied", "return-content");
                set_header(&mut r, "location", format!("{base}/Tables('{name}')"));
                Ok(r)
            }
            (&Method::GET, None | Some([])) => {
                self.authorize(req, account, None, 'l', 'c')?;
                let filter = req.q("$filter").map(odata::parse).transpose().map_err(|e| invalid_input(&format!("Invalid $filter: {e}")))?;
                let top = parse_top(req)?;
                let start = req.q("NextTableName").and_then(|t| sc::decode_marker(t)).unwrap_or_default();
                let st = self.state();
                let mut s = st.lock();
                let acct = s.account(account);
                let mut value = Vec::new();
                let mut next = None;
                for (key, t) in acct.tables.range(start.to_ascii_lowercase()..) {
                    if let Some(f) = &filter {
                        if !odata::eval(f, &|p| if p == "TableName" { Val::Str(t.name.clone()) } else { Val::Null }) {
                            continue;
                        }
                    }
                    if value.len() == top {
                        next = Some(key.clone());
                        break;
                    }
                    let mut v = json!({ "TableName": t.name });
                    if meta_level(req) == Meta::Full {
                        v["odata.type"] = json!(format!("{account}.Tables"));
                        v["odata.id"] = json!(format!("{base}/Tables('{}')", t.name));
                        v["odata.editLink"] = json!(format!("Tables('{}')", t.name));
                    }
                    value.push(v);
                }
                let mut body = json!({ "value": value });
                if meta_level(req) != Meta::None {
                    body["odata.metadata"] = json!(format!("{base}/$metadata#Tables"));
                }
                let mut r = json_resp(req, StatusCode::OK, &body);
                if let Some(n) = next {
                    set_header(&mut r, "x-ms-continuation-nexttablename", sc::encode_marker(&n));
                }
                Ok(r)
            }
            (&Method::DELETE, Some([(_, name)])) => {
                self.authorize(req, account, Some(name), 'd', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                s.account(account).tables.remove(&name.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                Ok(empty(req, StatusCode::NO_CONTENT))
            }
            (&Method::GET, Some([(_, name)])) => {
                self.authorize(req, account, Some(name), 'r', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get(&name.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                let mut v = json!({ "TableName": t.name });
                if meta_level(req) != Meta::None {
                    v["odata.metadata"] = json!(format!("{base}/$metadata#Tables/@Element"));
                }
                Ok(json_resp(req, StatusCode::OK, &v))
            }
            _ => Err(err(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")),
        }
    }

    fn table_acl(&self, req: &ServiceRequest, account: &str, table: &str, comp: &str) -> Result<Response> {
        if comp != "acl" {
            return Err(err(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid. (comp)"));
        }
        match req.method {
            Method::GET | Method::HEAD => {
                self.authorize(req, account, Some(table), 'r', 'c')?;
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                Ok(sc::xml_response(req, StatusCode::OK, sc::acl_xml(&t.acl)))
            }
            Method::PUT => {
                self.authorize(req, account, Some(table), 'w', 'c')?;
                let acl = sc::parse_acl(&req.body)?;
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get_mut(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                t.acl = acl;
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            }
            _ => Err(err(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")),
        }
    }

    fn entity_op(&self, req: &ServiceRequest, account: &str, seg: &Seg) -> Result<Response> {
        let table = seg.name.clone();
        let method = effective_method(req);
        let keys = match seg.keys.as_deref() {
            None | Some([]) => None,
            Some(list) => {
                let get = |label: &str, idx: usize| {
                    list.iter().find(|(l, _)| l.as_deref() == Some(label)).or_else(|| list.get(idx).filter(|(l, _)| l.is_none())).map(|(_, v)| v.clone())
                };
                let pk = get("PartitionKey", 0).ok_or_else(|| invalid_input("PartitionKey is missing."))?;
                let rk = get("RowKey", 1).ok_or_else(|| invalid_input("RowKey is missing."))?;
                Some((pk, rk))
            }
        };
        match (method.as_str(), keys) {
            ("GET", None) => {
                self.authorize(req, account, Some(&table), 'r', 'o')?;
                self.query(req, account, &table)
            }
            ("GET", Some((pk, rk))) => {
                self.authorize(req, account, Some(&table), 'r', 'o')?;
                if !Self::sas_range_ok(req, &pk, &rk) {
                    return Err(sc::auth_failed("The SAS does not grant access to this partition or row range."));
                }
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                let e = t.entities.get(&(pk, rk)).ok_or_else(entity_not_found)?;
                let select = select_list(req);
                let v = entity_json(req, account, &t.name, e, meta_level(req), select.as_deref(), true);
                let mut r = json_resp(req, StatusCode::OK, &v);
                set_header(&mut r, "etag", &e.etag);
                Ok(r)
            }
            ("POST", None) => {
                self.authorize(req, account, Some(&table), 'a', 'o')?;
                let body = req.body_json().map_err(|_| invalid_input("The request body is not valid JSON."))?;
                let obj = body.as_object().ok_or_else(|| invalid_input("The entity must be a JSON object."))?;
                let (pk, rk, props) = parse_props(obj)?;
                let (pk, rk) = match (pk, rk) {
                    (Some(p), Some(r)) => (p, r),
                    _ => return Err(err(StatusCode::BAD_REQUEST, "PropertiesNeedValue", "The values are not specified for all properties in the entity.")),
                };
                if !Self::sas_range_ok(req, &pk, &rk) {
                    return Err(sc::auth_failed("The SAS does not grant access to this partition or row range."));
                }
                let ts = next_timestamp(&self.engine);
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get_mut(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                if t.entities.contains_key(&(pk.clone(), rk.clone())) {
                    return Err(err(StatusCode::CONFLICT, "EntityAlreadyExists", "The specified entity already exists."));
                }
                let e = Entity { pk: pk.clone(), rk: rk.clone(), props, timestamp: ts, etag: etag_for(ts) };
                let tname = t.name.clone();
                let location = format!("{}/{}", req.base_url.trim_end_matches('/'), key_path(&tname, &pk, &rk));
                let mut r = if prefers_no_content(req) {
                    let mut r = empty(req, StatusCode::NO_CONTENT);
                    set_header(&mut r, "preference-applied", "return-no-content");
                    set_header(&mut r, "dataserviceid", &location);
                    r
                } else {
                    let v = entity_json(req, account, &tname, &e, meta_level(req), None, true);
                    let mut r = json_resp(req, StatusCode::CREATED, &v);
                    set_header(&mut r, "preference-applied", "return-content");
                    r
                };
                set_header(&mut r, "etag", &e.etag);
                set_header(&mut r, "location", &location);
                t.entities.insert((pk, rk), e);
                Ok(r)
            }
            (m @ ("PUT" | "MERGE" | "PATCH"), Some((pk, rk))) => {
                let merge = m != "PUT";
                let if_match = req.h("if-match").map(str::to_string);
                // Without If-Match these are upserts and need add as well as update.
                self.authorize(req, account, Some(&table), 'u', 'o')?;
                if if_match.is_none() {
                    self.authorize(req, account, Some(&table), 'a', 'o')?;
                }
                if !Self::sas_range_ok(req, &pk, &rk) {
                    return Err(sc::auth_failed("The SAS does not grant access to this partition or row range."));
                }
                let body = req.body_json().map_err(|_| invalid_input("The request body is not valid JSON."))?;
                let obj = body.as_object().cloned().unwrap_or_default();
                let (bpk, brk, props) = parse_props(&obj)?;
                if bpk.is_some_and(|p| p != pk) || brk.is_some_and(|r| r != rk) {
                    return Err(invalid_input("The keys in the body do not match the keys in the URL."));
                }
                let ts = next_timestamp(&self.engine);
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get_mut(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                let key = (pk.clone(), rk.clone());
                let existing = t.entities.get(&key);
                match (&if_match, existing) {
                    (Some(_), None) => return Err(entity_not_found()),
                    (Some(m), Some(e)) if m != "*" && m != &e.etag => return Err(condition_failed()),
                    _ => {}
                }
                let new_props = match (merge, existing) {
                    (true, Some(e)) => {
                        let mut merged = e.props.clone();
                        for p in props {
                            match merged.iter_mut().find(|x| x.name == p.name) {
                                Some(x) => *x = p,
                                None => merged.push(p),
                            }
                        }
                        merged
                    }
                    _ => props,
                };
                let e = Entity { pk: pk.clone(), rk: rk.clone(), props: new_props, timestamp: ts, etag: etag_for(ts) };
                let mut r = empty(req, StatusCode::NO_CONTENT);
                set_header(&mut r, "etag", &e.etag);
                t.entities.insert(key, e);
                Ok(r)
            }
            ("DELETE", Some((pk, rk))) => {
                self.authorize(req, account, Some(&table), 'd', 'o')?;
                if !Self::sas_range_ok(req, &pk, &rk) {
                    return Err(sc::auth_failed("The SAS does not grant access to this partition or row range."));
                }
                let if_match = req.h("if-match").ok_or_else(|| err(StatusCode::BAD_REQUEST, "MissingRequiredHeader", "An HTTP header that's mandatory for this request is not specified. (If-Match)"))?.to_string();
                let st = self.state();
                let mut s = st.lock();
                let t = s.account(account).tables.get_mut(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
                let key = (pk, rk);
                let e = t.entities.get(&key).ok_or_else(entity_not_found)?;
                if if_match != "*" && if_match != e.etag {
                    return Err(condition_failed());
                }
                t.entities.remove(&key);
                Ok(empty(req, StatusCode::NO_CONTENT))
            }
            _ => Err(err(StatusCode::METHOD_NOT_ALLOWED, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb.")),
        }
    }

    fn query(&self, req: &ServiceRequest, account: &str, table: &str) -> Result<Response> {
        let filter = req.q("$filter").filter(|f| !f.trim().is_empty()).map(odata::parse).transpose().map_err(|e| invalid_input(&format!("Invalid $filter: {e}")))?;
        let top = parse_top(req)?;
        let select = select_list(req);
        let next_pk = req.q("NextPartitionKey").and_then(sc::decode_marker);
        let next_rk = req.q("NextRowKey").and_then(sc::decode_marker).unwrap_or_default();
        let st = self.state();
        let mut s = st.lock();
        let t = s.account(account).tables.get(&table.to_ascii_lowercase()).ok_or_else(table_not_found)?;
        let meta = meta_level(req);
        let mut value = Vec::new();
        let mut next = None;
        let start = next_pk.map(|p| (p, next_rk)).unwrap_or_default();
        for (key, e) in t.entities.range(start..) {
            if !Self::sas_range_ok(req, &e.pk, &e.rk) {
                continue;
            }
            if let Some(f) = &filter {
                if !odata::eval(f, &|p| entity_val(e, p)) {
                    continue;
                }
            }
            if value.len() == top {
                next = Some(key.clone());
                break;
            }
            value.push(entity_json(req, account, &t.name, e, meta, select.as_deref(), false));
        }
        let mut body = json!({ "value": value });
        if meta != Meta::None {
            let base = req.base_url.trim_end_matches('/');
            let sel = select.as_ref().map(|s| format!("&$select={}", s.join(","))).unwrap_or_default();
            let _ = sel;
            body["odata.metadata"] = json!(format!("{base}/$metadata#{}", t.name));
        }
        let mut r = json_resp(req, StatusCode::OK, &body);
        if let Some((pk, rk)) = next {
            set_header(&mut r, "x-ms-continuation-nextpartitionkey", sc::encode_marker(&pk));
            set_header(&mut r, "x-ms-continuation-nextrowkey", sc::encode_marker(&rk));
        }
        Ok(r)
    }

    // -------------------------------------------------------------- batch

    fn batch(&self, req: &ServiceRequest, account: &str) -> Result<Response> {
        if req.method != Method::POST {
            return Err(err(StatusCode::BAD_REQUEST, "UnsupportedHttpVerb", "The resource doesn't support specified Http Verb."));
        }
        let boundary = boundary_of(req.h("content-type").unwrap_or("")).ok_or_else(|| invalid_input("The batch request must be multipart/mixed."))?;
        let body = String::from_utf8_lossy(&req.body).replace("\r\n", "\n");
        let mut changeset = None;
        for part in split_parts(&body, &boundary) {
            let (headers, content) = part.split_once("\n\n").unwrap_or((part.as_str(), ""));
            if let Some(cs) = headers.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim().eq_ignore_ascii_case("content-type") && v.contains("multipart/mixed")).then(|| boundary_of(v)).flatten()
            }) {
                changeset = Some((cs, content.to_string()));
            } else if !content.trim().is_empty() {
                // A batch may also hold a single query outside a changeset.
                let sub = parse_http(content, headers, req, account)?;
                let resp = self.run_sub(&sub, account);
                return Ok(self.batch_response(req, vec![(sub.content_id.clone(), resp)], None));
            }
        }
        let (cs_boundary, cs_body) = changeset.ok_or_else(|| invalid_input("The batch request contains no changeset."))?;
        let mut subs = Vec::new();
        for part in split_parts(&cs_body, &cs_boundary) {
            let (headers, content) = part.split_once("\n\n").unwrap_or((part.as_str(), ""));
            subs.push(parse_http(content, headers, req, account)?);
        }
        if subs.is_empty() {
            return Err(invalid_input("The changeset is empty."));
        }
        if subs.len() > MAX_BATCH {
            return Err(err(StatusCode::BAD_REQUEST, "InvalidInput", "0:The batch request operation exceeds the maximum 100 changes per change set."));
        }
        // All operations: one table, one partition, each entity once.
        let mut table: Option<String> = None;
        let mut pk: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        for (i, sub) in subs.iter().enumerate() {
            let seg = sub.req.raw_segments().first().map(|s| parse_segment(s)).transpose()?;
            let Some(seg) = seg else { return Err(invalid_input("Bad batch operation URL.")) };
            let (spk, srk) = match seg.keys.as_deref() {
                Some([(_, p), (_, r)]) => (p.clone(), r.clone()),
                _ => {
                    let body = sub.req.body_json().unwrap_or(Value::Null);
                    (body["PartitionKey"].as_str().unwrap_or("").to_string(), body["RowKey"].as_str().unwrap_or("").to_string())
                }
            };
            if table.get_or_insert_with(|| seg.name.to_ascii_lowercase()) != &seg.name.to_ascii_lowercase()
                || pk.get_or_insert_with(|| spk.clone()) != &spk
            {
                return Ok(self.batch_failure(req, i, &sub.content_id, err(StatusCode::BAD_REQUEST, "CommandsInBatchActOnDifferentPartitions", "All commands in a batch must operate on same entity group.")));
            }
            if !seen.insert((spk, srk)) {
                return Ok(self.batch_failure(req, i, &sub.content_id, err(StatusCode::BAD_REQUEST, "InvalidDuplicateRow", "The batch request contains multiple changes with same row key. An entity can appear only once in a batch request.")));
            }
        }
        let table = table.unwrap_or_default();
        // Atomic: snapshot the table and restore it on the first failure.
        let snapshot = self.state().lock().account(account).tables.get(&table).cloned();
        let mut results = Vec::new();
        for (i, sub) in subs.iter().enumerate() {
            let resp = self.run_sub(sub, account);
            if resp.status().as_u16() >= 400 {
                {
                    let st = self.state();
                    let mut s = st.lock();
                    let acct = s.account(account);
                    match &snapshot {
                        Some(t) => {
                            acct.tables.insert(table.clone(), t.clone());
                        }
                        None => {
                            acct.tables.remove(&table);
                        }
                    }
                }
                return Ok(self.batch_response(req, vec![(sub.content_id.clone(), prefix_error(resp, i))], Some(())));
            }
            results.push((sub.content_id.clone(), resp));
        }
        Ok(self.batch_response(req, results, Some(())))
    }

    fn run_sub(&self, sub: &SubRequest, account: &str) -> Response {
        let r = match self.dispatch(&sub.req, account) {
            Ok(r) => r,
            Err(d) => d.json(&sub.req),
        };
        r
    }

    fn batch_failure(&self, req: &ServiceRequest, index: usize, content_id: &Option<String>, d: Denied) -> Response {
        let resp = prefix_error(d.json(req), index);
        self.batch_response(req, vec![(content_id.clone(), resp)], Some(()))
    }

    fn batch_response(&self, req: &ServiceRequest, parts: Vec<(Option<String>, Response)>, changeset: Option<()>) -> Response {
        let batch_b = format!("batchresponse_{}", util::new_uuid());
        let cs_b = format!("changesetresponse_{}", util::new_uuid());
        let mut out = String::new();
        let mut inner = String::new();
        for (cid, resp) in &parts {
            inner.push_str(&format!("--{}\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n", if changeset.is_some() { &cs_b } else { &batch_b }));
            if let Some(id) = cid {
                inner.push_str(&format!("Content-ID: {id}\r\n"));
            }
            inner.push_str("\r\n");
            let st = resp.status();
            inner.push_str(&format!("HTTP/1.1 {} {}\r\n", st.as_u16(), st.canonical_reason().unwrap_or("")));
            for (k, v) in resp.headers() {
                if k == "x-ms-version" || k == "date" {
                    continue;
                }
                inner.push_str(&format!("{}: {}\r\n", k.as_str(), v.to_str().unwrap_or("")));
            }
            inner.push_str("\r\n");
            if !resp.body().is_empty() {
                inner.push_str(&String::from_utf8_lossy(resp.body()));
                inner.push_str("\r\n");
            }
        }
        match changeset {
            Some(()) => {
                out.push_str(&format!("--{batch_b}\r\nContent-Type: multipart/mixed; boundary={cs_b}\r\n\r\n"));
                out.push_str(&inner);
                out.push_str(&format!("--{cs_b}--\r\n--{batch_b}--\r\n"));
            }
            None => {
                out.push_str(&inner);
                out.push_str(&format!("--{batch_b}--\r\n"));
            }
        }
        let mut r = emulator_server::response(StatusCode::ACCEPTED, &format!("multipart/mixed; boundary={batch_b}"), Bytes::from(out));
        sc::finish(req, &mut r);
        r
    }
}

/// Prefix an error message with the failing operation's index (`"3:..."`), as the service does.
fn prefix_error(resp: Response, index: usize) -> Response {
    let (parts, body) = resp.into_parts();
    let mut v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if let Some(m) = v.pointer_mut("/odata.error/message/value") {
        if let Some(s) = m.as_str() {
            *m = json!(format!("{index}:{s}"));
        }
    }
    let body = if v.is_null() { body } else { Bytes::from(serde_json::to_vec(&v).unwrap_or_default()) };
    http::Response::from_parts(parts, body)
}

struct SubRequest {
    content_id: Option<String>,
    req: ServiceRequest,
}

fn boundary_of(ct: &str) -> Option<String> {
    ct.split(';').find_map(|p| p.trim().strip_prefix("boundary=")).map(|b| b.trim_matches('"').to_string())
}

fn split_parts(body: &str, boundary: &str) -> Vec<String> {
    let delim = format!("--{boundary}");
    body.split(&delim)
        .skip(1)
        .take_while(|p| !p.starts_with("--"))
        .map(|p| p.trim_start_matches('\n').to_string())
        .collect()
}

fn parse_http(content: &str, mime_headers: &str, outer: &ServiceRequest, _account: &str) -> Result<SubRequest> {
    let content_id = mime_headers
        .lines()
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-id")).map(|(_, v)| v.trim().to_string()));
    let (head, body) = content.split_once("\n\n").unwrap_or((content, ""));
    let mut lines = head.lines();
    let request_line = lines.next().ok_or_else(|| invalid_input("Bad batch operation."))?;
    let mut it = request_line.split_whitespace();
    let method = it.next().ok_or_else(|| invalid_input("Bad batch operation."))?;
    let target = it.next().ok_or_else(|| invalid_input("Bad batch operation."))?;
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| invalid_input("Bad batch method."))?;
    let path_and_query = match target.find("://") {
        Some(i) => target[i + 3..].find('/').map(|j| &target[i + 3 + j..]).unwrap_or("/"),
        None => target,
    };
    let uri: http::Uri = path_and_query.parse().map_err(|_| invalid_input("Bad batch operation URL."))?;
    let full_path = uri.path().to_string();
    let prefix = &outer.route.prefix;
    let path = if !prefix.is_empty() && full_path.starts_with(prefix.as_str()) { full_path[prefix.len()..].to_string() } else { full_path.clone() };
    let mut headers = HeaderMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim())) {
                headers.append(k, v);
            }
        }
    }
    let body = body.trim_end_matches('\n').to_string();
    let req = ServiceRequest {
        method,
        uri: uri.clone(),
        path: if path.is_empty() { "/".into() } else { path },
        full_path,
        query: util::parse_query(uri.query()),
        headers,
        body: Bytes::from(body),
        route: outer.route.clone(),
        base_url: outer.base_url.clone(),
        origin: outer.origin.clone(),
        identity: outer.identity.clone(),
        request_id: outer.request_id.clone(),
        peer: outer.peer,
    };
    Ok(SubRequest { content_id, req })
}

fn effective_method(req: &ServiceRequest) -> String {
    let m = req.method.as_str().to_ascii_uppercase();
    if m == "POST" {
        if let Some(x) = req.h("x-http-method") {
            return x.to_ascii_uppercase();
        }
    }
    m
}

fn parse_top(req: &ServiceRequest) -> Result<usize> {
    match req.q("$top") {
        None => Ok(PAGE_LIMIT),
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=PAGE_LIMIT).contains(&n) => Ok(n),
            _ => Err(invalid_input("The $top value must be between 1 and 1000.")),
        },
    }
}

fn select_list(req: &ServiceRequest) -> Option<Vec<String>> {
    req.q("$select").filter(|s| !s.trim().is_empty() && s.trim() != "*").map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
}

/// ARM: tables created through `tableServices/default/tables`, and account deletion.
struct TableHook;

const TABLES: &str = "microsoft.storage/storageaccounts/tableservices/tables";
const ACCOUNTS: &str = "microsoft.storage/storageaccounts";

fn account_of(id: &str) -> String {
    id.split('/').skip_while(|s| !s.eq_ignore_ascii_case("storageAccounts")).nth(1).unwrap_or("").to_string()
}

impl ResourceProviderHook for TableHook {
    fn handles(&self, t: &str) -> bool {
        t == TABLES || t == ACCOUNTS
    }

    fn on_put(&self, ctx: &ArmContext<'_>, t: &str, r: &mut Value, _existing: Option<&Value>) -> std::result::Result<(), ArmError> {
        if t != TABLES {
            return Ok(());
        }
        let name = r["name"].as_str().unwrap_or("").to_string();
        if !valid_table_name(&name) {
            return Err(ArmError::bad_request("TableOperationFailure", "The specified resource name contains invalid characters."));
        }
        let account = account_of(r["id"].as_str().unwrap_or(""));
        let st = ctx.engine.state::<TableState>();
        let mut s = st.lock();
        s.account(&account).tables.entry(name.to_ascii_lowercase()).or_insert_with(|| Table { name: name.clone(), acl: vec![], entities: BTreeMap::new() });
        if let Some(p) = r.get_mut("properties").and_then(Value::as_object_mut) {
            p.insert("tableName".into(), json!(name));
        } else {
            r["properties"] = json!({ "tableName": name });
        }
        Ok(())
    }

    fn on_delete(&self, ctx: &ArmContext<'_>, t: &str, r: &Value) -> std::result::Result<(), ArmError> {
        let name = r["name"].as_str().unwrap_or("").to_string();
        let st = ctx.engine.state::<TableState>();
        let mut s = st.lock();
        if t == TABLES {
            let account = account_of(r["id"].as_str().unwrap_or(""));
            s.account(&account).tables.remove(&name.to_ascii_lowercase());
        } else {
            s.accounts.remove(&name.to_ascii_lowercase());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments() {
        let s = parse_segment("people(PartitionKey='a%27%27b',RowKey='r1')").unwrap();
        assert_eq!(s.name, "people");
        assert_eq!(s.keys.unwrap(), vec![(Some("PartitionKey".into()), "a'b".into()), (Some("RowKey".into()), "r1".into())]);
        let s = parse_segment("Tables('t1')").unwrap();
        assert_eq!(s.keys.unwrap(), vec![(None, "t1".into())]);
        assert!(parse_segment("people()").unwrap().keys.unwrap().is_empty());
    }

    #[test]
    fn names() {
        assert!(valid_table_name("People1"));
        assert!(!valid_table_name("1abc"));
        assert!(!valid_table_name("ab"));
        assert!(!valid_table_name("tables"));
    }

    #[test]
    fn props() {
        let obj = json!({"PartitionKey":"p","RowKey":"r","n":5,"big":"9000000000","big@odata.type":"Edm.Int64","d":1.5,"s":"x","b":true,
            "when":"2024-01-01T00:00:00Z","when@odata.type":"Edm.DateTime"});
        let (pk, rk, props) = parse_props(obj.as_object().unwrap()).unwrap();
        assert_eq!((pk.as_deref(), rk.as_deref()), (Some("p"), Some("r")));
        let ty = |n: &str| props.iter().find(|p| p.name == n).unwrap().ty;
        assert_eq!(ty("n"), "Edm.Int32");
        assert_eq!(ty("big"), "Edm.Int64");
        assert_eq!(ty("d"), "Edm.Double");
        assert_eq!(ty("when"), "Edm.DateTime");
    }
}
