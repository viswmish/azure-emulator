// SPDX-License-Identifier: CC0-1.0

//! Azure Cosmos DB for NoSQL.
//!
//! * The account resource (`GET /`), databases, containers and items over the
//!   REST protocol the SDKs speak, with RIDs, `_self` links, ETags and `_ts`.
//! * Partition keys (single, hierarchical, none), unique keys, TTL (container
//!   default and per item).
//! * Queries in the NoSQL language (see [`query`]), including cross-partition
//!   queries: the query plan says the gateway did all the work, so ORDER BY,
//!   aggregates, GROUP BY, DISTINCT and OFFSET/LIMIT come back final.
//! * Patch, transactional batch, upsert, conditional requests (`If-Match`,
//!   `If-None-Match`), the change feed (latest-version mode), paging with
//!   continuations.
//! * Throughput offers (manual and autoscale), stored procedures, triggers and
//!   UDFs as resources (stored procedures cannot run), users and permissions.
//! * Master keys (read-only keys cannot write) and Entra ID tokens.

pub mod epk;
pub mod patch;
pub mod query;
pub mod rp;

use async_trait::async_trait;
use emulator_server::auth::{AuthRequirement, Identity};
use emulator_server::util::{b64, parse_rfc1123};
use emulator_server::{set_header, EmulatedService, Response, RouteKey, ServiceRequest};
use engine::InMemoryEngine;
use http::{Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const DEFAULT_PAGE: usize = 100;
const MAX_DOC_BYTES: usize = 2 * 1024 * 1024;
const MAX_ID_LEN: usize = 255;

// ---------------------------------------------------------------------------
// State.

#[derive(Debug, Clone)]
pub struct Container {
    pub id: String,
    pub rid: Vec<u8>,
    /// The stored resource (system properties included).
    pub resource: Value,
    pub docs: IndexMap<(String, String), Value>,
    pub lsn: u64,
    pub children: HashMap<&'static str, Vec<Value>>,
}

#[derive(Debug, Clone)]
pub struct Database {
    pub id: String,
    pub rid: Vec<u8>,
    pub resource: Value,
    pub colls: Vec<Container>,
    pub users: Vec<Value>,
    pub permissions: HashMap<String, Vec<Value>>,
}

#[derive(Debug, Default)]
pub struct Account {
    pub dbs: Vec<Database>,
    pub offers: Vec<Value>,
    pub lsn: u64,
}

#[derive(Debug, Default)]
pub struct CosmosState {
    pub accounts: HashMap<String, Account>,
}

impl CosmosState {
    pub fn account(&mut self, name: &str) -> &mut Account {
        self.accounts.entry(name.to_ascii_lowercase()).or_default()
    }
}

// ---------------------------------------------------------------------------
// Errors.

#[derive(Debug)]
pub struct CErr {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl CErr {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        CErr { status, code, message: message.into() }
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BadRequest", message)
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "NotFound", "Resource Not Found. Learn more: https://aka.ms/cosmosdb-tsg-not-found")
    }
    fn conflict() -> Self {
        Self::new(StatusCode::CONFLICT, "Conflict", "Entity with the specified id already exists in the system.")
    }
    fn precondition() -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, "PreconditionFailed", "Operation cannot be performed because one of the specified precondition is not met.")
    }
    fn into_response(self, req: &ServiceRequest) -> Response {
        let msg = format!(
            "Message: {{\"Errors\":[{}]}}\r\nActivityId: {}, Request URI: {}, RequestStats: , SDK: Microsoft.Azure.Documents.Common/2.14.0",
            serde_json::to_string(&self.message).unwrap_or_default(),
            req.request_id,
            req.full_path
        );
        let mut r = emulator_server::json_response(self.status, &json!({ "code": self.code, "message": msg }));
        set_header(&mut r, "x-ms-activity-id", &req.request_id);
        set_header(&mut r, "x-ms-request-charge", "1");
        r
    }
}

type Res<T> = Result<T, CErr>;

// ---------------------------------------------------------------------------
// Helpers.

fn rid_str(bytes: &[u8]) -> String {
    b64(bytes).replace('/', "-")
}

fn new_rid(prefix: &[u8], len: usize) -> Vec<u8> {
    let mut out = prefix.to_vec();
    let mut tail = vec![0u8; len];
    rand::Rng::fill(&mut rand::thread_rng(), tail.as_mut_slice());
    // Keep the type bits of the last byte clear of the document marker.
    if let Some(first) = tail.first_mut() {
        *first |= 0x01;
    }
    out.extend(tail);
    out
}

/// A collection or user RID: the database RID and four bytes whose top bit
/// tells the two apart (set for a collection, clear for a user). SDKs that parse RIDs, such as .NET,
/// build request paths from that bit, so it must match the resource type.
fn new_child_of_db_rid(db_rid: &[u8], user: bool) -> Vec<u8> {
    let mut out = new_rid(db_rid, 4);
    let b = &mut out[db_rid.len()];
    if user { *b &= 0x7F } else { *b |= 0x80 }
    out
}

fn etag() -> String {
    format!("\"{}\"", uuid::Uuid::new_v4())
}

fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

fn header_true(req: &ServiceRequest, name: &str) -> bool {
    req.h(name).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn check_id(id: &str) -> Res<()> {
    if id.is_empty() || id.len() > MAX_ID_LEN || id.contains(['/', '\\', '?', '#']) || id.ends_with(' ') {
        return Err(CErr::bad("The input name is invalid. Ensure to provide a unique non-empty string less than '255' characters without '/', '\\\\', '?' or '#'."));
    }
    Ok(())
}

fn unquote(s: &str) -> &str {
    s.trim().trim_start_matches("W/").trim_matches('"')
}

fn etag_matches(header: &str, current: &str) -> bool {
    header.split(',').any(|t| t.trim() == "*" || unquote(t) == unquote(current))
}

fn feed_key(kind: &str) -> &'static str {
    match kind {
        "dbs" => "Databases",
        "colls" => "DocumentCollections",
        "docs" => "Documents",
        "sprocs" => "StoredProcedures",
        "triggers" => "Triggers",
        "udfs" => "UserDefinedFunctions",
        "users" => "Users",
        "permissions" => "Permissions",
        "offers" => "Offers",
        "conflicts" => "Conflicts",
        "pkranges" => "PartitionKeyRanges",
        _ => "Documents",
    }
}

struct Ctx<'a> {
    req: &'a ServiceRequest,
    account: String,
    lsn: u64,
}

impl Ctx<'_> {
    fn body(&self) -> Res<Value> {
        if self.req.body.len() > MAX_DOC_BYTES {
            return Err(CErr::new(StatusCode::PAYLOAD_TOO_LARGE, "RequestEntityTooLarge", "Request size is too large."));
        }
        self.req.body_json().map_err(|e| CErr::bad(format!("The request payload is invalid: {e}")))
    }

    fn read_only(&self) -> bool {
        matches!(self.req.identity, Identity::CosmosKey { read_only: true })
    }

    fn write(&self) -> Res<()> {
        if self.read_only() {
            return Err(CErr::new(StatusCode::FORBIDDEN, "Forbidden", "Request blocked by Auth: the read-only key cannot perform write operations."));
        }
        Ok(())
    }

    fn is_query(&self) -> bool {
        self.req.method == Method::POST && (self.req.h("content-type").is_some_and(|c| c.contains("query+json")) || header_true(self.req, "x-ms-documentdb-isquery"))
    }

    fn max_items(&self) -> usize {
        self.req.h("x-ms-max-item-count").and_then(|v| v.parse::<i64>().ok()).filter(|n| *n > 0).map(|n| n as usize).unwrap_or(DEFAULT_PAGE)
    }

    fn continuation(&self) -> usize {
        self.req.h("x-ms-continuation").and_then(|v| v.trim_matches('"').parse().ok()).unwrap_or(0)
    }

    /// A response with the headers every Cosmos DB response carries.
    fn respond(&self, status: StatusCode, body: Option<&Value>) -> Response {
        let mut r = match body {
            Some(b) => emulator_server::json_response(status, b),
            None => emulator_server::empty(status),
        };
        set_header(&mut r, "content-type", "application/json");
        set_header(&mut r, "x-ms-activity-id", &self.req.request_id);
        set_header(&mut r, "x-ms-request-charge", "1");
        set_header(&mut r, "x-ms-session-token", format!("0:-1#{}", self.lsn.max(1)));
        set_header(&mut r, "lsn", self.lsn.to_string());
        set_header(&mut r, "x-ms-global-committed-lsn", self.lsn.to_string());
        set_header(&mut r, "x-ms-number-of-read-regions", "0");
        set_header(&mut r, "x-ms-schemaversion", "1.18");
        set_header(&mut r, "x-ms-gatewayversion", "version=2.14.0");
        set_header(&mut r, "x-ms-serviceversion", "version=2.14.0.0");
        if let Some(b) = body {
            if let Some(e) = b.get("_etag").and_then(Value::as_str) {
                set_header(&mut r, "etag", e);
            }
        }
        r
    }

    fn feed(&self, kind: &str, rid: &str, items: Vec<Value>) -> Response {
        let skip = self.continuation();
        let max = self.max_items();
        let total = items.len();
        let page: Vec<Value> = items.into_iter().skip(skip).take(max).collect();
        let count = page.len();
        let body = json!({ "_rid": rid, feed_key(kind): page, "_count": count });
        let mut r = self.respond(StatusCode::OK, Some(&body));
        set_header(&mut r, "x-ms-item-count", count.to_string());
        if skip + max < total {
            set_header(&mut r, "x-ms-continuation", (skip + max).to_string());
        }
        r
    }
}

fn run_query(body: &Value, items: &[Value]) -> Res<Vec<Value>> {
    let text = body.get("query").and_then(Value::as_str).ok_or_else(|| CErr::bad("The query is missing."))?;
    let q = query::parse(text).map_err(CErr::bad)?;
    let params = query::params(&body["parameters"]);
    query::execute(&q, items.iter(), &params).map_err(CErr::bad)
}

// ---------------------------------------------------------------------------
// Partition keys.

fn pk_paths(coll: &Value) -> Vec<String> {
    coll["partitionKey"]["paths"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

fn at_path<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = doc;
    for t in path.trim_start_matches('/').split('/') {
        let t = t.trim_matches('"').replace("~1", "/").replace("~0", "~");
        cur = cur.get(&t)?;
    }
    Some(cur)
}

/// The partition key value of a document: a JSON array, `{}` standing for undefined.
fn doc_pk(coll: &Value, doc: &Value) -> Value {
    Value::Array(pk_paths(coll).iter().map(|p| at_path(doc, p).cloned().unwrap_or_else(|| json!({}))).collect())
}

fn pk_key(pk: &Value) -> String {
    query::canonical(&Some(pk.clone()))
}

/// The partition key from the request header, if any.
fn header_pk(req: &ServiceRequest, coll: &Value) -> Res<Option<Value>> {
    let Some(h) = req.h("x-ms-documentdb-partitionkey") else { return Ok(None) };
    let v: Value = serde_json::from_str(h).map_err(|_| CErr::bad(format!("Partition key {h} is invalid.")))?;
    let mut arr = match v {
        Value::Array(a) => a,
        other => vec![other],
    };
    let n = pk_paths(coll).len();
    if arr.is_empty() && n > 0 {
        arr = vec![json!({}); n];
    }
    if arr.len() > n && !(n == 0 && arr.len() == 1 && arr[0] == json!({})) {
        return Err(CErr::bad("Partition key provided either doesn't correspond to definition in the collection or doesn't match partition key field values specified in the document."));
    }
    if n == 0 {
        return Ok(Some(json!([])));
    }
    Ok(Some(Value::Array(arr)))
}

/// The effective-partition-key range a request is scoped to, if any.
fn epk_range(req: &ServiceRequest) -> Option<(String, String)> {
    let start = req.h("x-ms-start-epk")?;
    Some((start.to_string(), req.h("x-ms-end-epk").unwrap_or("").to_string()))
}

/// Whether a document's effective partition key is in the range; containers
/// whose keys cannot be hashed (hash version 1) are not narrowed.
fn doc_in_epk_range(coll: &Value, doc: &Value, start: &str, end: &str) -> bool {
    let pk = doc_pk(coll, doc);
    match epk::effective(coll, pk.as_array().map(Vec::as_slice).unwrap_or(&[])) {
        Some(e) => epk::in_range(&e, start, end),
        None => true,
    }
}

/// Prefix match for hierarchical keys (`[a]` covers `[a, b]`).
fn pk_covers(prefix: &Value, pk: &Value) -> bool {
    match (prefix.as_array(), pk.as_array()) {
        (Some(p), Some(k)) => p.len() <= k.len() && p.iter().zip(k).all(|(a, b)| a == b || (a.is_number() && b.is_number() && a.as_f64() == b.as_f64())),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// TTL and unique keys.

fn effective_ttl(coll: &Value, doc: &Value) -> Option<i64> {
    let default = coll.get("defaultTtl").and_then(Value::as_i64)?;
    let item = doc.get("ttl").and_then(Value::as_i64);
    match item.unwrap_or(default) {
        n if n > 0 => Some(n),
        _ => None,
    }
}

fn purge_expired(c: &mut Container) {
    let now = now_ts();
    let res = c.resource.clone();
    c.docs.retain(|_, d| match effective_ttl(&res, d) {
        Some(ttl) => d["_ts"].as_i64().unwrap_or(now) + ttl > now,
        None => true,
    });
}

fn unique_violation(c: &Container, pk: &str, doc: &Value, except_id: Option<&str>) -> bool {
    let Some(keys) = c.resource["uniqueKeyPolicy"]["uniqueKeys"].as_array() else { return false };
    keys.iter().any(|k| {
        let paths: Vec<&str> = k["paths"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        let tuple = |d: &Value| paths.iter().map(|p| at_path(d, p).cloned()).collect::<Vec<_>>();
        let mine = tuple(doc);
        c.docs.iter().any(|((p, id), other)| p == pk && Some(id.as_str()) != except_id && tuple(other) == mine)
    })
}

// ---------------------------------------------------------------------------
// Resource bodies.

fn db_resource(id: &str, rid: &[u8]) -> Value {
    let r = rid_str(rid);
    json!({ "id": id, "_rid": r, "_self": format!("dbs/{r}/"), "_etag": etag(), "_colls": "colls/", "_users": "users/", "_ts": now_ts() })
}

fn default_indexing() -> Value {
    json!({
        "indexingMode": "consistent",
        "automatic": true,
        "includedPaths": [{ "path": "/*" }],
        "excludedPaths": [{ "path": "/\"_etag\"/?" }],
    })
}

fn coll_resource(db_rid: &[u8], rid: &[u8], body: &Value) -> Res<Value> {
    let mut r = body.clone();
    let obj = r.as_object_mut().ok_or_else(|| CErr::bad("The container definition must be an object."))?;
    for k in ["_rid", "_self", "_etag", "_ts"] {
        obj.remove(k);
    }
    if !obj.get("indexingPolicy").is_some_and(Value::is_object) {
        obj.insert("indexingPolicy".into(), default_indexing());
    }
    match obj.get_mut("partitionKey") {
        Some(Value::Object(pk)) => {
            let paths = pk.get("paths").and_then(Value::as_array).cloned().unwrap_or_default();
            if paths.is_empty() || paths.len() > 3 || paths.iter().any(|p| !p.as_str().is_some_and(|s| s.starts_with('/'))) {
                return Err(CErr::bad("The partition key definition must have one to three paths starting with '/'."));
            }
            let kind = if paths.len() > 1 { "MultiHash" } else { "Hash" };
            pk.entry("kind").or_insert(json!(kind));
            pk.entry("version").or_insert(json!(2));
        }
        _ => {
            obj.insert("partitionKey".into(), json!({ "paths": [], "kind": "Hash" }));
        }
    }
    obj.entry("conflictResolutionPolicy").or_insert(json!({ "mode": "LastWriterWins", "conflictResolutionPath": "/_ts", "conflictResolutionProcedure": "" }));
    obj.entry("geospatialConfig").or_insert(json!({ "type": "Geography" }));
    let (d, c) = (rid_str(db_rid), rid_str(rid));
    obj.insert("_rid".into(), json!(c));
    obj.insert("_ts".into(), json!(now_ts()));
    obj.insert("_self".into(), json!(format!("dbs/{d}/colls/{c}/")));
    obj.insert("_etag".into(), json!(etag()));
    for (k, v) in [("_docs", "docs/"), ("_sprocs", "sprocs/"), ("_triggers", "triggers/"), ("_udfs", "udfs/"), ("_conflicts", "conflicts/")] {
        obj.insert(k.into(), json!(v));
    }
    Ok(r)
}

fn stamp_doc(doc: &mut Value, coll: &Container, rid: &str) {
    let coll_self = coll.resource["_self"].as_str().unwrap_or("").to_string();
    if let Some(o) = doc.as_object_mut() {
        o.shift_remove("_lsn");
        o.insert("_rid".into(), json!(rid));
        o.insert("_self".into(), json!(format!("{coll_self}docs/{rid}/")));
        o.insert("_etag".into(), json!(etag()));
        o.insert("_attachments".into(), json!("attachments/"));
        o.insert("_ts".into(), json!(now_ts()));
    }
}

fn offer_for(link: &str, rid: &str, throughput: Option<i64>, autoscale_max: Option<i64>) -> Value {
    let id = rid_str(&new_rid(&[], 3));
    let mut content = json!({
        "offerThroughput": throughput.unwrap_or_else(|| autoscale_max.map(|m| m / 10).unwrap_or(400)),
        "offerIsRUPerMinuteThroughputEnabled": false,
        "offerMinimumThroughputParameters": { "maxThroughputEverProvisioned": throughput.or(autoscale_max).unwrap_or(400), "maxConsumedStorageEverInKB": 0 },
    });
    if let Some(m) = autoscale_max {
        content["offerAutopilotSettings"] = json!({ "maxThroughput": m, "autoUpgradePolicy": { "throughputPolicy": { "incrementPercent": 0 } } });
    }
    json!({
        "resource": link,
        "offerType": "Invalid",
        "offerResourceId": rid,
        "offerVersion": "V2",
        "content": content,
        "id": id,
        "_rid": id,
        "_self": format!("offers/{id}/"),
        "_etag": etag(),
        "_ts": now_ts(),
    })
}

/// A throughput offer from the creation headers, if requested.
fn requested_offer(req: &ServiceRequest, link: &str, rid: &str) -> Res<Option<Value>> {
    let manual = req.h("x-ms-offer-throughput").map(|v| v.parse::<i64>().map_err(|_| CErr::bad("Invalid throughput."))).transpose()?;
    let auto = match req.h("x-ms-cosmos-offer-autopilot-settings") {
        Some(v) => Some(serde_json::from_str::<Value>(v).ok().and_then(|o| o["maxThroughput"].as_i64()).ok_or_else(|| CErr::bad("Invalid autoscale settings."))?),
        None => None,
    };
    if manual.is_some_and(|t| t < 400) {
        return Err(CErr::bad("The offer throughput must be at least 400 RU/s."));
    }
    if manual.is_none() && auto.is_none() {
        return Ok(None);
    }
    Ok(Some(offer_for(link, rid, manual, auto)))
}

// ---------------------------------------------------------------------------
// The account resource.

fn account_resource(ctx: &Ctx<'_>) -> Value {
    let base = ctx.req.base_url.trim_end_matches('/').to_string() + "/";
    let loc = json!([{ "name": "East US", "databaseAccountEndpoint": base }]);
    json!({
        "_self": "",
        "id": ctx.account,
        "_rid": format!("{}.documents.azure.com", ctx.account),
        "media": "//media/",
        "addresses": "//addresses/",
        "_dbs": "//dbs/",
        "writableLocations": loc,
        "readableLocations": loc,
        "enableMultipleWriteLocations": false,
        "continuousBackupEnabled": false,
        "enableNRegionSynchronousCommit": false,
        "userReplicationPolicy": { "asyncReplication": false, "minReplicaSetSize": 1, "maxReplicasetSize": 4 },
        "userConsistencyPolicy": { "defaultConsistencyLevel": "Session" },
        "systemReplicationPolicy": { "minReplicaSetSize": 1, "maxReplicasetSize": 4 },
        "readPolicy": { "primaryReadCoefficient": 1, "secondaryReadCoefficient": 1 },
        "queryEngineConfiguration": "{\"maxSqlQueryInputLength\":262144,\"maxJoinsPerSqlQuery\":5,\"maxLogicalAndPerSqlQuery\":500,\"maxLogicalOrPerSqlQuery\":500,\"maxUdfRefPerSqlQuery\":10,\"maxInExpressionItemsCount\":16000,\"queryMaxInMemorySortDocumentCount\":500,\"maxQueryRequestTimeoutFraction\":0.9,\"sqlAllowNonFiniteNumbers\":false,\"sqlAllowAggregateFunctions\":true,\"sqlAllowSubQuery\":true,\"sqlAllowScalarSubQuery\":true,\"allowNewKeywords\":true,\"sqlAllowLike\":true,\"sqlAllowGroupByClause\":true,\"maxSpatialQueryCells\":12,\"spatialMaxGeometryPointCount\":256,\"sqlDisableOptimizationFlags\":0,\"sqlAllowTop\":true,\"enableSpatialIndexing\":true}",
    })
}

/// The plan the SDKs ask for before a cross-partition query. Everything runs here
/// over one partition range, so the plan asks the client for nothing more.
fn query_plan() -> Value {
    json!({
        "partitionedQueryExecutionInfoVersion": 2,
        "queryInfo": {
            "distinctType": "None",
            "top": null,
            "offset": null,
            "limit": null,
            "orderBy": [],
            "orderByExpressions": [],
            "groupByExpressions": [],
            "groupByAliases": [],
            "aggregates": [],
            "groupByAliasToAggregateType": {},
            "rewrittenQuery": "",
            "hasSelectValue": false,
            "dCountInfo": null,
            "hasNonStreamingOrderBy": false,
        },
        "queryRanges": [{ "min": "", "max": "FF", "isMinInclusive": true, "isMaxInclusive": false }],
    })
}

// ---------------------------------------------------------------------------
// Dispatch.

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
        "cosmos"
    }

    fn route_keys(&self) -> &'static [RouteKey] {
        &[RouteKey::Cosmos]
    }

    fn auth_requirement(&self, _req: &ServiceRequest) -> AuthRequirement {
        AuthRequirement::Required
    }

    async fn handle(&self, req: ServiceRequest) -> Response {
        let st = self.engine.state::<CosmosState>();
        let mut st = st.lock();
        let name = req.resource();
        let acct = st.account(&name);
        let mut ctx = Ctx { req: &req, account: name.clone(), lsn: acct.lsn };
        let result = dispatch(&mut ctx, acct);
        result.unwrap_or_else(|e| e.into_response(&req))
    }
}

fn find_db<'a>(a: &'a mut Account, id: &str) -> Res<&'a mut Database> {
    a.dbs.iter_mut().find(|d| d.id == id || rid_str(&d.rid) == id).ok_or_else(CErr::not_found)
}

fn find_coll<'a>(d: &'a mut Database, id: &str) -> Res<&'a mut Container> {
    d.colls.iter_mut().find(|c| c.id == id || rid_str(&c.rid) == id).ok_or_else(CErr::not_found)
}

fn dispatch(ctx: &mut Ctx<'_>, acct: &mut Account) -> Res<Response> {
    let segs = ctx.req.segments();
    let s: Vec<&str> = segs.iter().map(String::as_str).collect();
    let m = ctx.req.method.clone();
    match s.as_slice() {
        [] if m == Method::GET || m == Method::HEAD => Ok(ctx.respond(StatusCode::OK, Some(&account_resource(ctx)))),
        ["dbs"] => databases(ctx, acct),
        ["dbs", db] => database(ctx, acct, db),
        ["dbs", db, "colls"] => containers(ctx, acct, db),
        ["dbs", db, "colls", c] => container(ctx, acct, db, c),
        ["dbs", db, "colls", c, "pkranges"] => {
            let d = find_db(acct, db)?;
            let db_rid = rid_str(&d.rid);
            let coll = find_coll(d, c)?;
            let rid = rid_str(&coll.rid);
            let range = json!({ "id": "0", "_rid": format!("{rid}AgAAAAAAAA=="), "_self": format!("dbs/{db_rid}/colls/{rid}/pkranges/0/"), "_etag": "\"00000000-0000-0000-0000-000000000000\"", "minInclusive": "", "maxExclusive": "FF", "ridPrefix": 0, "throughputFraction": 1.0, "status": "online", "parents": [], "_ts": coll.resource["_ts"] });
            // The ranges never change: answer an incremental read of them with 304.
            if ctx.req.h("if-none-match").is_some() && ctx.req.h("a-im").is_some() {
                let mut r = ctx.respond(StatusCode::NOT_MODIFIED, None);
                set_header(&mut r, "etag", "\"1\"");
                return Ok(r);
            }
            let mut r = ctx.feed("pkranges", &rid, vec![range]);
            set_header(&mut r, "etag", "\"1\"");
            Ok(r)
        }
        ["dbs", db, "colls", c, "docs"] => docs(ctx, acct, db, c),
        ["dbs", db, "colls", c, "docs", id] => doc(ctx, acct, db, c, id),
        ["dbs", _, "colls", _, "docs", _, "attachments", ..] => Ok(emulator_server::errors::not_implemented("Cosmos DB", "attachments", &ctx.req.request_id)),
        ["dbs", db, "colls", c, kind @ ("sprocs" | "triggers" | "udfs" | "conflicts")] => coll_children(ctx, acct, db, c, kind, None),
        ["dbs", db, "colls", c, kind @ ("sprocs" | "triggers" | "udfs" | "conflicts"), id] => coll_children(ctx, acct, db, c, kind, Some(id)),
        ["dbs", db, "users"] => users(ctx, acct, db, None),
        ["dbs", db, "users", u] => users(ctx, acct, db, Some(u)),
        ["dbs", db, "users", u, "permissions"] => permissions(ctx, acct, db, u, None),
        ["dbs", db, "users", u, "permissions", p] => permissions(ctx, acct, db, u, Some(p)),
        ["offers"] => offers(ctx, acct, None),
        ["offers", id] => offers(ctx, acct, Some(id)),
        ["dbs", _, "clientencryptionkeys", ..] => Ok(emulator_server::errors::not_implemented("Cosmos DB", "client encryption keys", &ctx.req.request_id)),
        _ => Err(CErr::not_found()),
    }
}

// ---------------------------------------------------------------------------
// Databases.

fn databases(ctx: &mut Ctx<'_>, acct: &mut Account) -> Res<Response> {
    let items: Vec<Value> = acct.dbs.iter().map(|d| d.resource.clone()).collect();
    if ctx.is_query() {
        let r = run_query(&ctx.body()?, &items)?;
        return Ok(ctx.feed("dbs", "", r));
    }
    match ctx.req.method {
        Method::GET => Ok(ctx.feed("dbs", "", items)),
        Method::POST => {
            ctx.write()?;
            let body = ctx.body()?;
            let id = body["id"].as_str().ok_or_else(|| CErr::bad("The database id is required."))?.to_string();
            check_id(&id)?;
            if acct.dbs.iter().any(|d| d.id == id) {
                return Err(CErr::conflict());
            }
            let rid = new_rid(&[], 4);
            let resource = db_resource(&id, &rid);
            if let Some(o) = requested_offer(ctx.req, resource["_self"].as_str().unwrap_or(""), &rid_str(&rid))? {
                acct.offers.push(o);
            }
            acct.dbs.push(Database { id, rid, resource: resource.clone(), colls: vec![], users: vec![], permissions: HashMap::new() });
            Ok(ctx.respond(StatusCode::CREATED, Some(&resource)))
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    }
}

fn database(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str) -> Res<Response> {
    match ctx.req.method {
        Method::GET | Method::HEAD => {
            let d = find_db(acct, db)?;
            if let Some(inm) = ctx.req.h("if-none-match") {
                if etag_matches(inm, d.resource["_etag"].as_str().unwrap_or("")) {
                    return Ok(ctx.respond(StatusCode::NOT_MODIFIED, None));
                }
            }
            Ok(ctx.respond(StatusCode::OK, Some(&d.resource.clone())))
        }
        Method::DELETE => {
            ctx.write()?;
            let idx = acct.dbs.iter().position(|d| d.id == db || rid_str(&d.rid) == db).ok_or_else(CErr::not_found)?;
            let d = acct.dbs.remove(idx);
            let mut links = vec![d.resource["_self"].as_str().unwrap_or("").to_string()];
            links.extend(d.colls.iter().map(|c| c.resource["_self"].as_str().unwrap_or("").to_string()));
            acct.offers.retain(|o| !links.iter().any(|l| o["resource"].as_str() == Some(l)));
            Ok(ctx.respond(StatusCode::NO_CONTENT, None))
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    }
}

// ---------------------------------------------------------------------------
// Containers.

fn containers(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str) -> Res<Response> {
    let is_query = ctx.is_query();
    let method = ctx.req.method.clone();
    let body = if method == Method::POST { Some(ctx.body()?) } else { None };
    let d = find_db(acct, db)?;
    let db_rid = rid_str(&d.rid);
    let items: Vec<Value> = d.colls.iter().map(|c| c.resource.clone()).collect();
    if is_query {
        let r = run_query(body.as_ref().expect("POST"), &items)?;
        return Ok(ctx.feed("colls", &db_rid, r));
    }
    match method {
        Method::GET => Ok(ctx.feed("colls", &db_rid, items)),
        Method::POST => {
            ctx.write()?;
            let body = body.expect("POST");
            let id = body["id"].as_str().ok_or_else(|| CErr::bad("The container id is required."))?.to_string();
            check_id(&id)?;
            if d.colls.iter().any(|c| c.id == id) {
                return Err(CErr::conflict());
            }
            let rid = new_child_of_db_rid(&d.rid, false);
            let resource = coll_resource(&d.rid, &rid, &body)?;
            let offer = requested_offer(ctx.req, resource["_self"].as_str().unwrap_or(""), &rid_str(&rid))?;
            d.colls.push(Container { id, rid, resource: resource.clone(), docs: IndexMap::new(), lsn: 0, children: HashMap::new() });
            if let Some(o) = offer {
                acct.offers.push(o);
            }
            Ok(ctx.respond(StatusCode::CREATED, Some(&resource)))
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    }
}

fn container(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, c: &str) -> Res<Response> {
    let method = ctx.req.method.clone();
    let d = find_db(acct, db)?;
    match method {
        Method::GET | Method::HEAD => {
            let coll = find_coll(d, c)?;
            if let Some(inm) = ctx.req.h("if-none-match") {
                if etag_matches(inm, coll.resource["_etag"].as_str().unwrap_or("")) {
                    return Ok(ctx.respond(StatusCode::NOT_MODIFIED, None));
                }
            }
            let mut r = ctx.respond(StatusCode::OK, Some(&coll.resource.clone()));
            set_header(&mut r, "x-ms-alt-content-path", format!("dbs/{}", d.id));
            set_header(&mut r, "x-ms-content-path", rid_str(&d.rid));
            Ok(r)
        }
        Method::PUT => {
            ctx.write()?;
            let body = ctx.body()?;
            let db_rid = d.rid.clone();
            let coll = find_coll(d, c)?;
            if let Some(im) = ctx.req.h("if-match") {
                if !etag_matches(im, coll.resource["_etag"].as_str().unwrap_or("")) {
                    return Err(CErr::precondition());
                }
            }
            let mut next = coll_resource(&db_rid, &coll.rid, &body)?;
            if next["partitionKey"]["paths"] != coll.resource["partitionKey"]["paths"] {
                return Err(CErr::bad("The partition key of a container cannot be changed."));
            }
            next["partitionKey"] = coll.resource["partitionKey"].clone();
            coll.resource = next.clone();
            Ok(ctx.respond(StatusCode::OK, Some(&next)))
        }
        Method::DELETE => {
            ctx.write()?;
            let idx = d.colls.iter().position(|x| x.id == c || rid_str(&x.rid) == c).ok_or_else(CErr::not_found)?;
            let coll = d.colls.remove(idx);
            let link = coll.resource["_self"].as_str().unwrap_or("").to_string();
            acct.offers.retain(|o| o["resource"].as_str() != Some(&link));
            Ok(ctx.respond(StatusCode::NO_CONTENT, None))
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    }
}

// ---------------------------------------------------------------------------
// Items.

/// Store a document as created or replaced; returns the stored version.
fn store_doc(acct_lsn: &mut u64, coll: &mut Container, pk: &str, id: &str, mut doc: Value, rid: Option<String>) -> Value {
    let rid = rid.unwrap_or_else(|| rid_str(&new_rid(&coll.rid, 8)));
    stamp_doc(&mut doc, coll, &rid);
    *acct_lsn += 1;
    coll.lsn = *acct_lsn;
    doc["_lsn_internal"] = json!(coll.lsn);
    coll.docs.shift_remove(&(pk.to_string(), id.to_string()));
    coll.docs.insert((pk.to_string(), id.to_string()), doc.clone());
    strip_internal(doc)
}

fn strip_internal(mut doc: Value) -> Value {
    if let Some(o) = doc.as_object_mut() {
        o.shift_remove("_lsn_internal");
    }
    doc
}

/// Validate a document body and work out its partition key.
fn prepare_doc(ctx: &Ctx<'_>, coll: &Container, body: Value) -> Res<(Value, String, String)> {
    if !body.is_object() {
        return Err(CErr::bad("The document body must be a JSON object."));
    }
    let id = body["id"].as_str().ok_or_else(|| CErr::bad("The input content is invalid because the required properties - 'id; ' - are missing"))?.to_string();
    check_id(&id)?;
    let pk = doc_pk(&coll.resource, &body);
    if let Some(h) = header_pk(ctx.req, &coll.resource)? {
        if pk_key(&h) != pk_key(&pk) && !pk_paths(&coll.resource).is_empty() {
            return Err(CErr::bad("PartitionKey extracted from document doesn't match the one specified in the header. Learn more: https://aka.ms/CosmosDB/sql/errors/wrong-pk-value"));
        }
    }
    Ok((body, pk_key(&pk), id))
}

fn doc_response(ctx: &Ctx<'_>, status: StatusCode, doc: &Value) -> Response {
    let minimal = ctx.req.h("prefer").is_some_and(|p| p.contains("return=minimal"));
    let mut r = if minimal {
        let mut r = ctx.respond(status, None);
        if let Some(e) = doc.get("_etag").and_then(Value::as_str) {
            set_header(&mut r, "etag", e);
        }
        r
    } else {
        ctx.respond(status, Some(doc))
    };
    set_header(&mut r, "x-ms-documentdb-partitionkeyrangeid", "0");
    r
}

fn docs(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, c: &str) -> Res<Response> {
    let method = ctx.req.method.clone();
    let is_query = ctx.is_query();
    let body = if method == Method::POST { Some(ctx.body()?) } else { None };
    let mut lsn = acct.lsn;
    let d = find_db(acct, db)?;
    let coll = find_coll(d, c)?;
    purge_expired(coll);
    let coll_rid = rid_str(&coll.rid);
    if is_query && header_true(ctx.req, "x-ms-cosmos-is-query-plan-request") {
        let b = body.as_ref().expect("POST");
        // Parse now, so syntax errors surface as they would from the service.
        query::parse(b["query"].as_str().unwrap_or("")).map_err(CErr::bad)?;
        return Ok(ctx.respond(StatusCode::OK, Some(&query_plan())));
    }
    let scope_pk = header_pk(ctx.req, &coll.resource)?;
    let epk_range = epk_range(ctx.req);
    let in_scope = |d: &Value| {
        scope_pk.as_ref().is_none_or(|p| pk_covers(p, &doc_pk(&coll.resource, d)))
            && epk_range.as_ref().is_none_or(|(s, e)| doc_in_epk_range(&coll.resource, d, s, e))
    };
    if is_query {
        let items: Vec<Value> = coll.docs.values().filter(|d| in_scope(d)).cloned().map(strip_internal).collect();
        let r = run_query(body.as_ref().expect("POST"), &items)?;
        let mut resp = ctx.feed("docs", &coll_rid, r);
        set_header(&mut resp, "x-ms-documentdb-partitionkeyrangeid", "0");
        return Ok(resp);
    }
    match method {
        Method::GET => {
            if ctx.req.h("a-im").is_some_and(|v| v.eq_ignore_ascii_case("incremental feed")) {
                return change_feed(ctx, coll, &scope_pk, &epk_range);
            }
            let items: Vec<Value> = coll.docs.values().filter(|d| in_scope(d)).cloned().map(strip_internal).collect();
            Ok(ctx.feed("docs", &coll_rid, items))
        }
        Method::POST if header_true(ctx.req, "x-ms-cosmos-is-batch-request") => {
            ctx.write()?;
            let r = batch(ctx, &mut lsn, coll, body.expect("POST"));
            acct.lsn = lsn;
            ctx.lsn = lsn;
            r
        }
        Method::POST => {
            ctx.write()?;
            let (doc, pk, id) = prepare_doc(ctx, coll, body.expect("POST"))?;
            let upsert = header_true(ctx.req, "x-ms-documentdb-is-upsert");
            let existing = coll.docs.get(&(pk.clone(), id.clone())).cloned();
            if existing.is_some() && !upsert {
                return Err(CErr::conflict());
            }
            if let (Some(im), Some(e)) = (ctx.req.h("if-match"), &existing) {
                if !etag_matches(im, e["_etag"].as_str().unwrap_or("")) {
                    return Err(CErr::precondition());
                }
            }
            if unique_violation(coll, &pk, &doc, existing.as_ref().map(|_| id.as_str())) {
                return Err(CErr::new(StatusCode::CONFLICT, "Conflict", "Unique index constraint violation."));
            }
            let rid = existing.as_ref().and_then(|e| e["_rid"].as_str().map(str::to_string));
            let stored = store_doc(&mut lsn, coll, &pk, &id, doc, rid);
            acct.lsn = lsn;
            ctx.lsn = lsn;
            Ok(doc_response(ctx, if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED }, &stored))
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    }
}

fn change_feed(ctx: &Ctx<'_>, coll: &Container, scope: &Option<Value>, range: &Option<(String, String)>) -> Res<Response> {
    let since: u64 = match ctx.req.h("if-none-match") {
        Some("*") => coll.lsn,
        Some(t) => unquote(t).parse().unwrap_or(0),
        None => 0,
    };
    let since_ts = ctx.req.h("if-modified-since").and_then(parse_rfc1123).map(|t| t.timestamp());
    let mut changed: Vec<&Value> = coll
        .docs
        .values()
        .filter(|d| d["_lsn_internal"].as_u64().unwrap_or(0) > since)
        .filter(|d| since_ts.is_none_or(|t| d["_ts"].as_i64().unwrap_or(0) >= t))
        .filter(|d| scope.as_ref().is_none_or(|p| pk_covers(p, &doc_pk(&coll.resource, d))))
        .filter(|d| range.as_ref().is_none_or(|(st, e)| doc_in_epk_range(&coll.resource, d, st, e)))
        .collect();
    changed.sort_by_key(|d| d["_lsn_internal"].as_u64().unwrap_or(0));
    let max = ctx.max_items();
    let page: Vec<Value> = changed
        .iter()
        .take(max)
        .map(|d| {
            let mut v = (*d).clone();
            let l = v["_lsn_internal"].clone();
            v["_lsn"] = l;
            strip_internal(v)
        })
        .collect();
    let next = page.last().and_then(|d| d["_lsn"].as_u64()).unwrap_or(since);
    let tag = format!("\"{next}\"");
    if page.is_empty() {
        let mut r = ctx.respond(StatusCode::NOT_MODIFIED, None);
        set_header(&mut r, "etag", &tag);
        set_header(&mut r, "x-ms-item-count", "0");
        return Ok(r);
    }
    let count = page.len();
    let body = json!({ "_rid": rid_str(&coll.rid), "Documents": page, "_count": count });
    let mut r = ctx.respond(StatusCode::OK, Some(&body));
    set_header(&mut r, "etag", &tag);
    set_header(&mut r, "x-ms-item-count", count.to_string());
    set_header(&mut r, "x-ms-documentdb-partitionkeyrangeid", "0");
    Ok(r)
}

fn doc(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, c: &str, id: &str) -> Res<Response> {
    let method = ctx.req.method.clone();
    let body = if matches!(method, Method::PUT | Method::PATCH | Method::POST) { Some(ctx.body()?) } else { None };
    let mut lsn = acct.lsn;
    let d = find_db(acct, db)?;
    let coll = find_coll(d, c)?;
    purge_expired(coll);
    let pk = match header_pk(ctx.req, &coll.resource)? {
        Some(p) => pk_key(&p),
        None if pk_paths(&coll.resource).is_empty() => pk_key(&json!([])),
        None => return Err(CErr::bad("The partition key supplied in x-ms-partitionkey header has fewer components than defined in the the collection.")),
    };
    let key = (pk.clone(), id.to_string());
    let existing = coll.docs.get(&key).cloned();
    let check_match = |cur: &Value| -> Res<()> {
        if let Some(im) = ctx.req.h("if-match") {
            if !etag_matches(im, cur["_etag"].as_str().unwrap_or("")) {
                return Err(CErr::precondition());
            }
        }
        Ok(())
    };
    let result = match method {
        Method::GET | Method::HEAD => {
            let cur = existing.ok_or_else(CErr::not_found)?;
            if let Some(inm) = ctx.req.h("if-none-match") {
                if etag_matches(inm, cur["_etag"].as_str().unwrap_or("")) {
                    let mut r = ctx.respond(StatusCode::NOT_MODIFIED, None);
                    set_header(&mut r, "etag", cur["_etag"].as_str().unwrap_or(""));
                    return Ok(r);
                }
            }
            Ok(doc_response(ctx, StatusCode::OK, &strip_internal(cur)))
        }
        Method::PUT => {
            ctx.write()?;
            let cur = existing.ok_or_else(CErr::not_found)?;
            check_match(&cur)?;
            let (doc, new_pk, new_id) = prepare_doc(ctx, coll, body.expect("PUT"))?;
            if new_pk != pk {
                return Err(CErr::bad("Replacing the partition key of an item is not allowed."));
            }
            if new_id != id {
                if coll.docs.contains_key(&(pk.clone(), new_id.clone())) {
                    return Err(CErr::conflict());
                }
                coll.docs.shift_remove(&key);
            }
            if unique_violation(coll, &pk, &doc, Some(id)) {
                return Err(CErr::new(StatusCode::CONFLICT, "Conflict", "Unique index constraint violation."));
            }
            let stored = store_doc(&mut lsn, coll, &pk, &new_id, doc, cur["_rid"].as_str().map(str::to_string));
            Ok(doc_response(ctx, StatusCode::OK, &stored))
        }
        Method::PATCH => {
            ctx.write()?;
            let cur = existing.ok_or_else(CErr::not_found)?;
            check_match(&cur)?;
            let b = body.expect("PATCH");
            let stored = patch_doc(coll, &mut lsn, &pk, id, &cur, &b)?;
            Ok(doc_response(ctx, StatusCode::OK, &stored))
        }
        Method::DELETE => {
            ctx.write()?;
            let cur = existing.ok_or_else(CErr::not_found)?;
            check_match(&cur)?;
            coll.docs.shift_remove(&key);
            lsn += 1;
            coll.lsn = lsn;
            let mut r = ctx.respond(StatusCode::NO_CONTENT, None);
            set_header(&mut r, "x-ms-documentdb-partitionkeyrangeid", "0");
            Ok(r)
        }
        _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
    };
    acct.lsn = lsn;
    result
}

fn patch_doc(coll: &mut Container, lsn: &mut u64, pk: &str, id: &str, cur: &Value, body: &Value) -> Res<Value> {
    let ops = body["operations"].as_array().cloned().unwrap_or_default();
    if let Some(cond) = body.get("condition").and_then(Value::as_str) {
        let q = query::parse(&format!("SELECT * {cond}")).map_err(CErr::bad)?;
        let hit = query::execute(&q, std::iter::once(&strip_internal(cur.clone())), &HashMap::new()).map_err(CErr::bad)?;
        if hit.is_empty() {
            return Err(CErr::precondition());
        }
    }
    for op in &ops {
        let path = op["path"].as_str().unwrap_or("");
        if ["/id", "/_rid", "/_self", "/_etag", "/_ts", "/_attachments"].contains(&path) || pk_paths(&coll.resource).iter().any(|p| path == p || p.starts_with(&format!("{path}/"))) {
            return Err(CErr::bad(format!("The patch path '{path}' cannot be updated: it is the id, a system property or the partition key.")));
        }
    }
    let next = patch::apply(&strip_internal(cur.clone()), &ops).map_err(CErr::bad)?;
    if unique_violation(coll, pk, &next, Some(id)) {
        return Err(CErr::new(StatusCode::CONFLICT, "Conflict", "Unique index constraint violation."));
    }
    Ok(store_doc(lsn, coll, pk, id, next, cur["_rid"].as_str().map(str::to_string)))
}

/// Transactional batch: all operations or none.
fn batch(ctx: &Ctx<'_>, lsn: &mut u64, coll: &mut Container, body: Value) -> Res<Response> {
    let ops = body.as_array().cloned().ok_or_else(|| CErr::bad("The batch request must be an array of operations."))?;
    if ops.is_empty() || ops.len() > 100 {
        return Err(CErr::bad("A batch must have between 1 and 100 operations."));
    }
    let pk = header_pk(ctx.req, &coll.resource)?.map(|p| pk_key(&p)).unwrap_or_else(|| pk_key(&json!([])));
    let snapshot = coll.clone();
    let saved_lsn = *lsn;
    let mut results = vec![];
    let mut failed: Option<usize> = None;
    for (i, op) in ops.iter().enumerate() {
        let kind = op["operationType"].as_str().unwrap_or("");
        let id = op["id"].as_str().or_else(|| op["resourceBody"]["id"].as_str()).unwrap_or("").to_string();
        let key = (pk.clone(), id.clone());
        let cur = coll.docs.get(&key).cloned();
        let if_match = op.get("ifMatch").and_then(Value::as_str);
        let if_none = op.get("ifNoneMatch").and_then(Value::as_str);
        let outcome: Result<(u16, Option<Value>), u16> = (|| {
            if let (Some(im), Some(c)) = (if_match, &cur) {
                if !etag_matches(im, c["_etag"].as_str().unwrap_or("")) {
                    return Err(412);
                }
            }
            if if_match.is_some() && cur.is_none() {
                return Err(404);
            }
            match kind {
                "Read" => {
                    let c = cur.clone().ok_or(404u16)?;
                    if if_none.is_some_and(|t| etag_matches(t, c["_etag"].as_str().unwrap_or(""))) {
                        return Ok((304, None));
                    }
                    Ok((200, Some(strip_internal(c))))
                }
                "Delete" => {
                    cur.as_ref().ok_or(404u16)?;
                    coll.docs.shift_remove(&key);
                    *lsn += 1;
                    Ok((204, None))
                }
                "Create" | "Upsert" | "Replace" => {
                    let doc = op["resourceBody"].clone();
                    let doc_id = doc["id"].as_str().ok_or(400u16)?.to_string();
                    if check_id(&doc_id).is_err() || pk_key(&doc_pk(&coll.resource, &doc)) != pk {
                        return Err(400);
                    }
                    let k = (pk.clone(), doc_id.clone());
                    let existing = coll.docs.get(&k).cloned();
                    match (kind, &existing) {
                        ("Create", Some(_)) => return Err(409),
                        ("Replace", None) => return Err(404),
                        _ => {}
                    }
                    if unique_violation(coll, &pk, &doc, existing.as_ref().map(|_| doc_id.as_str())) {
                        return Err(409);
                    }
                    let rid = existing.as_ref().and_then(|e| e["_rid"].as_str().map(str::to_string));
                    let stored = store_doc(lsn, coll, &pk, &doc_id, doc, rid);
                    Ok((if existing.is_some() { 200 } else { 201 }, Some(stored)))
                }
                "Patch" => {
                    let c = cur.clone().ok_or(404u16)?;
                    match patch_doc(coll, lsn, &pk, &id, &c, &op["resourceBody"]) {
                        Ok(v) => Ok((200, Some(v))),
                        Err(e) => Err(e.status.as_u16()),
                    }
                }
                _ => Err(400),
            }
        })();
        match outcome {
            Ok((status, body)) => {
                let mut r = json!({ "statusCode": status, "requestCharge": 1.0 });
                if let Some(b) = body {
                    r["eTag"] = b["_etag"].clone();
                    r["resourceBody"] = b;
                }
                results.push(r);
            }
            Err(status) => {
                failed = Some(i);
                results.push(json!({ "statusCode": status, "requestCharge": 1.0 }));
                break;
            }
        }
    }
    if let Some(i) = failed {
        *coll = snapshot;
        *lsn = saved_lsn;
        let failing = results[i]["statusCode"].clone();
        let all: Vec<Value> = (0..ops.len()).map(|j| if j == i { json!({ "statusCode": failing, "requestCharge": 1.0 }) } else { json!({ "statusCode": 424, "requestCharge": 1.0 }) }).collect();
        let mut r = ctx.respond(StatusCode::MULTI_STATUS, Some(&Value::Array(all)));
        set_header(&mut r, "x-ms-documentdb-partitionkeyrangeid", "0");
        return Ok(r);
    }
    coll.lsn = *lsn;
    let mut r = ctx.respond(StatusCode::OK, Some(&Value::Array(results)));
    set_header(&mut r, "x-ms-documentdb-partitionkeyrangeid", "0");
    Ok(r)
}

// ---------------------------------------------------------------------------
// Stored procedures, triggers, UDFs, conflicts, users, permissions, offers.

fn child_resource(parent_self: &str, kind: &str, body: &Value, rid: &str) -> Value {
    let mut r = body.clone();
    r["_rid"] = json!(rid);
    r["_self"] = json!(format!("{parent_self}{kind}/{rid}/"));
    r["_etag"] = json!(etag());
    r["_ts"] = json!(now_ts());
    r
}

/// CRUD and query over a list of simple resources.
fn simple_resources(ctx: &Ctx<'_>, kind: &str, parent_self: &str, parent_rid: &[u8], list: &mut Vec<Value>, id: Option<&str>, extra: impl Fn(&mut Value)) -> Res<Response> {
    let method = ctx.req.method.clone();
    match id {
        None => {
            if ctx.is_query() {
                let r = run_query(&ctx.body()?, list)?;
                return Ok(ctx.feed(kind, &rid_str(parent_rid), r));
            }
            match method {
                Method::GET => Ok(ctx.feed(kind, &rid_str(parent_rid), list.clone())),
                Method::POST => {
                    ctx.write()?;
                    let body = ctx.body()?;
                    let rid_id = body["id"].as_str().ok_or_else(|| CErr::bad("The id is required."))?.to_string();
                    check_id(&rid_id)?;
                    if list.iter().any(|x| x["id"] == rid_id) {
                        return Err(CErr::conflict());
                    }
                    let mut r = child_resource(parent_self, kind, &body, &rid_str(&if kind == "users" { new_child_of_db_rid(parent_rid, true) } else { new_rid(parent_rid, 8) }));
                    extra(&mut r);
                    list.push(r.clone());
                    Ok(ctx.respond(StatusCode::CREATED, Some(&r)))
                }
                _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
            }
        }
        Some(id) => {
            let idx = list.iter().position(|x| x["id"] == id || x["_rid"] == id).ok_or_else(CErr::not_found)?;
            match method {
                Method::GET | Method::HEAD => Ok(ctx.respond(StatusCode::OK, Some(&list[idx].clone()))),
                Method::PUT => {
                    ctx.write()?;
                    let body = ctx.body()?;
                    if let Some(im) = ctx.req.h("if-match") {
                        if !etag_matches(im, list[idx]["_etag"].as_str().unwrap_or("")) {
                            return Err(CErr::precondition());
                        }
                    }
                    let rid = list[idx]["_rid"].as_str().unwrap_or("").to_string();
                    let mut r = child_resource(parent_self, kind, &body, &rid);
                    extra(&mut r);
                    list[idx] = r.clone();
                    Ok(ctx.respond(StatusCode::OK, Some(&r)))
                }
                Method::DELETE => {
                    ctx.write()?;
                    list.remove(idx);
                    Ok(ctx.respond(StatusCode::NO_CONTENT, None))
                }
                Method::POST if kind == "sprocs" => Ok(emulator_server::errors::not_implemented("Cosmos DB", "stored procedure execution (JavaScript)", &ctx.req.request_id)),
                _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
            }
        }
    }
}

fn coll_children(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, c: &str, kind: &str, id: Option<&str>) -> Res<Response> {
    let d = find_db(acct, db)?;
    let coll = find_coll(d, c)?;
    let parent_self = coll.resource["_self"].as_str().unwrap_or("").to_string();
    let rid = coll.rid.clone();
    let key: &'static str = match kind {
        "sprocs" => "sprocs",
        "triggers" => "triggers",
        "udfs" => "udfs",
        _ => "conflicts",
    };
    if key == "conflicts" && ctx.req.method != Method::GET && !ctx.is_query() {
        return Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "Conflicts cannot be created."));
    }
    let list = coll.children.entry(key).or_default();
    simple_resources(ctx, kind, &parent_self, &rid, list, id, |_| {})
}

fn users(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, id: Option<&str>) -> Res<Response> {
    let d = find_db(acct, db)?;
    let parent_self = d.resource["_self"].as_str().unwrap_or("").to_string();
    let rid = d.rid.clone();
    let deleting = ctx.req.method == Method::DELETE;
    let r = simple_resources(ctx, "users", &parent_self, &rid, &mut d.users, id, |u| {
        u["_permissions"] = json!("permissions/");
    })?;
    if deleting {
        if let Some(u) = id {
            d.permissions.remove(u);
        }
    }
    Ok(r)
}

fn permissions(ctx: &mut Ctx<'_>, acct: &mut Account, db: &str, user: &str, id: Option<&str>) -> Res<Response> {
    let d = find_db(acct, db)?;
    let u = d.users.iter().find(|x| x["id"] == user || x["_rid"] == user).cloned().ok_or_else(CErr::not_found)?;
    let parent_self = u["_self"].as_str().unwrap_or("").to_string();
    let rid = d.rid.clone();
    let list = d.permissions.entry(u["id"].as_str().unwrap_or("").to_string()).or_default();
    simple_resources(ctx, "permissions", &parent_self, &rid, list, id, |p| {
        // Resource tokens are issued but not accepted: see the README's list of gaps.
        p["_token"] = json!(format!("type=resource&ver=1&sig={}", uuid::Uuid::new_v4().simple()));
    })
}

fn offers(ctx: &mut Ctx<'_>, acct: &mut Account, id: Option<&str>) -> Res<Response> {
    match id {
        None => {
            if ctx.is_query() {
                let r = run_query(&ctx.body()?, &acct.offers)?;
                return Ok(ctx.feed("offers", "", r));
            }
            Ok(ctx.feed("offers", "", acct.offers.clone()))
        }
        Some(id) => {
            let idx = acct.offers.iter().position(|o| o["id"] == id || o["_rid"] == id).ok_or_else(CErr::not_found)?;
            match ctx.req.method {
                Method::GET => Ok(ctx.respond(StatusCode::OK, Some(&acct.offers[idx].clone()))),
                Method::PUT => {
                    ctx.write()?;
                    let body = ctx.body()?;
                    let cur = &mut acct.offers[idx];
                    if let Some(t) = body["content"]["offerThroughput"].as_i64() {
                        if t < 400 && body["content"]["offerAutopilotSettings"].is_null() {
                            return Err(CErr::bad("The offer throughput must be at least 400 RU/s."));
                        }
                        cur["content"]["offerThroughput"] = json!(t);
                    }
                    if let Some(m) = body["content"]["offerAutopilotSettings"]["maxThroughput"].as_i64() {
                        cur["content"]["offerAutopilotSettings"] = json!({ "maxThroughput": m, "autoUpgradePolicy": { "throughputPolicy": { "incrementPercent": 0 } } });
                        cur["content"]["offerThroughput"] = json!(m / 10);
                    }
                    cur["_etag"] = json!(etag());
                    cur["_ts"] = json!(now_ts());
                    Ok(ctx.respond(StatusCode::OK, Some(&cur.clone())))
                }
                _ => Err(CErr::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The method is not allowed here.")),
            }
        }
    }
}

/// Create a database (and container) on behalf of the ARM hook.
pub fn ensure_database(acct: &mut Account, id: &str, throughput: Option<i64>, autoscale: Option<i64>) -> Value {
    if let Some(d) = acct.dbs.iter().find(|d| d.id == id) {
        return d.resource.clone();
    }
    let rid = new_rid(&[], 4);
    let resource = db_resource(id, &rid);
    if throughput.is_some() || autoscale.is_some() {
        acct.offers.push(offer_for(resource["_self"].as_str().unwrap_or(""), &rid_str(&rid), throughput, autoscale));
    }
    acct.dbs.push(Database { id: id.to_string(), rid, resource: resource.clone(), colls: vec![], users: vec![], permissions: HashMap::new() });
    resource
}

pub fn ensure_container(acct: &mut Account, db: &str, body: &Value, throughput: Option<i64>, autoscale: Option<i64>) -> Result<Value, String> {
    let id = body["id"].as_str().ok_or("The container id is required.")?.to_string();
    ensure_database(acct, db, None, None);
    let d = acct.dbs.iter_mut().find(|d| d.id == db).expect("ensured");
    if let Some(c) = d.colls.iter_mut().find(|c| c.id == id) {
        let mut next = coll_resource(&d.rid, &c.rid, body).map_err(|e| e.message)?;
        next["partitionKey"] = c.resource["partitionKey"].clone();
        c.resource = next.clone();
        return Ok(next);
    }
    let rid = new_child_of_db_rid(&d.rid, false);
    let resource = coll_resource(&d.rid, &rid, body).map_err(|e| e.message)?;
    d.colls.push(Container { id, rid: rid.clone(), resource: resource.clone(), docs: IndexMap::new(), lsn: 0, children: HashMap::new() });
    if throughput.is_some() || autoscale.is_some() {
        acct.offers.push(offer_for(resource["_self"].as_str().unwrap_or(""), &rid_str(&rid), throughput, autoscale));
    }
    Ok(resource)
}
