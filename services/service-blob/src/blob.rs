// SPDX-License-Identifier: CC0-1.0

//! Operations on one blob.

use crate::model::{Blob, CopyInfo, HttpProps, Kind};
use crate::{bad_header, invalid_query, missing_header, not_found_blob, not_found_container, unsupported_op, Result, Service};
use bytes::Bytes;
use emulator_server::util::{self, b64, b64_decode, rfc1123};
use emulator_server::{set_header, Response, ServiceRequest};
use http::{Method, StatusCode};
use md5::{Digest, Md5};
use std::collections::BTreeMap;
use storage_common::{self as sc, Denied, Need};

const PAGE: u64 = 512;
const MAX_BLOCK_ID_BYTES: usize = 64;
const MAX_APPEND_BLOCKS: u32 = 50_000;

pub fn md5_b64(data: &[u8]) -> String {
    b64(Md5::digest(data))
}

fn invalid_range(size: u64) -> Denied {
    let _ = size;
    Denied::new(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidRange", "The range specified is invalid for the current size of the resource.")
}

fn invalid_page_range() -> Denied {
    Denied::new(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidPageRange", "The page range specified is invalid.")
}

fn invalid_blob_type() -> Denied {
    Denied::new(StatusCode::CONFLICT, "InvalidBlobType", "The blob type is invalid for this operation.")
}

fn archived() -> Denied {
    Denied::new(StatusCode::CONFLICT, "BlobArchived", "This operation is not permitted on an archived blob.")
}

fn not_implemented(what: &str) -> Denied {
    Denied::new(StatusCode::NOT_IMPLEMENTED, "NotImplemented", format!("The Azure emulator does not implement {what} for Blob Storage yet."))
}

/// `bytes=s-e` / `bytes=s-`.
pub fn parse_range(v: &str) -> Option<(u64, Option<u64>)> {
    let r = v.trim().strip_prefix("bytes=")?;
    let (s, e) = r.split_once('-')?;
    let s: u64 = s.trim().parse().ok()?;
    let e = if e.trim().is_empty() { None } else { Some(e.trim().parse::<u64>().ok()?) };
    if e.is_some_and(|e| e < s) {
        return None;
    }
    Some((s, e))
}

fn request_range(req: &ServiceRequest) -> Option<&str> {
    req.h("x-ms-range").or_else(|| req.h("range"))
}

fn validate_md5(req: &ServiceRequest, data: &[u8]) -> Result<String> {
    let md5 = md5_b64(data);
    if let Some(given) = req.h("content-md5") {
        if given != md5 {
            return Err(Denied::new(
                StatusCode::BAD_REQUEST,
                "Md5Mismatch",
                format!("The MD5 value specified in the request did not match with the MD5 value calculated by the server. Specified: {given}, calculated: {md5}."),
            ));
        }
    }
    Ok(md5)
}

fn http_props_from(req: &ServiceRequest) -> HttpProps {
    let h = |n: &str| req.h(n).map(str::to_string);
    HttpProps {
        content_type: Some(h("x-ms-blob-content-type").unwrap_or_else(|| "application/octet-stream".into())),
        content_encoding: h("x-ms-blob-content-encoding"),
        content_language: h("x-ms-blob-content-language"),
        content_disposition: h("x-ms-blob-content-disposition"),
        cache_control: h("x-ms-blob-cache-control"),
        content_md5: h("x-ms-blob-content-md5"),
    }
}

fn has_http_headers(req: &ServiceRequest) -> bool {
    ["x-ms-blob-content-type", "x-ms-blob-content-encoding", "x-ms-blob-content-language", "x-ms-blob-content-disposition", "x-ms-blob-cache-control", "x-ms-blob-content-md5"]
        .iter()
        .any(|h| req.h(h).is_some())
}

/// Tags from `x-ms-tags` (`k=v&k2=v2`).
fn tags_from_header(req: &ServiceRequest) -> Result<Option<BTreeMap<String, String>>> {
    let Some(h) = req.h("x-ms-tags") else { return Ok(None) };
    let tags: BTreeMap<String, String> = form_urlencoded::parse(h.as_bytes()).into_owned().collect();
    validate_tags(&tags)?;
    Ok(Some(tags))
}

pub fn validate_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || " +-./:=_".contains(c);
    let invalid = || Denied::new(StatusCode::BAD_REQUEST, "InvalidTag", "The tags specified are invalid. It contains characters that are not permitted.");
    if tags.len() > 10 {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "TooManyTags", "The number of tags specified exceeds the maximum permissible limit."));
    }
    for (k, v) in tags {
        if k.is_empty() || k.len() > 128 || v.len() > 256 || !k.chars().all(ok_char) || !v.chars().all(ok_char) {
            return Err(invalid());
        }
    }
    Ok(())
}

pub fn tags_xml(tags: &BTreeMap<String, String>) -> String {
    let mut w = emulator_server::xml::XmlWriter::new();
    w.open("Tags").open("TagSet");
    for (k, v) in tags {
        w.open("Tag").elem("Key", k).elem("Value", v).close();
    }
    w.close().close();
    w.finish()
}

fn tier_valid(t: &str) -> Option<&'static str> {
    match t.to_ascii_lowercase().as_str() {
        "hot" => Some("Hot"),
        "cool" => Some("Cool"),
        "cold" => Some("Cold"),
        "archive" => Some("Archive"),
        _ => None,
    }
}

fn snapshot_stamp() -> String {
    util::iso8601(util::now())
}

/// Headers of `Get Blob` / `Get Blob Properties`.
pub fn blob_headers(r: &mut Response, b: &Blob) {
    set_header(r, "etag", &b.etag);
    set_header(r, "last-modified", rfc1123(b.last_modified));
    set_header(r, "x-ms-creation-time", rfc1123(b.created));
    set_header(r, "x-ms-blob-type", b.kind.as_str());
    set_header(r, "content-type", b.http.content_type.as_deref().unwrap_or("application/octet-stream"));
    if let Some(v) = &b.http.content_encoding {
        set_header(r, "content-encoding", v);
    }
    if let Some(v) = &b.http.content_language {
        set_header(r, "content-language", v);
    }
    if let Some(v) = &b.http.content_disposition {
        set_header(r, "content-disposition", v);
    }
    if let Some(v) = &b.http.cache_control {
        set_header(r, "cache-control", v);
    }
    let (state, status, duration) = b.lease.headers();
    set_header(r, "x-ms-lease-state", state);
    set_header(r, "x-ms-lease-status", status);
    if let Some(d) = duration {
        set_header(r, "x-ms-lease-duration", d);
    }
    set_header(r, "x-ms-server-encrypted", "true");
    set_header(r, "accept-ranges", "bytes");
    sc::set_metadata_headers(r, &b.meta);
    if !b.tags.is_empty() {
        set_header(r, "x-ms-tag-count", b.tags.len().to_string());
    }
    match b.kind {
        Kind::Block => {
            let (tier, inferred) = b.tier();
            set_header(r, "x-ms-access-tier", tier);
            if inferred {
                set_header(r, "x-ms-access-tier-inferred", "true");
            }
            if let Some(t) = b.tier_changed {
                set_header(r, "x-ms-access-tier-change-time", rfc1123(t));
            }
        }
        Kind::Page => set_header(r, "x-ms-blob-sequence-number", b.sequence_number.to_string()),
        Kind::Append => {
            set_header(r, "x-ms-blob-committed-block-count", b.append_count.to_string());
            set_header(r, "x-ms-blob-sealed", if b.sealed { "true" } else { "false" });
        }
    }
    if let Some(c) = &b.copy {
        set_header(r, "x-ms-copy-id", &c.id);
        set_header(r, "x-ms-copy-source", &c.source);
        set_header(r, "x-ms-copy-status", &c.status);
        set_header(r, "x-ms-copy-progress", &c.progress);
        set_header(r, "x-ms-copy-completion-time", rfc1123(c.completed));
    }
}

fn write_headers(r: &mut Response, b: &Blob) {
    set_header(r, "etag", &b.etag);
    set_header(r, "last-modified", rfc1123(b.last_modified));
    set_header(r, "x-ms-request-server-encrypted", "true");
}

/// Check `x-ms-lease-id` on a read.
fn check_read_lease(req: &ServiceRequest, b: &Blob) -> Result<()> {
    if let Some(id) = req.h("x-ms-lease-id") {
        match b.lease.active_id() {
            Some(a) if a.eq_ignore_ascii_case(id) => {}
            Some(_) => return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithBlobOperation", "The lease ID specified did not match the lease ID for the blob.")),
            None => return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseNotPresentWithBlobOperation", "There is currently no lease on the blob.")),
        }
    }
    Ok(())
}

/// `x-ms-if-tags`.
fn check_tags_condition(req: &ServiceRequest, container: &str, b: Option<&Blob>) -> Result<()> {
    if let Some(cond) = req.h("x-ms-if-tags") {
        let expr = crate::list::parse_where(cond).map_err(|_| bad_header("x-ms-if-tags"))?;
        let empty = BTreeMap::new();
        let tags = b.map(|b| &b.tags).unwrap_or(&empty);
        if !crate::list::eval_where(&expr, container, tags) {
            return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "ConditionNotMet", "The condition specified using HTTP conditional header(s) is not met."));
        }
    }
    Ok(())
}

fn check_sequence_conditions(req: &ServiceRequest, b: &Blob) -> Result<()> {
    let n = b.sequence_number;
    let fail = || Denied::new(StatusCode::PRECONDITION_FAILED, "SequenceNumberConditionNotMet", "The sequence number condition specified was not met.");
    let get = |h: &str| req.h(h).and_then(|v| v.parse::<i64>().ok());
    if get("x-ms-if-sequence-number-le").is_some_and(|v| n > v) || get("x-ms-if-sequence-number-lt").is_some_and(|v| n >= v) || get("x-ms-if-sequence-number-eq").is_some_and(|v| n != v) {
        return Err(fail());
    }
    Ok(())
}

pub fn handle(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, comp: Option<&str>) -> Result<Response> {
    if name.is_empty() || name.chars().count() > 1024 {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidResourceName", "The specifed resource name contains invalid characters."));
    }
    if req.has_q("versionid") {
        return Err(not_implemented("blob versions"));
    }
    let m = req.method.clone();
    let read = matches!(m, Method::GET | Method::HEAD);
    let perm = match (&m, comp) {
        (&Method::GET | &Method::HEAD, Some("tags")) | (&Method::PUT, Some("tags")) => 't',
        (&Method::GET | &Method::HEAD, _) => 'r',
        (&Method::DELETE, _) => 'd',
        (&Method::PUT, Some("appendblock")) => 'a',
        (&Method::PUT, None) if req.h("x-ms-copy-source").is_none() => 'c',
        _ => 'w',
    };
    authorize_blob(svc, req, account, container, name, perm, read)?;
    {
        let st = svc.state();
        let mut s = st.lock();
        if !s.account(account).containers.contains_key(container) {
            return Err(not_found_container());
        }
    }
    // What a deleted blob was, for its BlobDeleted event.
    let before_delete = (m == Method::DELETE && comp.is_none() && !req.has_q("snapshot"))
        .then(|| with_blob(svc, req, account, container, name, |b| Ok(event_facts(b))).ok())
        .flatten();
    let result = dispatch_blob(svc, req, account, container, name, comp, &m);
    if result.is_ok() {
        let api = match (&m, comp) {
            (&Method::PUT, None) if req.h("x-ms-copy-source").is_some() => Some(if req.h("x-ms-blob-type").is_some() { "PutBlobFromUrl" } else { "CopyBlob" }),
            (&Method::PUT, None) => Some("PutBlob"),
            (&Method::PUT, Some("blocklist")) => Some("PutBlockList"),
            (&Method::DELETE, None) if before_delete.is_some() => Some("DeleteBlob"),
            _ => None,
        };
        if let Some(api) = api {
            let facts = if api == "DeleteBlob" { before_delete } else { with_blob(svc, req, account, container, name, |b| Ok(event_facts(b))).ok() };
            if let Some(facts) = facts {
                publish_blob_event(svc, req, account, container, name, api, facts);
            }
        }
    }
    result
}

/// (content type, size, blob type, etag) of a blob, for its events.
fn event_facts(b: &Blob) -> (String, u64, &'static str, String) {
    let kind = match b.kind.as_str() {
        "BlockBlob" => "BlockBlob",
        "PageBlob" => "PageBlob",
        _ => "AppendBlob",
    };
    (b.http.content_type.clone().unwrap_or_else(|| "application/octet-stream".into()), b.size(), kind, b.etag.clone())
}

/// Announce `Microsoft.Storage.BlobCreated` / `BlobDeleted` to Event Grid.
fn publish_blob_event(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, api: &str, facts: (String, u64, &'static str, String)) {
    let (content_type, size, blob_type, etag) = facts;
    let created = api != "DeleteBlob";
    let mut data = serde_json::json!({
        "api": api,
        "clientRequestId": req.h("x-ms-client-request-id").unwrap_or(""),
        "requestId": req.request_id,
        "contentType": content_type,
        "blobType": blob_type,
        "url": format!("https://{account}.blob.core.windows.net/{container}/{name}"),
        "sequencer": format!("{:032x}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)),
        "storageDiagnostics": { "batchId": uuid::Uuid::new_v4().to_string() },
    });
    if created {
        data["eTag"] = serde_json::json!(etag);
        data["contentLength"] = serde_json::json!(size);
    }
    let event = serde_json::json!({
        "subject": format!("/blobServices/default/containers/{container}/blobs/{name}"),
        "eventType": if created { "Microsoft.Storage.BlobCreated" } else { "Microsoft.Storage.BlobDeleted" },
        "id": uuid::Uuid::new_v4().to_string(),
        "eventTime": emulator_server::util::iso8601(chrono::Utc::now()),
        "data": data,
        "dataVersion": "",
        "metadataVersion": "1",
    });
    emulator_server::internal::publish_system_event(&svc.engine, "microsoft.storage/storageaccounts", account, event);
}

fn dispatch_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, comp: Option<&str>, m: &Method) -> Result<Response> {
    match (m, comp) {
        (&Method::GET | &Method::HEAD, None) => get_blob(svc, req, account, container, name),
        (&Method::GET | &Method::HEAD, Some("metadata")) => with_blob(svc, req, account, container, name, |b| {
            check_read_lease(req, b)?;
            sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), true)?;
            let mut r = sc::empty(req, StatusCode::OK);
            set_header(&mut r, "etag", &b.etag);
            set_header(&mut r, "last-modified", rfc1123(b.last_modified));
            sc::set_metadata_headers(&mut r, &b.meta);
            Ok(r)
        }),
        (&Method::GET, Some("tags")) => with_blob(svc, req, account, container, name, |b| {
            check_read_lease(req, b)?;
            check_tags_condition(req, container, Some(b))?;
            Ok(sc::xml_response(req, StatusCode::OK, tags_xml(&b.tags)))
        }),
        (&Method::GET, Some("blocklist")) => get_block_list(svc, req, account, container, name),
        (&Method::GET, Some("pagelist")) => get_page_ranges(svc, req, account, container, name),
        (&Method::PUT, None) => {
            if req.h("x-ms-copy-source").is_some() {
                if req.h("x-ms-blob-type").is_some() {
                    put_blob_from_url(svc, req, account, container, name)
                } else {
                    copy_blob(svc, req, account, container, name)
                }
            } else {
                put_blob(svc, req, account, container, name)
            }
        }
        (&Method::PUT, Some("block")) => put_block(svc, req, account, container, name),
        (&Method::PUT, Some("blocklist")) => put_block_list(svc, req, account, container, name),
        (&Method::PUT, Some("page")) => put_page(svc, req, account, container, name),
        (&Method::PUT, Some("appendblock")) => append_block(svc, req, account, container, name),
        (&Method::PUT, Some("properties")) => set_properties(svc, req, account, container, name),
        (&Method::PUT, Some("metadata")) => {
            let meta = sc::metadata_from_headers(req)?;
            with_blob_mut(svc, req, account, container, name, |b| {
                b.lease.check_write(req, true)?;
                sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
                check_tags_condition(req, container, Some(b))?;
                b.meta = meta;
                b.touch();
                let mut r = sc::empty(req, StatusCode::OK);
                write_headers(&mut r, b);
                Ok(r)
            })
        }
        (&Method::PUT, Some("lease")) => with_blob_mut(svc, req, account, container, name, |b| {
            sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
            check_tags_condition(req, container, Some(b))?;
            let (status, headers) = b.lease.act(req, true)?;
            let mut r = sc::empty(req, status);
            for (k, v) in headers {
                set_header(&mut r, k, v);
            }
            set_header(&mut r, "etag", &b.etag);
            set_header(&mut r, "last-modified", rfc1123(b.last_modified));
            Ok(r)
        }),
        (&Method::PUT, Some("snapshot")) => snapshot(svc, req, account, container, name),
        (&Method::PUT, Some("tags")) => {
            let body = req.body_str();
            let root = emulator_server::xml::parse(&body).map_err(|_| sc::invalid_xml())?;
            let mut tags = BTreeMap::new();
            if let Some(set) = root.find("TagSet").or(Some(&root)) {
                for t in set.children_named("Tag") {
                    tags.insert(t.child_text("Key").unwrap_or_default(), t.child_text("Value").unwrap_or_default());
                }
            }
            validate_tags(&tags)?;
            with_blob_mut(svc, req, account, container, name, |b| {
                if let Some(id) = req.h("x-ms-lease-id") {
                    if !b.lease.active_id().is_some_and(|a| a.eq_ignore_ascii_case(id)) {
                        return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "LeaseIdMismatchWithBlobOperation", "The lease ID specified did not match the lease ID for the blob."));
                    }
                }
                check_tags_condition(req, container, Some(b))?;
                b.tags = tags;
                Ok(sc::empty(req, StatusCode::NO_CONTENT))
            })
        }
        (&Method::PUT, Some("tier")) => {
            let tier = req.h("x-ms-access-tier").ok_or_else(|| missing_header("x-ms-access-tier"))?;
            let tier = tier_valid(tier).ok_or_else(|| bad_header("x-ms-access-tier"))?;
            let snapshot = req.q("snapshot").map(str::to_string);
            let st = svc.state();
            let mut s = st.lock();
            let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
            let b = match &snapshot {
                Some(snap) => c.snapshots.get_mut(name).and_then(|v| v.iter_mut().find(|b| b.snapshot.as_deref() == Some(snap.as_str()))),
                None => c.blobs.get_mut(name).filter(|b| b.exists),
            }
            .ok_or_else(not_found_blob)?;
            if b.kind != Kind::Block {
                return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidBlobTier", "The specified blob tier is invalid."));
            }
            if snapshot.is_none() {
                b.lease.check_write(req, true)?;
            }
            check_tags_condition(req, container, Some(b))?;
            let was_archive = b.tier.as_deref() == Some("Archive");
            b.tier = Some(tier.to_string());
            b.tier_changed = Some(util::now());
            // Rehydration finishes at once in the emulator, but the service answers 202 for it.
            Ok(sc::empty(req, if was_archive && tier != "Archive" { StatusCode::ACCEPTED } else { StatusCode::OK }))
        }
        (&Method::PUT, Some("copy")) => {
            if !req.q("copyid").is_some() {
                return Err(invalid_query("copyid"));
            }
            with_blob(svc, req, account, container, name, |_| Err(Denied::new(StatusCode::CONFLICT, "NoPendingCopyOperation", "There is currently no pending copy operation.")))
        }
        (&Method::PUT, Some("seal")) => with_blob_mut(svc, req, account, container, name, |b| {
            if b.kind != Kind::Append {
                return Err(invalid_blob_type());
            }
            b.lease.check_write(req, true)?;
            sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
            b.sealed = true;
            b.touch();
            let mut r = sc::empty(req, StatusCode::OK);
            write_headers(&mut r, b);
            set_header(&mut r, "x-ms-blob-sealed", "true");
            Ok(r)
        }),
        (&Method::PUT, Some("undelete")) => with_blob(svc, req, account, container, name, |_| Ok(sc::empty(req, StatusCode::OK))),
        (&Method::PUT | &Method::DELETE, Some("immutabilitypolicies" | "legalhold" | "expiry")) => Err(not_implemented(comp.unwrap_or(""))),
        (&Method::DELETE, None) => delete_blob(svc, req, account, container, name),
        (&Method::POST, Some("query")) => Err(not_implemented("Query Blob Contents")),
        _ => Err(unsupported_op(req)),
    }
}

/// Authorize an operation on a blob.
pub(crate) fn authorize_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, perm: char, read: bool) -> Result<()> {
    let (acl, public) = {
        let st = svc.state();
        let mut s = st.lock();
        match s.account(account).containers.get(container) {
            Some(c) => (c.acl.clone(), c.public.clone()),
            None => (Vec::new(), None),
        }
    };
    let anonymous_ok = read && perm == 'r' && public.is_some();
    sc::authorize(req, &Need::object(perm, container, name), anonymous_ok, &|si| acl.iter().find(|p| p.id == si).cloned())
}

/// Run `f` on the blob (or the snapshot `?snapshot=`).
fn with_blob<T>(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, f: impl FnOnce(&Blob) -> Result<T>) -> Result<T> {
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get(container).ok_or_else(not_found_container)?;
    let b = match req.q("snapshot") {
        Some(snap) => c.snapshots.get(name).and_then(|v| v.iter().find(|b| b.snapshot.as_deref() == Some(snap))),
        None => c.blobs.get(name).filter(|b| b.exists),
    }
    .ok_or_else(not_found_blob)?;
    f(b)
}

fn with_blob_mut<T>(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, f: impl FnOnce(&mut Blob) -> Result<T>) -> Result<T> {
    if req.has_q("snapshot") {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid. (snapshot)"));
    }
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let b = c.blobs.get_mut(name).filter(|b| b.exists).ok_or_else(not_found_blob)?;
    f(b)
}

fn get_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    with_blob(svc, req, account, container, name, |b| {
        check_read_lease(req, b)?;
        sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), true)?;
        check_tags_condition(req, container, Some(b))?;
        if req.method == Method::GET && b.tier.as_deref() == Some("Archive") {
            return Err(archived());
        }
        let size = b.size();
        let range = match request_range(req) {
            Some(v) => Some(parse_range(v).ok_or_else(|| bad_header("range"))?),
            None => None,
        };
        let (status, body, content_range) = match (req.method == Method::HEAD, range) {
            (true, _) | (false, None) => (StatusCode::OK, if req.method == Method::HEAD { Bytes::new() } else { b.data.clone() }, None),
            (false, Some((start, end))) => {
                if start >= size {
                    let mut r = invalid_range(size).xml(req);
                    set_header(&mut r, "content-range", format!("bytes */{size}"));
                    return Ok(r);
                }
                let end = end.unwrap_or(size - 1).min(size - 1);
                (StatusCode::PARTIAL_CONTENT, b.data.slice(start as usize..=end as usize), Some(format!("bytes {start}-{end}/{size}")))
            }
        };
        let mut r = emulator_server::response(status, "", body.clone());
        sc::finish(req, &mut r);
        blob_headers(&mut r, b);
        if req.method == Method::HEAD {
            set_header(&mut r, "content-length", size.to_string());
        }
        match &content_range {
            None => {
                if let Some(md5) = &b.http.content_md5 {
                    set_header(&mut r, "content-md5", md5);
                }
            }
            Some(cr) => {
                set_header(&mut r, "content-range", cr);
                if let Some(md5) = &b.http.content_md5 {
                    set_header(&mut r, "x-ms-blob-content-md5", md5);
                }
                if req.h("x-ms-range-get-content-md5").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
                    if body.len() > 4 * 1024 * 1024 {
                        return Err(Denied::new(StatusCode::BAD_REQUEST, "OutOfRangeInput", "The specified range is too large to calculate an MD5 for (more than 4 MiB)."));
                    }
                    set_header(&mut r, "content-md5", md5_b64(&body));
                }
            }
        }
        Ok(r)
    })
}

fn put_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let kind = Kind::parse(req.h("x-ms-blob-type").ok_or_else(|| missing_header("x-ms-blob-type"))?).ok_or_else(|| bad_header("x-ms-blob-type"))?;
    let meta = sc::metadata_from_headers(req)?;
    let tags = tags_from_header(req)?;
    let tier = match req.h("x-ms-access-tier") {
        Some(t) if kind == Kind::Block => Some(tier_valid(t).ok_or_else(|| bad_header("x-ms-access-tier"))?.to_string()),
        Some(_) => return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidBlobTier", "The specified blob tier is invalid.")),
        None => None,
    };
    let mut blob = Blob::new(name, kind);
    blob.http = http_props_from(req);
    // Put Blob also takes the standard headers; the x-ms-blob-* ones win.
    let std_h = |n: &str| req.h(n).map(str::to_string);
    if req.h("x-ms-blob-content-type").is_none() {
        if let Some(t) = std_h("content-type") {
            blob.http.content_type = Some(t);
        }
    }
    blob.http.content_encoding = blob.http.content_encoding.take().or_else(|| std_h("content-encoding"));
    blob.http.content_language = blob.http.content_language.take().or_else(|| std_h("content-language"));
    blob.http.cache_control = blob.http.cache_control.take().or_else(|| std_h("cache-control"));
    blob.meta = meta;
    blob.tags = tags.unwrap_or_default();
    if tier.is_some() {
        blob.tier = tier;
        blob.tier_changed = Some(util::now());
    }
    let mut md5 = None;
    match kind {
        Kind::Block => {
            let m = validate_md5(req, &req.body)?;
            if blob.http.content_md5.is_none() {
                blob.http.content_md5 = Some(m.clone());
            }
            md5 = Some(m);
            blob.data = req.body.clone();
        }
        Kind::Page => {
            let len: u64 = req.h("x-ms-blob-content-length").ok_or_else(|| missing_header("x-ms-blob-content-length"))?.parse().map_err(|_| bad_header("x-ms-blob-content-length"))?;
            if len % PAGE != 0 {
                return Err(bad_header("x-ms-blob-content-length"));
            }
            if !req.body.is_empty() {
                return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", "A page blob is created empty: send content with Put Page."));
            }
            blob.data = Bytes::from(vec![0u8; len as usize]);
            blob.sequence_number = req.h("x-ms-blob-sequence-number").map(|v| v.parse().map_err(|_| bad_header("x-ms-blob-sequence-number"))).transpose()?.unwrap_or(0);
        }
        Kind::Append => {
            if !req.body.is_empty() {
                return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", "An append blob is created empty: send content with Append Block."));
            }
        }
    }
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let existing = c.blobs.get(name).filter(|b| b.exists);
    if existing.is_some() && req.h("if-none-match") == Some("*") {
        return Err(Denied::new(StatusCode::CONFLICT, "BlobAlreadyExists", "The specified blob already exists."));
    }
    sc::check_conditions(req, existing.map(|b| b.etag.as_str()), existing.map(|b| b.last_modified), false)?;
    check_tags_condition(req, container, existing)?;
    if let Some(e) = existing {
        e.lease.check_write(req, true)?;
        blob.lease = e.lease.clone();
    } else if req.h("x-ms-lease-id").is_some() {
        return Err(not_found_blob());
    }
    let mut r = sc::empty(req, StatusCode::CREATED);
    write_headers(&mut r, &blob);
    if let Some(m) = md5 {
        set_header(&mut r, "content-md5", m);
    }
    c.blobs.insert(name.to_string(), blob);
    Ok(r)
}

fn block_id(req: &ServiceRequest) -> Result<String> {
    let id = req.q("blockid").ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "MissingRequiredQueryParameter", "A query parameter that's mandatory for this request is not specified. (blockid)"))?;
    let raw = b64_decode(id).ok_or_else(|| Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid. (blockid)"))?;
    if raw.is_empty() || raw.len() > MAX_BLOCK_ID_BYTES {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid. (blockid)"));
    }
    Ok(id.to_string())
}

fn stage_block(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str, id: String, data: Bytes) -> Result<Response> {
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let b = c.blobs.entry(name.to_string()).or_insert_with(|| {
        let mut b = Blob::new(name, Kind::Block);
        b.exists = false;
        b
    });
    if b.kind != Kind::Block {
        return Err(invalid_blob_type());
    }
    if b.exists {
        b.lease.check_write(req, true)?;
    }
    let raw_len = b64_decode(&id).map(|r| r.len()).unwrap_or(0);
    let other_len = b.uncommitted.first().map(|(i, _)| i).or(b.committed.first().map(|(i, _)| i)).and_then(|i| b64_decode(i)).map(|r| r.len());
    if other_len.is_some_and(|l| l != raw_len) {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "InvalidBlobOrBlock", "The specified blob or block content is invalid."));
    }
    b.uncommitted.retain(|(i, _)| i != &id);
    let md5 = md5_b64(&data);
    b.uncommitted.push((id, data));
    let mut r = sc::empty(req, StatusCode::CREATED);
    set_header(&mut r, "content-md5", md5);
    set_header(&mut r, "x-ms-request-server-encrypted", "true");
    Ok(r)
}

fn put_block(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let id = block_id(req)?;
    if req.h("x-ms-copy-source").is_some() {
        let data = source_bytes(svc, req, account)?;
        return stage_block(svc, req, account, container, name, id, data);
    }
    validate_md5(req, &req.body)?;
    stage_block(svc, req, account, container, name, id, req.body.clone())
}

fn put_block_list(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let body = req.body_str();
    let root = emulator_server::xml::parse(&body).map_err(|_| sc::invalid_xml())?;
    let meta = sc::metadata_from_headers(req)?;
    let tags = tags_from_header(req)?;
    let tier = req.h("x-ms-access-tier").map(|t| tier_valid(t).ok_or_else(|| bad_header("x-ms-access-tier"))).transpose()?;
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let existing = c.blobs.get(name);
    let live = existing.filter(|b| b.exists);
    if live.is_some() && req.h("if-none-match") == Some("*") {
        return Err(Denied::new(StatusCode::CONFLICT, "BlobAlreadyExists", "The specified blob already exists."));
    }
    sc::check_conditions(req, live.map(|b| b.etag.as_str()), live.map(|b| b.last_modified), false)?;
    check_tags_condition(req, container, live)?;
    if let Some(b) = live {
        b.lease.check_write(req, true)?;
        if b.kind != Kind::Block {
            return Err(invalid_blob_type());
        }
    }
    let invalid = || Denied::new(StatusCode::BAD_REQUEST, "InvalidBlockList", "The specified block list is invalid.");
    let mut parts: Vec<(String, Bytes)> = Vec::new();
    for entry in &root.children {
        let id = entry.text.trim().to_string();
        let from_uncommitted = || existing.and_then(|b| b.uncommitted.iter().find(|(i, _)| *i == id).map(|(_, d)| d.clone()));
        let from_committed = || existing.and_then(|b| b.committed.iter().position(|(i, _)| *i == id).map(|p| b.committed_block(p)));
        let data = match entry.local().to_ascii_lowercase().as_str() {
            "committed" => from_committed(),
            "uncommitted" => from_uncommitted(),
            "latest" => from_uncommitted().or_else(from_committed),
            _ => return Err(sc::invalid_xml()),
        }
        .ok_or_else(invalid)?;
        parts.push((id, data));
    }
    if parts.len() > 50_000 {
        return Err(invalid());
    }
    let mut data = Vec::with_capacity(parts.iter().map(|(_, d)| d.len()).sum());
    for (_, d) in &parts {
        data.extend_from_slice(d);
    }
    let mut blob = Blob::new(name, Kind::Block);
    if let Some(e) = live {
        blob.lease = e.lease.clone();
        blob.created = e.created;
    }
    blob.data = Bytes::from(data);
    blob.committed = parts.iter().map(|(i, d)| (i.clone(), d.len())).collect();
    blob.http = http_props_from(req);
    blob.meta = meta;
    blob.tags = tags.unwrap_or_default();
    if let Some(t) = tier {
        blob.tier = Some(t.to_string());
        blob.tier_changed = Some(util::now());
    }
    let mut r = sc::empty(req, StatusCode::CREATED);
    write_headers(&mut r, &blob);
    c.blobs.insert(name.to_string(), blob);
    Ok(r)
}

fn get_block_list(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let kind = req.q("blocklisttype").unwrap_or("committed").to_ascii_lowercase();
    if !matches!(kind.as_str(), "committed" | "uncommitted" | "all") {
        return Err(invalid_query("blocklisttype"));
    }
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get(container).ok_or_else(not_found_container)?;
    let b = match req.q("snapshot") {
        Some(snap) => c.snapshots.get(name).and_then(|v| v.iter().find(|b| b.snapshot.as_deref() == Some(snap))),
        None => c.blobs.get(name),
    }
    .ok_or_else(not_found_blob)?;
    if b.kind != Kind::Block {
        return Err(invalid_blob_type());
    }
    if b.exists {
        check_read_lease(req, b)?;
    }
    let mut w = emulator_server::xml::XmlWriter::new();
    w.open("BlockList");
    if kind != "uncommitted" {
        w.open("CommittedBlocks");
        for (id, size) in &b.committed {
            w.open("Block").elem("Name", id).elem("Size", &size.to_string()).close();
        }
        w.close();
    }
    if kind != "committed" {
        w.open("UncommittedBlocks");
        for (id, d) in &b.uncommitted {
            w.open("Block").elem("Name", id).elem("Size", &d.len().to_string()).close();
        }
        w.close();
    }
    w.close();
    let mut r = sc::xml_response(req, StatusCode::OK, w.finish());
    if b.exists {
        set_header(&mut r, "etag", &b.etag);
        set_header(&mut r, "last-modified", rfc1123(b.last_modified));
        set_header(&mut r, "x-ms-blob-content-length", b.size().to_string());
    }
    Ok(r)
}

// ------------------------------------------------------------------ page ranges

fn add_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    ranges.push((start, end));
    ranges.sort();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if s <= last.1 + 1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    *ranges = merged;
}

fn remove_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    let mut out = Vec::new();
    for &(s, e) in ranges.iter() {
        if e < start || s > end {
            out.push((s, e));
            continue;
        }
        if s < start {
            out.push((s, start - 1));
        }
        if e > end {
            out.push((end + 1, e));
        }
    }
    *ranges = out;
}

fn ranges_of(b: &Blob) -> Vec<(u64, u64)> {
    b.pages.iter().map(|(s, e)| (*s, *e)).collect()
}

fn set_ranges(b: &mut Blob, ranges: Vec<(u64, u64)>) {
    b.pages = ranges.into_iter().collect();
}

fn page_range(req: &ServiceRequest, size: u64) -> Result<(u64, u64)> {
    let v = request_range(req).ok_or_else(|| missing_header("x-ms-range"))?;
    let (start, end) = parse_range(v).ok_or_else(invalid_page_range)?;
    let end = end.ok_or_else(invalid_page_range)?;
    if start % PAGE != 0 || (end + 1) % PAGE != 0 || end >= size {
        return Err(invalid_page_range());
    }
    Ok((start, end))
}

fn put_page(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let action = req.h("x-ms-page-write").ok_or_else(|| missing_header("x-ms-page-write"))?.to_ascii_lowercase();
    let source = if req.h("x-ms-copy-source").is_some() { Some(source_bytes(svc, req, account)?) } else { None };
    with_blob_mut(svc, req, account, container, name, |b| {
        if b.kind != Kind::Page {
            return Err(invalid_blob_type());
        }
        b.lease.check_write(req, true)?;
        sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
        check_tags_condition(req, container, Some(b))?;
        check_sequence_conditions(req, b)?;
        let (start, end) = page_range(req, b.size())?;
        let len = (end - start + 1) as usize;
        let mut data = b.data.to_vec();
        let mut ranges = ranges_of(b);
        let mut md5 = None;
        match action.as_str() {
            "update" => {
                let body = source.as_ref().unwrap_or(&req.body);
                if body.len() != len {
                    return Err(Denied::new(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidPageRange", "The page range specified is invalid: the content length does not match the range."));
                }
                if source.is_none() {
                    md5 = Some(validate_md5(req, body)?);
                }
                data[start as usize..=end as usize].copy_from_slice(body);
                add_range(&mut ranges, start, end);
            }
            "clear" => {
                data[start as usize..=end as usize].fill(0);
                remove_range(&mut ranges, start, end);
            }
            _ => return Err(bad_header("x-ms-page-write")),
        }
        b.data = Bytes::from(data);
        set_ranges(b, ranges);
        b.touch();
        let mut r = sc::empty(req, StatusCode::CREATED);
        write_headers(&mut r, b);
        set_header(&mut r, "x-ms-blob-sequence-number", b.sequence_number.to_string());
        if let Some(m) = md5 {
            set_header(&mut r, "content-md5", m);
        }
        Ok(r)
    })
}

fn get_page_ranges(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get(container).ok_or_else(not_found_container)?;
    let b = match req.q("snapshot") {
        Some(snap) => c.snapshots.get(name).and_then(|v| v.iter().find(|b| b.snapshot.as_deref() == Some(snap))),
        None => c.blobs.get(name).filter(|b| b.exists),
    }
    .ok_or_else(not_found_blob)?;
    if b.kind != Kind::Page {
        return Err(invalid_blob_type());
    }
    check_read_lease(req, b)?;
    sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), true)?;
    let (lo, hi) = match request_range(req) {
        Some(v) => {
            let (s, e) = parse_range(v).ok_or_else(invalid_page_range)?;
            (s, e.unwrap_or(u64::MAX))
        }
        None => (0, u64::MAX),
    };
    let clip = |list: Vec<(u64, u64)>| -> Vec<(u64, u64)> {
        list.into_iter().filter(|(s, e)| *e >= lo && *s <= hi).map(|(s, e)| (s.max(lo), e.min(hi))).collect()
    };
    let (pages, clears) = match req.q("prevsnapshot") {
        Some(prev) => {
            let old = c.snapshots.get(name).and_then(|v| v.iter().find(|x| x.snapshot.as_deref() == Some(prev))).ok_or_else(|| {
                Denied::new(StatusCode::NOT_FOUND, "PreviousSnapshotNotFound", "The previous snapshot is not found.")
            })?;
            let cur = ranges_of(b);
            let prevr = ranges_of(old);
            let in_set = |set: &[(u64, u64)], p: u64| set.iter().any(|(s, e)| p >= *s && p <= *e);
            let mut pages = Vec::new();
            let mut clears = Vec::new();
            let mut candidates: Vec<u64> = Vec::new();
            for (s, e) in cur.iter().chain(prevr.iter()) {
                let mut p = *s;
                while p <= *e {
                    candidates.push(p);
                    p += PAGE;
                }
            }
            candidates.sort();
            candidates.dedup();
            for p in candidates {
                let in_cur = in_set(&cur, p);
                let in_prev = in_set(&prevr, p);
                let slice = |blob: &Blob| blob.data.get(p as usize..(p + PAGE) as usize).map(|s| s.to_vec()).unwrap_or_default();
                let changed = in_cur != in_prev || slice(b) != slice(old);
                if !changed {
                    continue;
                }
                if in_cur {
                    add_range(&mut pages, p, p + PAGE - 1);
                } else {
                    add_range(&mut clears, p, p + PAGE - 1);
                }
            }
            (clip(pages), clip(clears))
        }
        None => (clip(ranges_of(b)), Vec::new()),
    };
    let mut w = emulator_server::xml::XmlWriter::new();
    w.open("PageList");
    let mut all: Vec<(u64, u64, bool)> = pages.iter().map(|(s, e)| (*s, *e, false)).chain(clears.iter().map(|(s, e)| (*s, *e, true))).collect();
    all.sort();
    for (s, e, clear) in all {
        w.open(if clear { "ClearRange" } else { "PageRange" }).elem("Start", &s.to_string()).elem("End", &e.to_string()).close();
    }
    w.close();
    let mut r = sc::xml_response(req, StatusCode::OK, w.finish());
    set_header(&mut r, "etag", &b.etag);
    set_header(&mut r, "last-modified", rfc1123(b.last_modified));
    set_header(&mut r, "x-ms-blob-content-length", b.size().to_string());
    Ok(r)
}

fn append_block(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let source = if req.h("x-ms-copy-source").is_some() { Some(source_bytes(svc, req, account)?) } else { None };
    with_blob_mut(svc, req, account, container, name, |b| {
        if b.kind != Kind::Append {
            return Err(invalid_blob_type());
        }
        b.lease.check_write(req, true)?;
        sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
        check_tags_condition(req, container, Some(b))?;
        if b.sealed {
            return Err(Denied::new(StatusCode::CONFLICT, "BlobIsSealed", "The blob is sealed and its contents cannot be modified."));
        }
        let body = source.as_ref().unwrap_or(&req.body);
        let md5 = if source.is_none() { validate_md5(req, body)? } else { md5_b64(body) };
        let size = b.size();
        if let Some(max) = req.h("x-ms-blob-condition-maxsize").and_then(|v| v.parse::<u64>().ok()) {
            if size + body.len() as u64 > max {
                return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "MaxBlobSizeConditionNotMet", "The max blob size condition specified was not met."));
            }
        }
        if let Some(pos) = req.h("x-ms-blob-condition-appendpos").and_then(|v| v.parse::<u64>().ok()) {
            if pos != size {
                return Err(Denied::new(StatusCode::PRECONDITION_FAILED, "AppendPositionConditionNotMet", "The append position condition specified was not met."));
            }
        }
        if b.append_count >= MAX_APPEND_BLOCKS {
            return Err(Denied::new(StatusCode::CONFLICT, "BlockCountExceedsLimit", "The committed block count cannot exceed the maximum limit of 50,000 blocks."));
        }
        let mut data = b.data.to_vec();
        data.extend_from_slice(body);
        b.data = Bytes::from(data);
        b.append_count += 1;
        b.touch();
        let mut r = sc::empty(req, StatusCode::CREATED);
        write_headers(&mut r, b);
        set_header(&mut r, "content-md5", md5);
        set_header(&mut r, "x-ms-blob-append-offset", size.to_string());
        set_header(&mut r, "x-ms-blob-committed-block-count", b.append_count.to_string());
        Ok(r)
    })
}

fn set_properties(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    with_blob_mut(svc, req, account, container, name, |b| {
        b.lease.check_write(req, true)?;
        sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
        check_tags_condition(req, container, Some(b))?;
        let is_page_op = req.h("x-ms-blob-content-length").is_some() || req.h("x-ms-sequence-number-action").is_some();
        if !is_page_op || has_http_headers(req) {
            let mut p = http_props_from(req);
            if req.h("x-ms-blob-content-type").is_none() {
                p.content_type = None;
            }
            b.http = p;
        }
        if b.kind == Kind::Page {
            if let Some(len) = req.h("x-ms-blob-content-length") {
                let len: u64 = len.parse().map_err(|_| bad_header("x-ms-blob-content-length"))?;
                if len % PAGE != 0 {
                    return Err(bad_header("x-ms-blob-content-length"));
                }
                let mut data = b.data.to_vec();
                data.resize(len as usize, 0);
                b.data = Bytes::from(data);
                let mut ranges = ranges_of(b);
                if len < u64::MAX {
                    remove_range(&mut ranges, len, u64::MAX - 1);
                }
                set_ranges(b, ranges);
            }
            if let Some(action) = req.h("x-ms-sequence-number-action") {
                let given = req.h("x-ms-blob-sequence-number").map(|v| v.parse::<i64>().map_err(|_| bad_header("x-ms-blob-sequence-number"))).transpose()?;
                match action.to_ascii_lowercase().as_str() {
                    "max" => b.sequence_number = b.sequence_number.max(given.ok_or_else(|| missing_header("x-ms-blob-sequence-number"))?),
                    "update" => b.sequence_number = given.ok_or_else(|| missing_header("x-ms-blob-sequence-number"))?,
                    "increment" => {
                        if given.is_some() {
                            return Err(bad_header("x-ms-blob-sequence-number"));
                        }
                        b.sequence_number += 1;
                    }
                    _ => return Err(bad_header("x-ms-sequence-number-action")),
                }
            }
        } else if is_page_op {
            return Err(invalid_blob_type());
        }
        b.touch();
        let mut r = sc::empty(req, StatusCode::OK);
        write_headers(&mut r, b);
        if b.kind == Kind::Page {
            set_header(&mut r, "x-ms-blob-sequence-number", b.sequence_number.to_string());
        }
        Ok(r)
    })
}

fn snapshot(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let meta = sc::metadata_from_headers(req)?;
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let b = c.blobs.get(name).filter(|b| b.exists).ok_or_else(not_found_blob)?;
    check_read_lease(req, b)?;
    sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
    check_tags_condition(req, container, Some(b))?;
    let mut snap = b.clone();
    let mut stamp = snapshot_stamp();
    let existing = c.snapshots.entry(name.to_string()).or_default();
    while existing.iter().any(|x| x.snapshot.as_deref() == Some(stamp.as_str())) {
        std::thread::sleep(std::time::Duration::from_micros(1));
        stamp = snapshot_stamp();
    }
    snap.snapshot = Some(stamp.clone());
    snap.lease = Default::default();
    snap.uncommitted.clear();
    if !meta.is_empty() {
        snap.meta = meta;
    }
    let mut r = sc::empty(req, StatusCode::CREATED);
    set_header(&mut r, "x-ms-snapshot", &stamp);
    set_header(&mut r, "etag", &snap.etag);
    set_header(&mut r, "last-modified", rfc1123(snap.last_modified));
    set_header(&mut r, "x-ms-request-server-encrypted", "true");
    existing.push(snap);
    Ok(r)
}

fn delete_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    if let Some(snap) = req.q("snapshot") {
        let list = c.snapshots.get_mut(name).ok_or_else(not_found_blob)?;
        let before = list.len();
        list.retain(|b| b.snapshot.as_deref() != Some(snap));
        if list.len() == before {
            return Err(not_found_blob());
        }
        let mut r = sc::empty(req, StatusCode::ACCEPTED);
        set_header(&mut r, "x-ms-delete-type-permanent", "true");
        return Ok(r);
    }
    let b = c.blobs.get(name).filter(|b| b.exists).ok_or_else(not_found_blob)?;
    b.lease.check_write(req, true)?;
    sc::check_conditions(req, Some(&b.etag), Some(b.last_modified), false)?;
    check_tags_condition(req, container, Some(b))?;
    let has_snapshots = c.snapshots.get(name).is_some_and(|v| !v.is_empty());
    match req.h("x-ms-delete-snapshots").map(str::to_ascii_lowercase).as_deref() {
        None if has_snapshots => {
            return Err(Denied::new(StatusCode::CONFLICT, "SnapshotsPresent", "This operation is not permitted because the blob has snapshots."));
        }
        None => {
            c.blobs.remove(name);
        }
        Some("include") => {
            c.blobs.remove(name);
            c.snapshots.remove(name);
        }
        Some("only") => {
            c.snapshots.remove(name);
        }
        Some(_) => return Err(bad_header("x-ms-delete-snapshots")),
    }
    let mut r = sc::empty(req, StatusCode::ACCEPTED);
    set_header(&mut r, "x-ms-delete-type-permanent", "true");
    Ok(r)
}

// ------------------------------------------------------------------ copy

/// A copy source URL resolved to (account, container, blob, snapshot).
fn resolve_source_url(raw: &str) -> Result<(String, String, String, Option<String>, bool)> {
    let url = url::Url::parse(raw).map_err(|_| Denied::new(StatusCode::BAD_REQUEST, "InvalidHeaderValue", "The value for one of the HTTP headers is not in the correct format. (x-ms-copy-source)"))?;
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let segs: Vec<String> = url.path().split('/').filter(|s| !s.is_empty()).map(util::percent_decode).collect();
    let snapshot = url.query_pairs().find(|(k, _)| k == "snapshot").map(|(_, v)| v.into_owned());
    let has_sas = url.query_pairs().any(|(k, _)| k == "sig");
    let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok() || host.ends_with(".localhost");
    let (account, rest): (String, &[String]) = if local {
        let (a, r) = segs.split_first().ok_or_else(not_found_blob)?;
        (a.clone(), r)
    } else if emulator_server::routing::is_emulated_host(&host) {
        let label = host.split('.').next().unwrap_or("");
        (label.strip_suffix("-secondary").unwrap_or(label).to_string(), &segs[..])
    } else {
        return Err(Denied::new(
            StatusCode::NOT_IMPLEMENTED,
            "CannotVerifyCopySource",
            format!("The Azure emulator does not fetch copy sources outside the emulator ({host})."),
        ));
    };
    let (container, blob) = match rest {
        [] => return Err(not_found_blob()),
        [b] => ("$root".to_string(), b.clone()),
        [c, b @ ..] => (c.clone(), b.join("/")),
    };
    Ok((account, container, blob, snapshot, has_sas))
}

/// The source blob of a copy (a clone), after its access check and source conditions.
fn source_blob(svc: &Service, req: &ServiceRequest, dest_account: &str) -> Result<Blob> {
    let raw = req.h("x-ms-copy-source").ok_or_else(|| missing_header("x-ms-copy-source"))?;
    let (account, container, name, snapshot, has_sas) = resolve_source_url(raw)?;
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(&account).containers.get(&container).ok_or_else(|| {
        Denied::new(StatusCode::NOT_FOUND, "CannotVerifyCopySource", "The specified container does not exist.")
    })?;
    let authorized = has_sas
        || c.public.is_some()
        || req.h("x-ms-copy-source-authorization").is_some()
        || account.eq_ignore_ascii_case(dest_account) && req.h("x-ms-blob-type").is_none()
        || matches!(req.identity, emulator_server::auth::Identity::Unverified);
    if !authorized {
        return Err(Denied::new(StatusCode::FORBIDDEN, "CannotVerifyCopySource", "Server failed to authenticate the request. Please refer to the information in the www-authenticate header."));
    }
    let b = match &snapshot {
        Some(snap) => c.snapshots.get(&name).and_then(|v| v.iter().find(|b| b.snapshot.as_deref() == Some(snap.as_str()))),
        None => c.blobs.get(&name).filter(|b| b.exists),
    }
    .ok_or_else(|| Denied::new(StatusCode::NOT_FOUND, "CannotVerifyCopySource", "The specified blob does not exist."))?;
    if b.tier.as_deref() == Some("Archive") {
        return Err(archived());
    }
    sc::check_conditions_with(req, Some(&b.etag), Some(b.last_modified), false, "x-ms-source-")?;
    Ok(b.clone())
}

/// Source bytes for the `*FromURL` operations, honouring `x-ms-source-range`.
fn source_bytes(svc: &Service, req: &ServiceRequest, dest_account: &str) -> Result<Bytes> {
    let b = source_blob(svc, req, dest_account)?;
    let size = b.size();
    let data = match req.h("x-ms-source-range") {
        Some(v) => {
            let (s, e) = parse_range(v).ok_or_else(|| bad_header("x-ms-source-range"))?;
            if s >= size && size > 0 {
                return Err(invalid_range(size));
            }
            let e = e.unwrap_or(size.saturating_sub(1)).min(size.saturating_sub(1));
            if size == 0 { Bytes::new() } else { b.data.slice(s as usize..=e as usize) }
        }
        None => b.data.clone(),
    };
    if let Some(md5) = req.h("x-ms-source-content-md5") {
        if md5 != md5_b64(&data) {
            return Err(Denied::new(StatusCode::BAD_REQUEST, "Md5Mismatch", "The MD5 value specified in the request did not match with the MD5 value calculated by the server."));
        }
    }
    Ok(data)
}

fn copy_blob(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    let src = source_blob(svc, req, account)?;
    let meta = sc::metadata_from_headers(req)?;
    let tags = tags_from_header(req)?;
    let tier = req.h("x-ms-access-tier").map(|t| tier_valid(t).ok_or_else(|| bad_header("x-ms-access-tier"))).transpose()?;
    let sync = req.h("x-ms-requires-sync").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if sync && src.kind != Kind::Block {
        return Err(Denied::new(StatusCode::CONFLICT, "CannotVerifyCopySource", "Synchronous copy supports block blob sources only."));
    }
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let existing = c.blobs.get(name).filter(|b| b.exists);
    sc::check_conditions(req, existing.map(|b| b.etag.as_str()), existing.map(|b| b.last_modified), false)?;
    check_tags_condition(req, container, existing)?;
    if let Some(e) = existing {
        e.lease.check_write(req, true)?;
        if e.kind != src.kind {
            return Err(invalid_blob_type());
        }
    }
    let mut blob = Blob::new(name, src.kind);
    blob.data = src.data.clone();
    blob.committed = src.committed.clone();
    blob.pages = src.pages.clone();
    blob.sequence_number = src.sequence_number;
    blob.append_count = src.append_count;
    blob.http = src.http.clone();
    blob.meta = if meta.is_empty() { src.meta.clone() } else { meta };
    blob.tags = match (tags, req.h("x-ms-copy-source-tag-option")) {
        (Some(t), _) => t,
        (None, Some(o)) if o.eq_ignore_ascii_case("COPY") => src.tags.clone(),
        _ => BTreeMap::new(),
    };
    if let Some(t) = tier {
        blob.tier = Some(t.to_string());
        blob.tier_changed = Some(util::now());
    } else {
        blob.tier = src.tier.clone().filter(|t| t != "Archive");
    }
    if let Some(e) = existing {
        blob.lease = e.lease.clone();
    }
    let copy_id = util::new_uuid();
    if !sync {
        blob.copy = Some(CopyInfo {
            id: copy_id.clone(),
            source: req.h("x-ms-copy-source").unwrap_or("").split('?').next().unwrap_or("").to_string(),
            status: "success".into(),
            progress: format!("{}/{}", blob.size(), blob.size()),
            completed: util::now(),
        });
    }
    let mut r = sc::empty(req, StatusCode::ACCEPTED);
    set_header(&mut r, "etag", &blob.etag);
    set_header(&mut r, "last-modified", rfc1123(blob.last_modified));
    set_header(&mut r, "x-ms-copy-id", &copy_id);
    set_header(&mut r, "x-ms-copy-status", "success");
    if sync {
        if let Some(m) = &blob.http.content_md5 {
            set_header(&mut r, "content-md5", m);
        }
    }
    c.blobs.insert(name.to_string(), blob);
    Ok(r)
}

fn put_blob_from_url(svc: &Service, req: &ServiceRequest, account: &str, container: &str, name: &str) -> Result<Response> {
    if Kind::parse(req.h("x-ms-blob-type").unwrap_or("")) != Some(Kind::Block) {
        return Err(bad_header("x-ms-blob-type"));
    }
    let src = source_blob(svc, req, account)?;
    let meta = sc::metadata_from_headers(req)?;
    let tags = tags_from_header(req)?;
    let tier = req.h("x-ms-access-tier").map(|t| tier_valid(t).ok_or_else(|| bad_header("x-ms-access-tier"))).transpose()?;
    let copy_props = !req.h("x-ms-copy-source-blob-properties").is_some_and(|v| v.eq_ignore_ascii_case("false"));
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get_mut(container).ok_or_else(not_found_container)?;
    let existing = c.blobs.get(name).filter(|b| b.exists);
    if existing.is_some() && req.h("if-none-match") == Some("*") {
        return Err(Denied::new(StatusCode::CONFLICT, "BlobAlreadyExists", "The specified blob already exists."));
    }
    sc::check_conditions(req, existing.map(|b| b.etag.as_str()), existing.map(|b| b.last_modified), false)?;
    if let Some(e) = existing {
        e.lease.check_write(req, true)?;
    }
    let mut blob = Blob::new(name, Kind::Block);
    blob.data = src.data.clone();
    blob.http = if copy_props && !has_http_headers(req) { src.http.clone() } else { http_props_from(req) };
    if blob.http.content_md5.is_none() {
        blob.http.content_md5 = Some(md5_b64(&blob.data));
    }
    blob.meta = meta;
    blob.tags = match (tags, req.h("x-ms-copy-source-tag-option")) {
        (Some(t), _) => t,
        (None, Some(o)) if o.eq_ignore_ascii_case("COPY") => src.tags.clone(),
        _ => BTreeMap::new(),
    };
    if let Some(t) = tier {
        blob.tier = Some(t.to_string());
        blob.tier_changed = Some(util::now());
    }
    if let Some(e) = existing {
        blob.lease = e.lease.clone();
    }
    let mut r = sc::empty(req, StatusCode::CREATED);
    write_headers(&mut r, &blob);
    if let Some(m) = &blob.http.content_md5 {
        set_header(&mut r, "content-md5", m);
    }
    c.blobs.insert(name.to_string(), blob);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-99"), Some((0, Some(99))));
        assert_eq!(parse_range("bytes=100-"), Some((100, None)));
        assert_eq!(parse_range("bytes=9-1"), None);
        let mut r = Vec::new();
        add_range(&mut r, 0, 511);
        add_range(&mut r, 1024, 1535);
        add_range(&mut r, 512, 1023);
        assert_eq!(r, vec![(0, 1535)]);
        remove_range(&mut r, 512, 1023);
        assert_eq!(r, vec![(0, 511), (1024, 1535)]);
    }
}
