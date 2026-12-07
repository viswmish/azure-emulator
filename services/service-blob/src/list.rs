// SPDX-License-Identifier: CC0-1.0

//! List Containers, List Blobs (flat and hierarchical) and Find Blobs by Tags.

use crate::model::{Blob, Kind};
use crate::{invalid_query, not_found_container, Result, Service};
use emulator_server::util::rfc1123;
use emulator_server::xml::XmlWriter;
use emulator_server::{Response, ServiceRequest};
use http::StatusCode;
use std::collections::BTreeMap;
use storage_common::{self as sc, Denied};

fn endpoint(req: &ServiceRequest) -> String {
    format!("{}/", req.base_url.trim_end_matches('/'))
}

fn includes(req: &ServiceRequest) -> Vec<String> {
    req.query
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("include"))
        .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .collect()
}

fn doc(body: String) -> String {
    body
}

pub fn list_containers(svc: &Service, req: &ServiceRequest, account: &str) -> Result<Response> {
    let prefix = req.q("prefix").unwrap_or("").to_string();
    let max = sc::max_results(req)?;
    let marker = req.q("marker").map(|m| sc::decode_marker(m).unwrap_or_else(|| m.to_string()));
    let with_meta = includes(req).iter().any(|i| i == "metadata");
    let st = svc.state();
    let mut s = st.lock();
    let acct = s.account(account);
    let mut w = XmlWriter::new();
    let ep = endpoint(req);
    w.open_attrs("EnumerationResults", &[("ServiceEndpoint", &ep)]);
    if !prefix.is_empty() {
        w.elem("Prefix", &prefix);
    }
    if let Some(m) = req.q("marker") {
        w.elem("Marker", m);
    }
    if req.has_q("maxresults") {
        w.elem("MaxResults", &max.to_string());
    }
    w.open("Containers");
    let mut next = None;
    let mut count = 0;
    for (name, c) in acct.containers.iter() {
        if !name.starts_with(&prefix) || marker.as_ref().is_some_and(|m| name < m) {
            continue;
        }
        if count == max {
            next = Some(name.clone());
            break;
        }
        count += 1;
        w.open("Container").elem("Name", name).open("Properties");
        w.elem("Last-Modified", &rfc1123(c.last_modified)).elem("Etag", &c.etag);
        let (state, status, duration) = c.lease.headers();
        w.elem("LeaseStatus", status).elem("LeaseState", state);
        if let Some(d) = duration {
            w.elem("LeaseDuration", d);
        }
        if let Some(p) = &c.public {
            w.elem("PublicAccess", p);
        }
        w.elem("HasImmutabilityPolicy", "false").elem("HasLegalHold", "false");
        w.elem("DefaultEncryptionScope", "$account-encryption-key").elem("DenyEncryptionScopeOverride", "false");
        w.close();
        if with_meta {
            sc::metadata_xml(&mut w, &c.meta);
        }
        w.close();
    }
    w.close();
    match next {
        Some(n) => w.elem("NextMarker", &sc::encode_marker(&n)),
        None => w.empty("NextMarker"),
    };
    w.close();
    Ok(sc::xml_response(req, StatusCode::OK, doc(w.finish())))
}

fn blob_xml(w: &mut XmlWriter, b: &Blob, meta: bool, tags: bool, copy: bool) {
    w.open("Blob").elem("Name", &b.name);
    if let Some(s) = &b.snapshot {
        w.elem("Snapshot", s);
    }
    w.open("Properties");
    w.elem("Creation-Time", &rfc1123(b.created));
    w.elem("Last-Modified", &rfc1123(b.last_modified));
    w.elem("Etag", &b.etag);
    w.elem("Content-Length", &b.size().to_string());
    w.elem("Content-Type", b.http.content_type.as_deref().unwrap_or("application/octet-stream"));
    w.elem("Content-Encoding", b.http.content_encoding.as_deref().unwrap_or(""));
    w.elem("Content-Language", b.http.content_language.as_deref().unwrap_or(""));
    w.elem("Content-CRC64", "");
    w.elem("Content-MD5", b.http.content_md5.as_deref().unwrap_or(""));
    w.elem("Cache-Control", b.http.cache_control.as_deref().unwrap_or(""));
    w.elem("Content-Disposition", b.http.content_disposition.as_deref().unwrap_or(""));
    if b.kind == Kind::Page {
        w.elem("x-ms-blob-sequence-number", &b.sequence_number.to_string());
    }
    w.elem("BlobType", b.kind.as_str());
    if b.kind == Kind::Block {
        let (tier, inferred) = b.tier();
        w.elem("AccessTier", tier);
        if inferred {
            w.elem("AccessTierInferred", "true");
        }
        if let Some(t) = b.tier_changed {
            w.elem("AccessTierChangeTime", &rfc1123(t));
        }
    }
    if b.snapshot.is_none() {
        let (state, status, duration) = b.lease.headers();
        w.elem("LeaseStatus", status).elem("LeaseState", state);
        if let Some(d) = duration {
            w.elem("LeaseDuration", d);
        }
    }
    if copy {
        if let Some(c) = &b.copy {
            w.elem("CopyId", &c.id).elem("CopySource", &c.source).elem("CopyStatus", &c.status).elem("CopyProgress", &c.progress);
            w.elem("CopyCompletionTime", &rfc1123(c.completed));
        }
    }
    w.elem("ServerEncrypted", "true");
    if !b.tags.is_empty() {
        w.elem("TagCount", &b.tags.len().to_string());
    }
    if b.kind == Kind::Append {
        w.elem("Sealed", if b.sealed { "true" } else { "false" });
    }
    w.close();
    if meta {
        sc::metadata_xml(w, &b.meta);
    }
    if tags && !b.tags.is_empty() {
        w.open("Tags").open("TagSet");
        for (k, v) in &b.tags {
            w.open("Tag").elem("Key", k).elem("Value", v).close();
        }
        w.close().close();
    }
    w.close();
}

pub fn list_blobs(svc: &Service, req: &ServiceRequest, account: &str, container: &str) -> Result<Response> {
    let prefix = req.q("prefix").unwrap_or("").to_string();
    let delimiter = req.q("delimiter").filter(|d| !d.is_empty()).map(str::to_string);
    let max = sc::max_results(req)?;
    let inc = includes(req);
    for i in &inc {
        if !matches!(
            i.as_str(),
            "snapshots" | "metadata" | "uncommittedblobs" | "copy" | "deleted" | "tags" | "versions" | "deletedwithversions" | "immutabilitypolicy" | "legalhold" | "permissions" | ""
        ) {
            return Err(invalid_query("include"));
        }
    }
    let has = |n: &str| inc.iter().any(|i| i == n);
    if delimiter.is_some() && has("snapshots") {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "UnsupportedQueryParameter", "One of the query parameters specified in the request URI is not supported. (include=snapshots with delimiter)"));
    }
    let marker = req.q("marker").and_then(sc::decode_marker);
    let st = svc.state();
    let mut s = st.lock();
    let c = s.account(account).containers.get(container).ok_or_else(not_found_container)?;
    let mut w = XmlWriter::new();
    let ep = endpoint(req);
    w.open_attrs("EnumerationResults", &[("ServiceEndpoint", &ep), ("ContainerName", container)]);
    if !prefix.is_empty() {
        w.elem("Prefix", &prefix);
    }
    if let Some(m) = req.q("marker") {
        w.elem("Marker", m);
    }
    if req.has_q("maxresults") {
        w.elem("MaxResults", &max.to_string());
    }
    if let Some(d) = &delimiter {
        w.elem("Delimiter", d);
    }
    w.open("Blobs");
    let (skip_prefix, start) = match marker.as_deref() {
        Some(m) if m.starts_with("P:") => (Some(m[2..].to_string()), m[2..].to_string()),
        Some(m) if m.starts_with("B:") => (None, m[2..].to_string()),
        _ => (None, String::new()),
    };
    let mut count = 0;
    let mut next: Option<String> = None;
    let mut last_prefix: Option<String> = skip_prefix.clone();
    let empty_snaps = Vec::new();
    for (name, b) in c.blobs.range(start.clone()..) {
        if !name.starts_with(&prefix) {
            // Names with the prefix are contiguous in sort order.
            if name.as_str() > prefix.as_str() {
                break;
            }
            continue;
        }
        if let Some(d) = &delimiter {
            let rest = &name[prefix.len()..];
            if let Some(i) = rest.find(d.as_str()) {
                let p = format!("{}{}", &name[..prefix.len() + i], d);
                if last_prefix.as_deref() == Some(p.as_str()) {
                    continue;
                }
                if count == max {
                    next = Some(format!("P:{p}"));
                    break;
                }
                count += 1;
                w.open("BlobPrefix").elem("Name", &p).close();
                last_prefix = Some(p);
                continue;
            }
        }
        if !b.exists && !has("uncommittedblobs") {
            continue;
        }
        let snaps = if has("snapshots") { c.snapshots.get(name).unwrap_or(&empty_snaps) } else { &empty_snaps };
        if count + snaps.len() + 1 > max && count > 0 {
            next = Some(format!("B:{name}"));
            break;
        }
        for snap in snaps {
            blob_xml(&mut w, snap, has("metadata"), has("tags"), has("copy"));
            count += 1;
        }
        blob_xml(&mut w, b, has("metadata"), has("tags"), has("copy"));
        count += 1;
    }
    // Snapshots of deleted base blobs.
    if has("snapshots") && next.is_none() {
        for (name, snaps) in c.snapshots.range(start..) {
            if c.blobs.contains_key(name) || !name.starts_with(&prefix) {
                continue;
            }
            for snap in snaps {
                blob_xml(&mut w, snap, has("metadata"), has("tags"), has("copy"));
            }
        }
    }
    w.close();
    match next {
        Some(n) => w.elem("NextMarker", &sc::encode_marker(&n)),
        None => w.empty("NextMarker"),
    };
    w.close();
    Ok(sc::xml_response(req, StatusCode::OK, doc(w.finish())))
}

// ------------------------------------------------------------------ tag queries

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

/// A conjunction of comparisons (`"k" = 'v' AND @container = 'c'`).
#[derive(Debug, Clone, PartialEq)]
pub struct Where {
    pub terms: Vec<(String, Op, String)>,
}

pub fn parse_where(s: &str) -> std::result::Result<Where, String> {
    let mut terms = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let skip_ws = |i: &mut usize| {
        while *i < chars.len() && chars[*i].is_whitespace() {
            *i += 1;
        }
    };
    loop {
        skip_ws(&mut i);
        if i >= chars.len() {
            break;
        }
        // Key: "quoted", @container, or bare.
        let key = if chars[i] == '"' {
            let start = i + 1;
            let end = chars[start..].iter().position(|c| *c == '"').ok_or("unterminated key")? + start;
            i = end + 1;
            chars[start..end].iter().collect::<String>()
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() && !"=<>".contains(chars[i]) {
                i += 1;
            }
            chars[start..i].iter().collect::<String>()
        };
        if key.is_empty() {
            return Err("empty key".into());
        }
        skip_ws(&mut i);
        let op = match (chars.get(i), chars.get(i + 1)) {
            (Some('>'), Some('=')) => {
                i += 2;
                Op::Ge
            }
            (Some('<'), Some('=')) => {
                i += 2;
                Op::Le
            }
            (Some('='), _) => {
                i += 1;
                Op::Eq
            }
            (Some('>'), _) => {
                i += 1;
                Op::Gt
            }
            (Some('<'), _) => {
                i += 1;
                Op::Lt
            }
            _ => return Err("expected an operator".into()),
        };
        skip_ws(&mut i);
        if chars.get(i) != Some(&'\'') {
            return Err("expected a quoted value".into());
        }
        let start = i + 1;
        let mut value = String::new();
        let mut j = start;
        loop {
            match chars.get(j) {
                None => return Err("unterminated value".into()),
                Some('\'') if chars.get(j + 1) == Some(&'\'') => {
                    value.push('\'');
                    j += 2;
                }
                Some('\'') => break,
                Some(c) => {
                    value.push(*c);
                    j += 1;
                }
            }
        }
        i = j + 1;
        if key.starts_with('@') && !key.eq_ignore_ascii_case("@container") {
            return Err("unknown property".into());
        }
        if key.eq_ignore_ascii_case("@container") && op != Op::Eq {
            return Err("@container supports = only".into());
        }
        terms.push((key, op, value));
        skip_ws(&mut i);
        if i >= chars.len() {
            break;
        }
        let rest: String = chars[i..].iter().take(3).collect();
        if rest.eq_ignore_ascii_case("and") {
            i += 3;
        } else {
            return Err("expected AND".into());
        }
    }
    if terms.is_empty() || terms.len() > 10 {
        return Err("bad term count".into());
    }
    Ok(Where { terms })
}

pub fn eval_where(w: &Where, container: &str, tags: &BTreeMap<String, String>) -> bool {
    w.terms.iter().all(|(k, op, v)| {
        if k.eq_ignore_ascii_case("@container") {
            return container == v;
        }
        let Some(actual) = tags.get(k) else { return false };
        match op {
            Op::Eq => actual == v,
            Op::Gt => actual > v,
            Op::Ge => actual >= v,
            Op::Lt => actual < v,
            Op::Le => actual <= v,
        }
    })
}

pub fn find_by_tags(svc: &Service, req: &ServiceRequest, account: &str, only: Option<&str>) -> Result<Response> {
    let expr_text = req.q("where").unwrap_or("").to_string();
    let expr = parse_where(&expr_text).map_err(|e| Denied::new(StatusCode::BAD_REQUEST, "InvalidQueryParameterValue", format!("Error parsing query at or near character position: {e}")))?;
    let max = sc::max_results(req)?;
    let marker = req.q("marker").and_then(sc::decode_marker);
    let st = svc.state();
    let mut s = st.lock();
    let acct = s.account(account);
    if let Some(c) = only {
        if !acct.containers.contains_key(c) {
            return Err(not_found_container());
        }
    }
    let mut w = XmlWriter::new();
    let ep = endpoint(req);
    w.open_attrs("EnumerationResults", &[("ServiceEndpoint", &ep)]);
    w.elem("Where", &expr_text);
    w.open("Blobs");
    let mut count = 0;
    let mut next = None;
    'outer: for (cname, c) in acct.containers.iter() {
        if only.is_some_and(|o| o != cname) {
            continue;
        }
        for (bname, b) in c.blobs.iter() {
            if !b.exists || b.tags.is_empty() {
                continue;
            }
            let key = format!("{cname}\n{bname}");
            if marker.as_ref().is_some_and(|m| key < *m) {
                continue;
            }
            if !eval_where(&expr, cname, &b.tags) {
                continue;
            }
            if count == max {
                next = Some(key);
                break 'outer;
            }
            count += 1;
            w.open("Blob").elem("Name", bname).elem("ContainerName", cname);
            // Only the tags the query names are returned.
            w.open("Tags").open("TagSet");
            for (k, v) in &b.tags {
                if expr.terms.iter().any(|(tk, _, _)| tk == k) {
                    w.open("Tag").elem("Key", k).elem("Value", v).close();
                }
            }
            w.close().close();
            w.close();
        }
    }
    w.close();
    match next {
        Some(n) => w.elem("NextMarker", &sc::encode_marker(&n)),
        None => w.empty("NextMarker"),
    };
    w.close();
    Ok(sc::xml_response(req, StatusCode::OK, doc(w.finish())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_expressions() {
        let w = parse_where(r#""env" = 'prod' AND "n" >= '05' and @container = 'c1'"#).unwrap();
        assert_eq!(w.terms.len(), 3);
        let mut tags = BTreeMap::new();
        tags.insert("env".to_string(), "prod".to_string());
        tags.insert("n".to_string(), "07".to_string());
        assert!(eval_where(&w, "c1", &tags));
        assert!(!eval_where(&w, "c2", &tags));
        assert!(parse_where("\"a\" ~ 'b'").is_err());
        assert!(parse_where("\"a\" = 'it''s'").unwrap().terms[0].2 == "it's");
    }
}
