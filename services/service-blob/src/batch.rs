// SPDX-License-Identifier: CC0-1.0

//! Blob Batch: a `multipart/mixed` body of up to 256 `Delete Blob` or `Set Blob
//! Tier` sub-requests, each authenticated on its own like a top-level request.

use crate::{Result, Service};
use bytes::Bytes;
use emulator_server::auth::Identity;
use emulator_server::{set_header, Response, ServiceRequest};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use storage_common::{self as sc, Denied};

const MAX_SUBREQUESTS: usize = 256;

struct SubRequest {
    content_id: Option<String>,
    method: Method,
    target: String,
    headers: HeaderMap,
}

fn invalid_batch(msg: &str) -> Denied {
    Denied::new(StatusCode::BAD_REQUEST, "InvalidInput", format!("One of the request inputs is not valid. {msg}"))
}

fn parse(body: &str, boundary: &str) -> std::result::Result<Vec<SubRequest>, Denied> {
    let delim = format!("--{boundary}");
    let mut out = Vec::new();
    for part in body.split(&delim).skip(1) {
        let part = part.trim_start_matches("\r\n").trim_start_matches('\n');
        if part.starts_with("--") {
            break;
        }
        let norm = part.replace("\r\n", "\n");
        // MIME headers, blank line, then the HTTP request.
        let (mime, http) = norm.split_once("\n\n").ok_or_else(|| invalid_batch("A batch part has no body."))?;
        let content_id = mime
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-id")).map(|(_, v)| v.trim().to_string()));
        let mut lines = http.lines();
        let request_line = lines.next().ok_or_else(|| invalid_batch("A batch part has no request line."))?;
        let mut it = request_line.split_whitespace();
        let method: Method = it.next().and_then(|m| m.parse().ok()).ok_or_else(|| invalid_batch("Bad request line."))?;
        let target = it.next().ok_or_else(|| invalid_batch("Bad request line."))?.to_string();
        let mut headers = HeaderMap::new();
        for l in lines.by_ref() {
            if l.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim())) {
                    headers.append(k, v);
                }
            }
        }
        out.push(SubRequest { content_id, method, target, headers });
    }
    Ok(out)
}

pub fn handle(svc: &Service, req: &ServiceRequest, account: &str, container: Option<&str>) -> Result<Response> {
    let ct = req.h("content-type").unwrap_or("");
    let boundary = ct
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
        .ok_or_else(|| invalid_batch("The batch request must be multipart/mixed with a boundary."))?;
    let subs = parse(&req.body_str(), &boundary)?;
    if subs.is_empty() {
        return Err(invalid_batch("The batch request contains no operations."));
    }
    if subs.len() > MAX_SUBREQUESTS {
        return Err(Denied::new(StatusCode::BAD_REQUEST, "ExceedsMaxBatchRequestCount", "The batch operation exceeds maximum number of allowed subrequests."));
    }
    let auth = emulator_server::router::authenticator(svc.engine());
    let keys = emulator_server::router::keys(svc.engine());
    let response_boundary = format!("batchresponse_{}", emulator_server::util::new_uuid());
    let mut body = String::new();
    for sub in subs {
        let uri: http::Uri = sub.target.parse().map_err(|_| invalid_batch("Bad sub-request URL."))?;
        let full_path = uri.path().to_string();
        let path = match full_path.strip_prefix(&req.route.prefix) {
            Some(p) if !req.route.prefix.is_empty() => p.to_string(),
            _ => full_path.clone(),
        };
        let path = if path.is_empty() { "/".to_string() } else { path };
        let mut sreq = ServiceRequest {
            method: sub.method.clone(),
            uri: uri.clone(),
            path: path.clone(),
            full_path,
            query: emulator_server::util::parse_query(uri.query()),
            headers: sub.headers.clone(),
            body: Bytes::new(),
            route: req.route.clone(),
            base_url: req.base_url.clone(),
            origin: req.origin.clone(),
            identity: Identity::Anonymous,
            request_id: emulator_server::util::new_uuid(),
            peer: req.peer,
        };
        let allowed = match (&sreq.method, sreq.q("comp")) {
            (&Method::DELETE, None) => true,
            (&Method::PUT, Some(c)) if c.eq_ignore_ascii_case("tier") => true,
            _ => false,
        };
        let in_scope = match container {
            Some(c) => sreq.raw_segments().first().map(|s| emulator_server::util::percent_decode(s)).as_deref() == Some(c),
            None => true,
        };
        let resp = if !allowed {
            Denied::new(StatusCode::BAD_REQUEST, "InvalidInput", "A batch may contain only Delete Blob and Set Blob Tier operations.").xml(&sreq)
        } else if !in_scope {
            Denied::new(StatusCode::BAD_REQUEST, "InvalidInput", "A container batch may address only blobs of that container.").xml(&sreq)
        } else {
            let outcome = {
                let dir = keys.lock();
                auth.authenticate(&sreq, &dir)
            };
            match outcome {
                Ok(id) => {
                    sreq.identity = id;
                    let _ = account;
                    match svc.dispatch(&sreq) {
                        Ok(r) => r,
                        Err(d) => d.xml(&sreq),
                    }
                }
                Err(f) if f.missing => {
                    // A sub-request without credentials inherits the batch's identity.
                    sreq.identity = req.identity.clone();
                    match svc.dispatch(&sreq) {
                        Ok(r) => r,
                        Err(d) => d.xml(&sreq),
                    }
                }
                Err(f) => Denied::new(f.status, &f.code, f.message.clone()).xml(&sreq),
            }
        };
        body.push_str(&format!("--{response_boundary}\r\nContent-Type: application/http\r\n"));
        if let Some(id) = &sub.content_id {
            body.push_str(&format!("Content-ID: {id}\r\n"));
        }
        body.push_str("\r\n");
        let status = resp.status();
        body.push_str(&format!("HTTP/1.1 {} {}\r\n", status.as_u16(), status.canonical_reason().unwrap_or("")));
        let mut headers = resp.headers().clone();
        if !headers.contains_key("x-ms-request-id") {
            if let Ok(v) = HeaderValue::from_str(&sreq.request_id) {
                headers.insert("x-ms-request-id", v);
            }
        }
        for (k, v) in headers.iter() {
            body.push_str(&format!("{}: {}\r\n", k.as_str(), v.to_str().unwrap_or("")));
        }
        body.push_str(&format!("Content-Length: {}\r\n\r\n", resp.body().len()));
        body.push_str(&String::from_utf8_lossy(resp.body()));
        if !resp.body().is_empty() {
            body.push_str("\r\n");
        }
    }
    body.push_str(&format!("--{response_boundary}--\r\n"));
    let mut r = emulator_server::response(StatusCode::ACCEPTED, &format!("multipart/mixed; boundary={response_boundary}"), Bytes::from(body));
    sc::finish(req, &mut r);
    set_header(&mut r, "x-ms-request-id", &req.request_id);
    Ok(r)
}
