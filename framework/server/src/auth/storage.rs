// SPDX-License-Identifier: CC0-1.0

//! Azure Storage credentials: Shared Key, Shared Key Lite and shared access
//! signatures (account, service and user delegation SAS) for Blob, Queue and Table.
//!
//! Each verifier rebuilds the string-to-sign exactly as the Storage SDKs do and
//! compares HMAC-SHA256 signatures in constant time against every key the account
//! holds (key1 and key2). Where the canonical form changed between service versions,
//! every published form is tried.

use super::AuthFailure;
use crate::keys::{KeyDirectory, KeyKind};
use crate::routing::RouteKey;
use crate::util::{b64, b64_decode, hmac_sha256, percent_decode, same_secret};
use http::{HeaderMap, Method};

/// What a verified SAS allows. Permission letters are the service's own
/// (`r` read, `a` add, `c` create, `w` write, `d` delete, `l` list, `p` process,
/// `u` update, `t` tags, `f` filter, `x` delete version, `i` set immutability).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SasGrant {
    pub account: String,
    pub kind: SasKind,
    pub permissions: String,
    /// `ss` of an account SAS (`b`, `q`, `t`, `f`).
    pub services: String,
    /// `srt` of an account SAS (`s` service, `c` container, `o` object).
    pub resource_types: String,
    /// `sr` of a service SAS (`c`, `b`, `bs`, `bv`, `d`).
    pub signed_resource: String,
    /// The canonical path the service SAS was signed for, e.g. `/blob/acct/c/b`.
    pub canonical_resource: String,
    /// `si`: a stored access policy whose permissions and window apply.
    pub identifier: Option<String>,
    pub start: Option<String>,
    pub expiry: Option<String>,
    /// `tn`, `spk`, `srk`, `epk`, `erk` of a table SAS.
    pub table_name: Option<String>,
    pub table_range: [Option<String>; 4],
    pub version: String,
    /// `sip`: the client address or IPv4 range (`a-b`) the SAS may be used from.
    pub ip_range: Option<String>,
    /// `spr`: `https`, or `https,http` (also the default).
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SasKind {
    #[default]
    Account,
    Service,
    UserDelegation,
}

impl SasGrant {
    /// Whether the signed permissions include `letter`. A service SAS bound to a
    /// stored access policy defers to the policy; the service checks that itself.
    pub fn allows(&self, letter: char) -> bool {
        self.permissions.contains(letter)
    }

    pub fn allows_service(&self, key: RouteKey) -> bool {
        match self.kind {
            SasKind::Account => self.services.contains(match key {
                RouteKey::Blob => 'b',
                RouteKey::Queue => 'q',
                RouteKey::Table => 't',
                _ => 'x',
            }),
            _ => true,
        }
    }

    pub fn allows_resource_type(&self, letter: char) -> bool {
        self.kind != SasKind::Account || self.resource_types.contains(letter)
    }
}

impl SasGrant {
    /// Check `spr` and `sip` against how the request arrived. `scheme` is `http`
    /// or `https`; `peer` is the client's address (`None` for in-process calls,
    /// which have no network address to restrict).
    pub fn check_restrictions(&self, scheme: &str, peer: Option<std::net::IpAddr>) -> Result<(), AuthFailure> {
        if let Some(spr) = &self.protocol {
            let allowed: Vec<String> = spr.split(',').map(|p| p.trim().to_ascii_lowercase()).collect();
            if !allowed.iter().any(|p| p == scheme) {
                return Err(storage_auth_failed(&format!("This request is not authorized to perform this operation using this protocol ({scheme}; the SAS allows {spr}).")));
            }
        }
        if let (Some(sip), Some(peer)) = (&self.ip_range, peer) {
            if !ip_in_range(peer, sip) {
                return Err(storage_auth_failed(&format!("This request is not authorized to perform this operation from source IP {peer} (the SAS allows {sip}).")));
            }
        }
        Ok(())
    }
}

/// Whether `ip` is the address `range` names, or lies within an IPv4 range `a-b`.
fn ip_in_range(ip: std::net::IpAddr, range: &str) -> bool {
    use std::net::IpAddr;
    let ip = ip.to_canonical();
    match range.split_once('-') {
        None => range.trim().parse::<IpAddr>().is_ok_and(|r| r.to_canonical() == ip),
        Some((lo, hi)) => match (ip, lo.trim().parse::<std::net::Ipv4Addr>(), hi.trim().parse::<std::net::Ipv4Addr>()) {
            (IpAddr::V4(ip), Ok(lo), Ok(hi)) => (u32::from(lo)..=u32::from(hi)).contains(&u32::from(ip)),
            _ => false,
        },
    }
}

fn storage_auth_failed(detail: &str) -> AuthFailure {
    AuthFailure::new(
        http::StatusCode::FORBIDDEN,
        "AuthenticationFailed",
        &format!(
            "Server failed to authenticate the request. Make sure the value of Authorization header \
             is formed correctly including the signature.\n{detail}"
        ),
    )
}

/// Decode a raw query into pairs WITHOUT treating `+` as a space (what `unquote` in
/// the SDK signers does).
fn raw_query_pairs(raw: Option<&str>) -> Vec<(String, String)> {
    raw.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn hv<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("")
}

/// `x-ms-*` headers as `name:value\n` lines. `dash_insensitive` orders names the way
/// the Storage collation does (ignoring `-`), the other order is plain byte order.
fn canonical_headers(headers: &HeaderMap, dash_insensitive: bool) -> String {
    let mut list: Vec<(String, String)> = headers
        .iter()
        .filter(|(n, _)| n.as_str().starts_with("x-ms-"))
        .map(|(n, v)| {
            let value = v.to_str().unwrap_or("").trim();
            let unfolded = value.split_whitespace().collect::<Vec<_>>().join(" ");
            (n.as_str().to_string(), if value.contains('\n') { unfolded } else { value.to_string() })
        })
        .collect();
    if dash_insensitive {
        list.sort_by(|a, b| a.0.replace('-', "").cmp(&b.0.replace('-', "")).then(a.0.cmp(&b.0)));
    } else {
        list.sort();
    }
    list.iter().map(|(n, v)| format!("{n}:{v}\n")).collect()
}

fn canonical_resource_full(account: &str, raw_path: &str, raw_query: Option<&str>) -> String {
    let mut out = format!("/{account}{raw_path}");
    let mut pairs = raw_query_pairs(raw_query);
    pairs.sort();
    for (k, v) in pairs {
        out.push_str(&format!("\n{}:{}", k.to_ascii_lowercase(), v));
    }
    out
}

fn canonical_resource_comp(account: &str, raw_path: &str, raw_query: Option<&str>) -> String {
    let comp = raw_query_pairs(raw_query).into_iter().find(|(k, _)| k == "comp").map(|(_, v)| v);
    match comp {
        Some(c) => format!("/{account}{raw_path}?comp={c}"),
        None => format!("/{account}{raw_path}"),
    }
}

/// Inputs every storage verifier needs.
pub struct StorageRequest<'a> {
    pub key: RouteKey,
    pub method: &'a Method,
    pub raw_path: &'a str,
    pub raw_query: Option<&'a str>,
    pub headers: &'a HeaderMap,
    /// The account the route names, if any (host-style or path-style).
    pub route_account: Option<&'a str>,
}

/// Verify `Authorization: SharedKey|SharedKeyLite <account>:<signature>`.
pub fn verify_shared_key(req: &StorageRequest<'_>, keys: &KeyDirectory) -> Result<String, AuthFailure> {
    let auth = hv(req.headers, "authorization");
    let (scheme, rest) = auth.split_once(' ').unwrap_or((auth, ""));
    let (account, signature) = rest
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| storage_auth_failed("The Authorization header is not of the form SharedKey account:signature."))?;
    if let Some(route_account) = req.route_account {
        if !route_account.eq_ignore_ascii_case(account) && route_account != crate::BARE_HOST_RESOURCE {
            return Err(storage_auth_failed(&format!(
                "The MAC signature found in the HTTP request is for account '{account}', but the request addresses account '{route_account}'."
            )));
        }
    }
    let entries = keys.keys(KeyKind::Storage, account);
    if entries.is_empty() {
        return Err(storage_auth_failed(&format!("The storage account '{account}' does not exist.")));
    }
    let provided = b64_decode(signature).unwrap_or_default();
    let candidates = string_to_sign_candidates(req, scheme, account);
    for entry in &entries {
        let Some(key) = b64_decode(&entry.value) else { continue };
        for sts in &candidates {
            if same_secret(&hmac_sha256(&key, sts.as_bytes()), &provided) {
                return Ok(account.to_string());
            }
        }
    }
    Err(storage_auth_failed(&format!(
        "The MAC signature found in the HTTP request '{signature}' is not the same as any computed signature. \
         Server used following string to sign: '{}'.",
        candidates.first().map(String::as_str).unwrap_or("")
    )))
}

fn string_to_sign_candidates(req: &StorageRequest<'_>, scheme: &str, account: &str) -> Vec<String> {
    let h = |n: &str| hv(req.headers, n);
    let verb = req.method.as_str();
    let date = if h("x-ms-date").is_empty() { h("date") } else { h("x-ms-date") };
    let mut out = Vec::new();
    match (req.key, scheme) {
        (RouteKey::Table, "SharedKey") => {
            out.push(format!(
                "{verb}\n{}\n{}\n{date}\n{}",
                h("content-md5"),
                h("content-type"),
                canonical_resource_comp(account, req.raw_path, req.raw_query)
            ));
        }
        (RouteKey::Table, _) => {
            out.push(format!("{date}\n{}", canonical_resource_comp(account, req.raw_path, req.raw_query)));
        }
        (_, "SharedKeyLite") => {
            for dash in [false, true] {
                out.push(format!(
                    "{verb}\n{}\n{}\n{}\n{}{}",
                    h("content-md5"),
                    h("content-type"),
                    h("date"),
                    canonical_headers(req.headers, dash),
                    canonical_resource_comp(account, req.raw_path, req.raw_query)
                ));
            }
        }
        _ => {
            let content_length = match h("content-length") {
                "0" => "",
                other => other,
            };
            for (dash, length) in [(false, content_length), (true, content_length), (false, h("content-length"))] {
                out.push(format!(
                    "{verb}\n{}\n{}\n{length}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}{}",
                    h("content-encoding"),
                    h("content-language"),
                    h("content-md5"),
                    h("content-type"),
                    h("date"),
                    h("if-modified-since"),
                    h("if-match"),
                    h("if-none-match"),
                    h("if-unmodified-since"),
                    h("range"),
                    canonical_headers(req.headers, dash),
                    canonical_resource_full(account, req.raw_path, req.raw_query)
                ));
            }
        }
    }
    out
}

/// Whether the request carries a SAS (`sig` in the query).
pub fn has_sas(raw_query: Option<&str>) -> bool {
    raw_query_pairs(raw_query).iter().any(|(k, _)| k == "sig")
}

/// Verify a shared access signature in the query string.
///
/// `service_path` is the decoded path below the account (`/container/blob`,
/// `/queue/messages`, `/Tables`), used to rebuild a service SAS's canonical resource.
pub fn verify_sas(
    req: &StorageRequest<'_>,
    service_path: &str,
    keys: &KeyDirectory,
    user_delegation_root: &[u8],
) -> Result<SasGrant, AuthFailure> {
    let q: std::collections::HashMap<String, String> = raw_query_pairs(req.raw_query).into_iter().collect();
    let g = |k: &str| q.get(k).cloned().unwrap_or_default();
    let account = req
        .route_account
        .filter(|a| *a != crate::BARE_HOST_RESOURCE)
        .unwrap_or(crate::DEV_STORAGE_ACCOUNT)
        .to_string();
    let provided = b64_decode(&g("sig")).ok_or_else(|| storage_auth_failed("Signature is not base64."))?;
    let now = chrono::Utc::now();

    // Lifetime first: an expired token is refused with its own message.
    if let Some(se) = q.get("se").filter(|s| !s.is_empty()) {
        match crate::util::parse_iso8601(se) {
            Some(t) if t < now => {
                return Err(storage_auth_failed(&format!(
                    "Signed expiry time [{se}] has to be after signed start time and the current time."
                )))
            }
            None => return Err(storage_auth_failed(&format!("se is mandatory. Cannot be empty or invalid ({se})."))),
            _ => {}
        }
    }
    if let Some(st) = q.get("st").filter(|s| !s.is_empty()) {
        if crate::util::parse_iso8601(st).is_some_and(|t| t > now + chrono::Duration::minutes(15)) {
            return Err(storage_auth_failed("Signature not valid in the specified time frame."));
        }
    }

    let segs: Vec<String> = service_path.split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    let mut grant = SasGrant {
        account: account.clone(),
        permissions: g("sp"),
        services: g("ss"),
        resource_types: g("srt"),
        signed_resource: g("sr"),
        identifier: q.get("si").cloned().filter(|s| !s.is_empty()),
        start: q.get("st").cloned(),
        expiry: q.get("se").cloned(),
        table_name: q.get("tn").cloned(),
        table_range: [q.get("spk").cloned(), q.get("srk").cloned(), q.get("epk").cloned(), q.get("erk").cloned()],
        version: g("sv"),
        ip_range: q.get("sip").cloned().filter(|s| !s.is_empty()),
        protocol: q.get("spr").cloned().filter(|s| !s.is_empty()),
        ..Default::default()
    };
    // Azure requires an expiry, unless a stored access policy (`si`) supplies one.
    if grant.expiry.as_deref().unwrap_or("").is_empty() && grant.identifier.is_none() {
        return Err(storage_auth_failed("Signed expiry time (se) is mandatory unless the SAS names a stored access policy (si)."));
    }

    let account_keys: Vec<Vec<u8>> = keys
        .keys(KeyKind::Storage, &account)
        .iter()
        .filter_map(|k| b64_decode(&k.value))
        .collect();
    let join = |fields: &[String]| fields.join("\n");

    if q.contains_key("ss") {
        grant.kind = SasKind::Account;
        let base = [g("sp"), g("ss"), g("srt"), g("st"), g("se"), g("sip"), g("spr"), g("sv")];
        let mut with_scope = format!("{account}\n");
        let mut without_scope = format!("{account}\n");
        for f in &base {
            with_scope.push_str(f);
            with_scope.push('\n');
            without_scope.push_str(f);
            without_scope.push('\n');
        }
        with_scope.push_str(&g("ses"));
        with_scope.push('\n');
        for key in &account_keys {
            for sts in [&with_scope, &without_scope] {
                if same_secret(&hmac_sha256(key, sts.as_bytes()), &provided) {
                    return Ok(grant);
                }
            }
        }
        return Err(storage_auth_failed(&format!(
            "Signature did not match. String to sign used was {}",
            with_scope.replace('\n', "\\n")
        )));
    }

    // Service or user delegation SAS: rebuild the canonical resource.
    let canonical = match req.key {
        RouteKey::Blob => {
            let container = segs.first().cloned().unwrap_or_default();
            match g("sr").as_str() {
                "c" => format!("/blob/{account}/{container}"),
                "d" => {
                    let depth: usize = g("sdd").parse().unwrap_or(0);
                    let dir: Vec<&str> = segs.iter().skip(1).take(depth).map(String::as_str).collect();
                    format!("/blob/{account}/{container}/{}", dir.join("/"))
                }
                _ => format!("/blob/{account}/{}", segs.join("/")),
            }
        }
        RouteKey::Queue => format!("/queue/{account}/{}", segs.first().cloned().unwrap_or_default()),
        RouteKey::Table => format!("/table/{account}/{}", g("tn").to_ascii_lowercase()),
        _ => String::new(),
    };
    grant.canonical_resource = canonical.clone();

    let head = vec![g("sp"), g("st"), g("se"), canonical.clone()];
    let tail_blob = |with_scope: bool| {
        let mut t = vec![g("sip"), g("spr"), g("sv"), g("sr"), q.get("snapshot").cloned().or(q.get("versionid").cloned()).unwrap_or_default()];
        if with_scope {
            t.push(g("ses"));
        }
        t.extend([g("rscc"), g("rscd"), g("rsce"), g("rscl"), g("rsct")]);
        t
    };

    if q.contains_key("skoid") {
        grant.kind = SasKind::UserDelegation;
        let udk = user_delegation_key_value(
            user_delegation_root,
            &g("skoid"),
            &g("sktid"),
            &g("skt"),
            &g("ske"),
            &g("sks"),
            &g("skv"),
        );
        let key_fields = vec![g("skoid"), g("sktid"), g("skt"), g("ske"), g("sks"), g("skv")];
        let mut candidates = Vec::new();
        match req.key {
            RouteKey::Queue => {
                for extra in [vec![g("skdutid"), g("sduoid")], vec![]] {
                    let mut f = head.clone();
                    f.extend(key_fields.clone());
                    f.extend(extra);
                    f.extend([g("sip"), g("spr"), g("sv")]);
                    candidates.push(join(&f));
                }
            }
            _ => {
                let variants: Vec<(Vec<String>, bool)> = vec![
                    (vec![g("saoid"), g("suoid"), g("scid"), g("skdutid"), g("sduoid")], true),
                    (vec![g("saoid"), g("suoid"), g("scid")], true),
                    (vec![g("saoid"), g("suoid"), g("scid")], false),
                    (vec![], false),
                ];
                for (extra, with_scope) in variants {
                    for srh_srq in [true, false] {
                        let mut f = head.clone();
                        f.extend(key_fields.clone());
                        f.extend(extra.clone());
                        let mut t = tail_blob(with_scope);
                        if srh_srq {
                            // srh / srq sit between `ses` and the response headers.
                            let at = t.len() - 5;
                            t.insert(at, g("srq"));
                            t.insert(at, g("srh"));
                        }
                        f.extend(t);
                        candidates.push(join(&f));
                    }
                }
            }
        }
        for sts in &candidates {
            if same_secret(&hmac_sha256(&udk, sts.as_bytes()), &provided) {
                return Ok(grant);
            }
        }
        return Err(storage_auth_failed("Signature did not match for the user delegation SAS."));
    }

    grant.kind = SasKind::Service;
    let mut candidates = Vec::new();
    match req.key {
        RouteKey::Blob => {
            for with_scope in [true, false] {
                let mut f = head.clone();
                f.push(g("si"));
                f.extend(tail_blob(with_scope));
                candidates.push(join(&f));
            }
        }
        RouteKey::Queue => {
            let mut f = head.clone();
            f.extend([g("si"), g("sip"), g("spr"), g("sv")]);
            candidates.push(join(&f));
        }
        RouteKey::Table => {
            let mut f = head.clone();
            f.extend([g("si"), g("sip"), g("spr"), g("sv"), g("spk"), g("srk"), g("epk"), g("erk")]);
            candidates.push(join(&f));
        }
        _ => {}
    }
    for key in &account_keys {
        for sts in &candidates {
            if same_secret(&hmac_sha256(key, sts.as_bytes()), &provided) {
                return Ok(grant);
            }
        }
    }
    Err(storage_auth_failed(&format!(
        "Signature did not match. String to sign used was {}",
        candidates.first().map(|s| s.replace('\n', "\\n")).unwrap_or_default()
    )))
}

/// The value of a user delegation key, derived from its signed fields with a secret
/// only this emulator holds, so `Get User Delegation Key` and the SAS verifier agree
/// without storing anything.
pub fn user_delegation_key_value(
    root: &[u8],
    oid: &str,
    tid: &str,
    start: &str,
    expiry: &str,
    service: &str,
    version: &str,
) -> Vec<u8> {
    hmac_sha256(root, format!("{oid}\n{tid}\n{start}\n{expiry}\n{service}\n{version}").as_bytes())
}

/// The base64 form a client receives in `<Value>`.
pub fn user_delegation_key_b64(root: &[u8], oid: &str, tid: &str, start: &str, expiry: &str, service: &str, version: &str) -> String {
    b64(user_delegation_key_value(root, oid, tid, start, expiry, service, version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{register_well_known, KeyDirectory};

    fn sign(sts: &str) -> String {
        b64(hmac_sha256(&b64_decode(crate::DEV_STORAGE_KEY).unwrap(), sts.as_bytes()))
    }

    #[test]
    fn shared_key_blob_round_trip() {
        let mut keys = KeyDirectory::default();
        register_well_known(&mut keys);
        let mut headers = HeaderMap::new();
        headers.insert("x-ms-date", "Sun, 06 Dec 2026 10:00:00 GMT".parse().unwrap());
        headers.insert("x-ms-version", "2025-01-05".parse().unwrap());
        let sts = "PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Sun, 06 Dec 2026 10:00:00 GMT\nx-ms-version:2025-01-05\n/devstoreaccount1/devstoreaccount1/c\nrestype:container";
        headers.insert(
            "authorization",
            format!("SharedKey devstoreaccount1:{}", sign(sts)).parse().unwrap(),
        );
        let req = StorageRequest {
            key: RouteKey::Blob,
            method: &Method::PUT,
            raw_path: "/devstoreaccount1/c",
            raw_query: Some("restype=container"),
            headers: &headers,
            route_account: Some("devstoreaccount1"),
        };
        assert_eq!(verify_shared_key(&req, &keys).unwrap(), "devstoreaccount1");
        let mut bad = headers.clone();
        bad.insert("authorization", "SharedKey devstoreaccount1:AAAA".parse().unwrap());
        let req = StorageRequest { headers: &bad, ..req };
        assert!(verify_shared_key(&req, &keys).is_err());
    }

    #[test]
    fn account_sas() {
        let mut keys = KeyDirectory::default();
        register_well_known(&mut keys);
        let sts = "devstoreaccount1\nrl\nb\nsco\n\n2099-01-01T00:00:00Z\n\nhttps\n2025-01-05\n\n";
        let query = format!(
            "sv=2025-01-05&ss=b&srt=sco&sp=rl&se=2099-01-01T00%3A00%3A00Z&spr=https&sig={}",
            crate::util::percent_encode(&sign(sts))
        );
        let headers = HeaderMap::new();
        let req = StorageRequest {
            key: RouteKey::Blob,
            method: &Method::GET,
            raw_path: "/c",
            raw_query: Some(&query),
            headers: &headers,
            route_account: Some("devstoreaccount1"),
        };
        let grant = verify_sas(&req, "/c", &keys, b"root").unwrap();
        assert!(grant.allows('r') && !grant.allows('w'));
        // spr=https: refused over plain HTTP.
        assert!(grant.check_restrictions("https", None).is_ok());
        assert!(grant.check_restrictions("http", None).is_err());
    }

    #[test]
    fn account_sas_without_expiry_is_refused() {
        let mut keys = KeyDirectory::default();
        register_well_known(&mut keys);
        let sts = "devstoreaccount1\nrl\nb\nsco\n\n\n\n\n2025-01-05\n\n";
        let query = format!("sv=2025-01-05&ss=b&srt=sco&sp=rl&sig={}", crate::util::percent_encode(&sign(sts)));
        let headers = HeaderMap::new();
        let req = StorageRequest {
            key: RouteKey::Blob,
            method: &Method::GET,
            raw_path: "/c",
            raw_query: Some(&query),
            headers: &headers,
            route_account: Some("devstoreaccount1"),
        };
        let err = verify_sas(&req, "/c", &keys, b"root").unwrap_err();
        assert!(err.message.contains("mandatory"), "{}", err.message);
    }

    #[test]
    fn sas_ip_ranges() {
        let grant = |sip: &str| SasGrant { ip_range: Some(sip.into()), ..Default::default() };
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        assert!(grant("127.0.0.1").check_restrictions("https", ip("127.0.0.1")).is_ok());
        assert!(grant("127.0.0.1").check_restrictions("https", ip("::ffff:127.0.0.1")).is_ok());
        assert!(grant("127.0.0.1").check_restrictions("https", ip("10.0.0.1")).is_err());
        assert!(grant("10.0.0.0-10.0.0.255").check_restrictions("https", ip("10.0.0.77")).is_ok());
        assert!(grant("10.0.0.0-10.0.0.255").check_restrictions("https", ip("10.0.1.0")).is_err());
        // In-process requests have no address to check.
        assert!(grant("10.0.0.1").check_restrictions("https", None).is_ok());
        let both = SasGrant { protocol: Some("https,http".into()), ..Default::default() };
        assert!(both.check_restrictions("http", None).is_ok());
    }
}
