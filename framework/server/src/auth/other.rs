// SPDX-License-Identifier: CC0-1.0

//! Shared-key credentials of the non-storage data planes: Cosmos DB master keys,
//! App Configuration HMAC, Service Bus SAS tokens and Event Grid keys.

use super::AuthFailure;
use crate::keys::{KeyDirectory, KeyEntry, KeyKind};
use crate::util::{b64, b64_decode, hmac_sha256, percent_decode, same_secret, sha256};
use http::{HeaderMap, StatusCode};

fn hv<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("")
}

// ---------------------------------------------------------------- Cosmos DB

/// Resource type and resource link a Cosmos DB request is signed over, derived from
/// its path the way the SDKs derive it: an even number of segments names an item
/// (`dbs/db1` → type `dbs`, link `dbs/db1`), an odd number a feed (`dbs/db1/colls`
/// → type `colls`, link `dbs/db1`).
pub fn cosmos_resource(raw_path: &str) -> (String, String) {
    let segs: Vec<String> = raw_path.split('/').filter(|s| !s.is_empty()).map(percent_decode).collect();
    if segs.is_empty() {
        return (String::new(), String::new());
    }
    if segs.len() % 2 == 0 {
        (segs[segs.len() - 2].clone(), segs.join("/"))
    } else {
        (segs[segs.len() - 1].clone(), segs[..segs.len() - 1].join("/"))
    }
}

pub fn verify_cosmos(
    method: &str,
    raw_path: &str,
    headers: &HeaderMap,
    account: &str,
    keys: &KeyDirectory,
) -> Result<bool, AuthFailure> {
    let auth = percent_decode(hv(headers, "authorization"));
    let fields: std::collections::HashMap<&str, &str> =
        auth.split('&').filter_map(|kv| kv.split_once('=')).collect();
    let unauthorized = |msg: &str| AuthFailure::new(StatusCode::UNAUTHORIZED, "Unauthorized", msg);
    match fields.get("type").copied() {
        Some("master") => {}
        Some(other) => {
            return Err(unauthorized(&format!(
                "The authorization type '{other}' is not supported by this endpoint; use the account's master key or an Entra ID token."
            )))
        }
        None => return Err(unauthorized("Required Header authorization is missing. Ensure a valid Authorization token is passed.")),
    }
    let sig = fields.get("sig").and_then(|s| b64_decode(s)).unwrap_or_default();
    let (rtype, link) = cosmos_resource(raw_path);
    let x_date = hv(headers, "x-ms-date").to_ascii_lowercase();
    let http_date = hv(headers, "date").to_ascii_lowercase();
    let mut entries = keys.keys(KeyKind::Cosmos, account);
    if entries.is_empty() && account != crate::BARE_HOST_RESOURCE {
        // A host-style name that was never created through ARM still accepts the
        // well-known emulator key, like the Cosmos DB emulator does.
        entries = keys.keys(KeyKind::Cosmos, crate::BARE_HOST_RESOURCE);
    }
    // Resources addressed by RID (offers, `dbs/{rid}/...`) are signed over the bare,
    // lowercase RID of the item (or of the feed's parent).
    let rid = link.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let candidates = [
        format!("{}\n{}\n{}\n{}\n{}\n", method.to_ascii_lowercase(), rtype.to_ascii_lowercase(), link, x_date, http_date),
        format!("{}\n{}\n{}\n{}\n{}\n", method.to_ascii_lowercase(), rtype.to_ascii_lowercase(), link.to_ascii_lowercase(), x_date, http_date),
        format!("{}\n{}\n{}\n{}\n{}\n", method.to_ascii_lowercase(), rtype.to_ascii_lowercase(), rid, x_date, http_date),
    ];
    for entry in &entries {
        let Some(key) = b64_decode(&entry.value) else { continue };
        for sts in &candidates {
            if same_secret(&hmac_sha256(&key, sts.as_bytes()), &sig) {
                return Ok(entry.read_only);
            }
        }
    }
    tracing::info!(
        method,
        path = raw_path,
        account,
        keys = entries.len(),
        signed = %candidates[0].replace('\n', "\\n"),
        auth_prefix = %auth.chars().take(24).collect::<String>(),
        "Cosmos DB signature refused"
    );
    Err(unauthorized(&format!(
        "The input authorization token can't serve the request. The wrong key is being used or the expected payload is not built as per the protocol. \
         Server used the following payload to sign: '{}'",
        candidates[0].replace('\n', "\\n")
    )))
}

// ---------------------------------------------------------------- App Configuration

pub fn verify_appconfig(
    method: &str,
    path_and_query: &str,
    authority: &str,
    headers: &HeaderMap,
    body: &[u8],
    store: &str,
    keys: &KeyDirectory,
) -> Result<(String, bool), AuthFailure> {
    let unauthorized = |msg: &str| AuthFailure::new(StatusCode::UNAUTHORIZED, "Unauthorized", msg);
    let auth = hv(headers, "authorization");
    let rest = auth.strip_prefix("HMAC-SHA256").unwrap_or("").trim();
    let params: std::collections::HashMap<&str, &str> = rest
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let credential = params.get("Credential").copied().unwrap_or("");
    let signed_headers = params.get("SignedHeaders").copied().unwrap_or("x-ms-date;host;x-ms-content-sha256");
    let signature = params.get("Signature").and_then(|s| b64_decode(s)).unwrap_or_default();
    let content_hash = hv(headers, "x-ms-content-sha256");
    if !content_hash.is_empty() && content_hash != b64(sha256(body)) {
        return Err(unauthorized("The x-ms-content-sha256 header does not match the request body."));
    }
    let values: Vec<String> = signed_headers
        .split(';')
        .map(|h| if h.eq_ignore_ascii_case("host") { authority.to_string() } else { hv(headers, h).to_string() })
        .collect();
    let sts = format!("{}\n{}\n{}", method.to_ascii_uppercase(), path_and_query, values.join(";"));
    let entry: Option<KeyEntry> = keys.keys(KeyKind::AppConfig, store).into_iter().find(|k| k.name == credential);
    let Some(entry) = entry else {
        return Err(unauthorized(&format!("Invalid Credential: '{credential}' is not a key of this store.")));
    };
    let secret = b64_decode(&entry.value).unwrap_or_else(|| entry.value.as_bytes().to_vec());
    if same_secret(&hmac_sha256(&secret, sts.as_bytes()), &signature) {
        Ok((credential.to_string(), entry.read_only))
    } else {
        Err(unauthorized("Invalid Signature"))
    }
}

// ---------------------------------------------------------------- Service Bus

/// A verified Service Bus / Event Hubs SAS token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbGrant {
    pub key_name: String,
    pub rights: Vec<String>,
    /// The entity the rule is scoped to (an entity-level rule), if any.
    pub scope: Option<String>,
    /// The `sr` audience the token was signed for.
    pub resource: String,
}

/// Verify `SharedAccessSignature sr=..&sig=..&se=..&skn=..` for `namespace`.
pub fn verify_servicebus_token(token: &str, namespace: &str, keys: &KeyDirectory) -> Result<SbGrant, AuthFailure> {
    let unauthorized = |msg: &str| AuthFailure::new(StatusCode::UNAUTHORIZED, "401", msg);
    let body = token.trim().strip_prefix("SharedAccessSignature").unwrap_or(token).trim();
    let raw: std::collections::HashMap<&str, &str> =
        body.split('&').filter_map(|kv| kv.split_once('=')).collect();
    let sr_raw = raw.get("sr").copied().unwrap_or("");
    let se = raw.get("se").copied().unwrap_or("");
    let skn = percent_decode(raw.get("skn").copied().unwrap_or(""));
    let sig = b64_decode(&percent_decode(raw.get("sig").copied().unwrap_or(""))).unwrap_or_default();
    let expiry: i64 = se.parse().unwrap_or(0);
    if expiry < chrono::Utc::now().timestamp() {
        return Err(unauthorized(&format!("ExpiredToken: The token is expired. Expiration time: '{se}'")));
    }
    let resource = percent_decode(sr_raw);
    let mut entries = keys.keys(KeyKind::ServiceBus, namespace);
    if entries.is_empty() {
        entries = keys.keys(KeyKind::ServiceBus, crate::BARE_HOST_RESOURCE);
    }
    // The SDK signs `quote_plus(sr)`; other SDKs sign the lowercase-encoded form.
    let sign_inputs = [
        format!("{sr_raw}\n{se}"),
        format!("{}\n{se}", crate::util::percent_encode(&resource)),
        format!("{}\n{se}", crate::util::percent_encode(&resource.to_ascii_lowercase())),
    ];
    for entry in entries.iter().filter(|e| e.name == skn) {
        for input in &sign_inputs {
            if same_secret(&hmac_sha256(entry.value.as_bytes(), input.as_bytes()), &sig) {
                return Ok(SbGrant {
                    key_name: skn.clone(),
                    rights: entry.rights.clone(),
                    scope: entry.scope.clone(),
                    resource: resource.clone(),
                });
            }
        }
    }
    Err(unauthorized(&format!("InvalidSignature: The token has an invalid signature (key name '{skn}').")))
}

// ---------------------------------------------------------------- Event Grid

pub fn verify_eventgrid(headers: &HeaderMap, topic: &str, keys: &KeyDirectory) -> Result<(), AuthFailure> {
    let unauthorized = |msg: &str| AuthFailure::new(StatusCode::UNAUTHORIZED, "Unauthorized", msg);
    let entries = keys.keys(KeyKind::EventGrid, topic);
    // Topics take `aeg-sas-key`; namespace topics `Authorization: SharedAccessKey <key>`.
    let key = match hv(headers, "aeg-sas-key") {
        "" => hv(headers, "authorization").strip_prefix("SharedAccessKey ").unwrap_or("").trim(),
        k => k,
    };
    if !key.is_empty() {
        return if entries.iter().any(|e| same_secret(e.value.as_bytes(), key.as_bytes())) {
            Ok(())
        } else {
            Err(unauthorized("The request authorization key is not authorized for this topic."))
        };
    }
    let token = {
        let t = hv(headers, "aeg-sas-token");
        if t.is_empty() {
            hv(headers, "authorization").strip_prefix("SharedAccessSignature ").unwrap_or("")
        } else {
            t
        }
    };
    let fields: std::collections::HashMap<&str, &str> =
        token.split('&').filter_map(|kv| kv.split_once('=')).collect();
    let r = fields.get("r").copied().unwrap_or("");
    let e = fields.get("e").copied().unwrap_or("");
    let s = b64_decode(&percent_decode(fields.get("s").copied().unwrap_or(""))).unwrap_or_default();
    let input = format!("r={r}&e={e}");
    let signed = entries.iter().any(|entry| {
        let key = b64_decode(&entry.value).unwrap_or_else(|| entry.value.as_bytes().to_vec());
        same_secret(&hmac_sha256(&key, input.as_bytes()), &s)
    });
    if !signed {
        return Err(unauthorized("The request authorization token is not valid for this topic."));
    }
    // A valid signature is not enough: the token must not have expired, and must
    // have been made for this topic (a key shared by several topics in a domain
    // signs tokens for each of them).
    let expiry = percent_decode(e);
    match parse_eventgrid_expiry(&expiry) {
        Some(t) if t > chrono::Utc::now() => {}
        Some(_) => return Err(unauthorized(&format!("The request authorization token has expired (e={expiry})."))),
        None => return Err(unauthorized(&format!("The request authorization token's expiry 'e={expiry}' is not a date and time."))),
    }
    let resource = percent_decode(r);
    if !token_resource_names(&resource, topic) {
        return Err(unauthorized(&format!("The request authorization token was made for '{resource}', not for '{topic}'.")));
    }
    Ok(())
}

/// The expiry of an Event Grid SAS token: the SDKs write it in the formats of
/// Python's `str(datetime)`, .NET's en-US `DateTime.ToString()` and ISO 8601.
/// A time without an offset is UTC.
fn parse_eventgrid_expiry(e: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{DateTime, NaiveDateTime, Utc};
    let e = e.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(e) {
        return Some(t.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%dT%H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(t) = DateTime::parse_from_str(e, f) {
            return Some(t.with_timezone(&Utc));
        }
    }
    for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S"] {
        if let Ok(t) = NaiveDateTime::parse_from_str(e, f) {
            return Some(t.and_utc());
        }
    }
    None
}

/// Whether the resource URL a token was signed for names `topic`, by host
/// (`https://<topic>.<region>.eventgrid.azure.net/...`) or by path
/// (`https://127.0.0.1:9298/eventgrid/<topic>/...`).
fn token_resource_names(resource: &str, topic: &str) -> bool {
    if topic == crate::BARE_HOST_RESOURCE {
        return true;
    }
    let Ok(url) = url::Url::parse(resource) else { return false };
    let first_label = url.host_str().and_then(|h| h.split('.').next()).unwrap_or("");
    first_label.eq_ignore_ascii_case(topic)
        || url.path_segments().is_some_and(|mut segs| segs.any(|s| s.eq_ignore_ascii_case(topic)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosmos_paths() {
        assert_eq!(cosmos_resource("/dbs/db1"), ("dbs".into(), "dbs/db1".into()));
        assert_eq!(cosmos_resource("/dbs/db1/colls"), ("colls".into(), "dbs/db1".into()));
        assert_eq!(cosmos_resource("/dbs/db1/colls/c1/docs"), ("docs".into(), "dbs/db1/colls/c1".into()));
        assert_eq!(cosmos_resource("/"), ("".into(), "".into()));
    }

    #[test]
    fn eventgrid_token_expiry_formats() {
        for e in ["2099-01-01 00:00:00", "2099-01-01 00:00:00.123456+00:00", "2099-01-01T00:00:00Z", "1/1/2099 12:00:00 AM", "01/01/2099 13:00:00"] {
            assert!(parse_eventgrid_expiry(e).is_some_and(|t| t > chrono::Utc::now()), "{e}");
        }
        assert!(parse_eventgrid_expiry("tomorrow").is_none());
    }

    fn eg_token(resource: &str, expiry: &str, key: &[u8]) -> HeaderMap {
        let enc = |s: &str| crate::util::percent_encode(s);
        let unsigned = format!("r={}&e={}", enc(resource), enc(expiry));
        let sig = enc(&b64(hmac_sha256(key, unsigned.as_bytes())));
        let mut h = HeaderMap::new();
        h.insert("aeg-sas-token", format!("{unsigned}&s={sig}").parse().unwrap());
        h
    }

    #[test]
    fn eventgrid_tokens_expire_and_are_bound_to_their_topic() {
        let key = b"0123456789abcdef0123456789abcdef";
        let mut keys = KeyDirectory::default();
        for topic in ["t1", "t2"] {
            keys.add(KeyKind::EventGrid, topic, KeyEntry { name: "key1".into(), value: b64(key), read_only: false, rights: vec![], scope: None });
        }
        let url = "https://t1.eastus-1.eventgrid.azure.net/api/events?apiVersion=2018-01-01";
        assert!(verify_eventgrid(&eg_token(url, "2099-01-01 00:00:00", key), "t1", &keys).is_ok());
        assert!(verify_eventgrid(&eg_token("https://127.0.0.1:9298/eventgrid/t1/api/events", "2099-01-01 00:00:00", key), "t1", &keys).is_ok());
        let expired = verify_eventgrid(&eg_token(url, "2020-01-01 00:00:00", key), "t1", &keys).unwrap_err();
        assert!(expired.message.contains("expired"), "{}", expired.message);
        let other = verify_eventgrid(&eg_token(url, "2099-01-01 00:00:00", key), "t2", &keys).unwrap_err();
        assert!(other.message.contains("made for"), "{}", other.message);
        assert!(verify_eventgrid(&eg_token(url, "2099-01-01 00:00:00", b"wrong key wrong key wrong key!!!"), "t1", &keys).is_err());
    }

}
