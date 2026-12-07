// SPDX-License-Identifier: CC0-1.0

//! Certificates, their policies and operations, issuers and contacts.
//!
//! Each certificate version has a key and a secret with the same name and
//! version, as in the service: the key holds the private key and the secret its
//! PKCS#12 or PEM export.

use crate::crypto::{Curve, Material};
use crate::keys::{self, KeyVersion};
use crate::secrets::{method_not_allowed, SecretVersion};
use crate::{backup_blob, check_name, new_version, now_unix, read_backup, tags_of, Attrs, Ctx, Deleted, Kind, KvError, KvResult, Vault, Version, Versioned, RECOVERABLE_DAYS};
use emulator_server::util::{b64, b64_decode, b64url};
use emulator_server::{json_response, set_header, Response};
use http::{Method, StatusCode};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};

pub const PKCS12: &str = "application/x-pkcs12";
pub const PEM: &str = "application/x-pem-file";

#[derive(Debug, Clone)]
pub struct CertVersion {
    pub version: String,
    pub cer: Vec<u8>,
    /// Issuer certificates that came with an import or merge.
    pub chain: Vec<Vec<u8>>,
    pub attrs: Attrs,
    pub tags: Option<Map<String, Value>>,
}

impl Version for CertVersion {
    fn version(&self) -> &str {
        &self.version
    }
    fn attrs(&self) -> &Attrs {
        &self.attrs
    }
}

impl CertVersion {
    fn to_json(&self) -> Value {
        json!({
            "version": self.version,
            "cer": b64(&self.cer),
            "chain": self.chain.iter().map(b64).collect::<Vec<_>>(),
            "attributes": self.attrs.to_json(),
            "tags": self.tags,
        })
    }

    fn from_json(v: &Value) -> Self {
        CertVersion {
            version: v["version"].as_str().unwrap_or("").to_string(),
            cer: v["cer"].as_str().and_then(b64_decode).unwrap_or_default(),
            chain: v["chain"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().and_then(b64_decode)).collect()).unwrap_or_default(),
            attrs: Attrs::from_json(&v["attributes"]),
            tags: v["tags"].as_object().cloned(),
        }
    }
}

/// A certificate operation waiting for an issuer (or kept after completing).
#[derive(Debug, Clone)]
pub struct PendingOp {
    pub name: String,
    pub version: String,
    pub material: Material,
    pub csr: Vec<u8>,
    pub issuer: String,
    pub status: String,
    pub status_details: Option<String>,
    pub cancellation_requested: bool,
    pub request_id: String,
    pub error: Option<Value>,
    pub attrs: Attrs,
    pub tags: Option<Map<String, Value>>,
}

fn op_json(ctx: &Ctx<'_>, op: &PendingOp) -> Value {
    let mut o = json!({
        "id": format!("{}/certificates/{}/pending", ctx.base, op.name),
        "issuer": { "name": op.issuer },
        "csr": b64(&op.csr),
        "cancellation_requested": op.cancellation_requested,
        "status": op.status,
        "status_details": op.status_details,
        "request_id": op.request_id,
    });
    if op.status == "completed" {
        o["target"] = json!(format!("{}/certificates/{}", ctx.base, op.name));
    }
    if let Some(e) = &op.error {
        o["error"] = e.clone();
    }
    o
}

/// Parsed facts about a DER certificate.
struct CertInfo {
    nbf: i64,
    exp: i64,
    subject: String,
    sans: Value,
    spki: Vec<u8>,
}

fn cert_info(der: &[u8]) -> KvResult<CertInfo> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).map_err(|_| KvError::bad("The certificate is not a valid X.509 certificate."))?;
    let mut dns = vec![];
    let mut emails = vec![];
    let mut upns = vec![];
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => dns.push(json!(d)),
                GeneralName::RFC822Name(e) => emails.push(json!(e)),
                GeneralName::OtherName(oid, v) if oid.to_id_string() == "1.3.6.1.4.1.311.20.2.3" => {
                    // [0] EXPLICIT UTF8String
                    if let Some(pos) = v.iter().position(|&b| b == 0x0c) {
                        if let Some(&len) = v.get(pos + 1) {
                            if let Some(s) = v.get(pos + 2..pos + 2 + len as usize) {
                                upns.push(json!(String::from_utf8_lossy(s)));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut sans = json!({});
    if !dns.is_empty() {
        sans["dns_names"] = json!(dns);
    }
    if !emails.is_empty() {
        sans["emails"] = json!(emails);
    }
    if !upns.is_empty() {
        sans["upns"] = json!(upns);
    }
    Ok(CertInfo {
        nbf: c.validity().not_before.timestamp(),
        exp: c.validity().not_after.timestamp(),
        subject: c.subject().to_string(),
        sans,
        spki: c.public_key().raw.to_vec(),
    })
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let body = b64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = vec![];
    let mut rest = pem;
    while let Some(i) = rest.find(&begin) {
        let after = &rest[i + begin.len()..];
        let Some(j) = after.find(&end) else { break };
        let body: String = after[..j].chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(der) = b64_decode(&body) {
            out.push(der);
        }
        rest = &after[j + end.len()..];
    }
    out
}

// ---------------------------------------------------------------------------
// Policies.

fn default_lifetime_actions() -> Value {
    json!([{ "trigger": { "lifetime_percentage": 80 }, "action": { "action_type": "AutoRenew" } }])
}

/// Fill a policy's defaults, as the service does on create.
fn normalize_policy(ctx: &Ctx<'_>, name: &str, p: &Value, old: Option<&Value>) -> Value {
    let mut p = if p.is_object() { p.clone() } else { json!({}) };
    let key = p.get("key_props").cloned().unwrap_or(json!({}));
    let kty = key.get("kty").and_then(Value::as_str).unwrap_or("RSA").to_string();
    let mut kp = json!({
        "exportable": key.get("exportable").and_then(Value::as_bool).unwrap_or(true),
        "kty": kty,
        "reuse_key": key.get("reuse_key").and_then(Value::as_bool).unwrap_or(false),
    });
    if kty.to_ascii_uppercase().starts_with("RSA") {
        kp["key_size"] = json!(key.get("key_size").and_then(Value::as_u64).unwrap_or(2048));
    } else {
        kp["crv"] = json!(key.get("crv").and_then(Value::as_str).unwrap_or("P-256"));
    }
    p["key_props"] = kp;
    let ct = p["secret_props"].get("contentType").and_then(Value::as_str).unwrap_or(PKCS12).to_string();
    p["secret_props"] = json!({ "contentType": ct });
    let x = p.get("x509_props").cloned().unwrap_or(json!({}));
    let rsa = kty.to_ascii_uppercase().starts_with("RSA");
    let default_usage = if rsa { json!(["digitalSignature", "keyEncipherment"]) } else { json!(["digitalSignature", "keyAgreement"]) };
    let mut xp = json!({
        "subject": x.get("subject").and_then(Value::as_str).unwrap_or(""),
        "ekus": x.get("ekus").filter(|e| e.is_array()).cloned().unwrap_or(json!(["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"])),
        "key_usage": x.get("key_usage").filter(|e| e.is_array()).cloned().unwrap_or(default_usage),
        "validity_months": x.get("validity_months").and_then(Value::as_u64).unwrap_or(12),
        "basic_constraints": { "ca": false },
    });
    if let Some(s) = x.get("sans").filter(|s| s.is_object()) {
        xp["sans"] = s.clone();
    }
    p["x509_props"] = xp;
    if !p.get("lifetime_actions").is_some_and(Value::is_array) {
        p["lifetime_actions"] = default_lifetime_actions();
    }
    let issuer = p.get("issuer").cloned().unwrap_or(json!({}));
    let mut ip = json!({ "name": issuer.get("name").and_then(Value::as_str).unwrap_or("Unknown") });
    for f in ["cty", "cert_transparency"] {
        if let Some(v) = issuer.get(f) {
            ip[f] = v.clone();
        }
    }
    p["issuer"] = ip;
    let now = now_unix();
    let created = old.and_then(|o| o["attributes"]["created"].as_i64()).unwrap_or(now);
    let enabled = p["attributes"].get("enabled").and_then(Value::as_bool).unwrap_or(true);
    p["attributes"] = json!({ "enabled": enabled, "created": created, "updated": now });
    p["id"] = json!(format!("{}/certificates/{name}/policy", ctx.base));
    p
}

/// Merge a policy PATCH into the stored one.
fn merge_json(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_object() && b.get(k).is_some_and(Value::is_object) {
                    merge_json(b.get_mut(k).expect("checked"), v);
                } else if !v.is_null() {
                    b.insert(k.clone(), v.clone());
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

fn signature_alg(m: &Material) -> KvResult<&'static rcgen::SignatureAlgorithm> {
    match m {
        Material::Rsa(_) => Ok(&rcgen::PKCS_RSA_SHA256),
        Material::Ec(Curve::P256, _) => Ok(&rcgen::PKCS_ECDSA_P256_SHA256),
        Material::Ec(Curve::P384, _) => Ok(&rcgen::PKCS_ECDSA_P384_SHA384),
        Material::Ec(c, _) => Err(KvError::bad(format!("Certificates with {} keys are not supported by the Azure emulator.", c.name()))),
        Material::Oct(_) => Err(KvError::bad("Certificates need an RSA or EC key.")),
    }
}

fn key_pair(m: &Material) -> KvResult<rcgen::KeyPair> {
    let alg = signature_alg(m)?;
    let pem = pem_block("PRIVATE KEY", &m.to_pkcs8()?);
    rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&pem, alg).map_err(|e| KvError::bad(format!("Cannot use the key for a certificate: {e}")))
}

fn parse_subject(subject: &str) -> KvResult<rcgen::DistinguishedName> {
    use rcgen::DnType;
    let mut dn = rcgen::DistinguishedName::new();
    // Split on commas or semicolons that are not escaped or quoted.
    let mut parts = vec![];
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = subject.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => quoted = !quoted,
            ',' | ';' if !quoted => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    for part in parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').ok_or_else(|| KvError::bad(format!("Invalid subject: '{subject}'.")))?;
        let v = v.trim().to_string();
        let ty = match k.trim().to_ascii_uppercase().as_str() {
            "CN" => DnType::CommonName,
            "O" => DnType::OrganizationName,
            "OU" => DnType::OrganizationalUnitName,
            "L" => DnType::LocalityName,
            "S" | "ST" => DnType::StateOrProvinceName,
            "C" => DnType::CountryName,
            "E" | "EMAILADDRESS" => DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
            "DC" => DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 25]),
            "STREET" => DnType::CustomDnType(vec![2, 5, 4, 9]),
            "SERIALNUMBER" => DnType::CustomDnType(vec![2, 5, 4, 5]),
            other => return Err(KvError::bad(format!("Unsupported subject attribute '{other}'."))),
        };
        dn.push(ty, v);
    }
    Ok(dn)
}

fn params_from_policy(policy: &Value) -> KvResult<rcgen::CertificateParams> {
    use rcgen::{ExtendedKeyUsagePurpose as Eku, KeyUsagePurpose as Ku, SanType};
    let x = &policy["x509_props"];
    let mut params = rcgen::CertificateParams::default();
    let subject = x["subject"].as_str().unwrap_or("");
    let sans = &x["sans"];
    let ia5 = |s: &str| rcgen::Ia5String::try_from(s.to_string()).map_err(|_| KvError::bad(format!("Invalid subject alternative name '{s}'.")));
    for d in sans["dns_names"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        params.subject_alt_names.push(SanType::DnsName(ia5(d)?));
    }
    for e in sans["emails"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        params.subject_alt_names.push(SanType::Rfc822Name(ia5(e)?));
    }
    for u in sans["upns"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        params.subject_alt_names.push(SanType::OtherName((vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3], rcgen::OtherNameValue::Utf8String(u.to_string()))));
    }
    if subject.is_empty() && params.subject_alt_names.is_empty() {
        return Err(KvError::bad("The policy must have a subject or subject alternative names."));
    }
    params.distinguished_name = parse_subject(subject)?;
    for u in x["key_usage"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        params.key_usages.push(match u {
            "digitalSignature" => Ku::DigitalSignature,
            "nonRepudiation" => Ku::ContentCommitment,
            "keyEncipherment" => Ku::KeyEncipherment,
            "dataEncipherment" => Ku::DataEncipherment,
            "keyAgreement" => Ku::KeyAgreement,
            "keyCertSign" => Ku::KeyCertSign,
            "cRLSign" => Ku::CrlSign,
            "encipherOnly" => Ku::EncipherOnly,
            "decipherOnly" => Ku::DecipherOnly,
            other => return Err(KvError::bad(format!("Unknown key usage '{other}'."))),
        });
    }
    for e in x["ekus"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        params.extended_key_usages.push(match e {
            "1.3.6.1.5.5.7.3.1" => Eku::ServerAuth,
            "1.3.6.1.5.5.7.3.2" => Eku::ClientAuth,
            "1.3.6.1.5.5.7.3.3" => Eku::CodeSigning,
            "1.3.6.1.5.5.7.3.4" => Eku::EmailProtection,
            "1.3.6.1.5.5.7.3.8" => Eku::TimeStamping,
            "1.3.6.1.5.5.7.3.9" => Eku::OcspSigning,
            other => Eku::Other(other.split('.').map(|n| n.parse::<u64>().map_err(|_| KvError::bad(format!("Invalid EKU '{other}'.")))).collect::<KvResult<_>>()?),
        });
    }
    let months = x["validity_months"].as_u64().unwrap_or(12).clamp(1, 1200) as i64;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(months * 365 / 12 + if months % 12 == 0 { 0 } else { 1 });
    let mut serial: [u8; 16] = rand::random();
    serial[0] &= 0x7f;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    Ok(params)
}

// ---------------------------------------------------------------------------
// Storing a version: the certificate, its key and its secret.

fn secret_value(content_type: &str, material: &Material, exportable: bool, cer: &[u8], chain: &[Vec<u8>], name: &str) -> KvResult<String> {
    let key = if exportable { Some(material.to_pkcs8()?) } else { None };
    if content_type.eq_ignore_ascii_case(PEM) {
        let mut s = String::new();
        if let Some(k) = &key {
            s.push_str(&pem_block("PRIVATE KEY", k));
        }
        s.push_str(&pem_block("CERTIFICATE", cer));
        for c in chain {
            s.push_str(&pem_block("CERTIFICATE", c));
        }
        Ok(s)
    } else {
        let mut certs = vec![cer.to_vec()];
        certs.extend(chain.iter().cloned());
        Ok(b64(crate::pfx::build(key.as_deref(), &certs, name)))
    }
}

struct NewVersion {
    version: String,
    material: Material,
    cer: Vec<u8>,
    chain: Vec<Vec<u8>>,
    attrs: Attrs,
    tags: Option<Map<String, Value>>,
}

/// Store a certificate version with its key and secret; returns the stored version.
fn store_version(ctx: &Ctx<'_>, v: &mut Vault, name: &str, policy: &Value, nv: NewVersion) -> KvResult<CertVersion> {
    let info = cert_info(&nv.cer)?;
    let exportable = policy["key_props"]["exportable"].as_bool().unwrap_or(true);
    let content_type = policy["secret_props"]["contentType"].as_str().unwrap_or(PKCS12).to_string();
    let mut attrs = nv.attrs.clone();
    attrs.nbf = Some(info.nbf);
    attrs.exp = Some(info.exp);
    let hsm = policy["key_props"]["kty"].as_str().is_some_and(|k| k.to_ascii_uppercase().ends_with("-HSM"));
    let mut key_attrs = attrs.clone();
    key_attrs.exportable = Some(exportable);
    let mut kv = KeyVersion::new(nv.material.clone(), hsm, None, key_attrs, nv.tags.clone());
    kv.version = nv.version.clone();
    if let Some(ops) = key_ops_for(policy, &nv.material) {
        kv.key_ops = ops;
    }
    let value = secret_value(&content_type, &nv.material, exportable, &nv.cer, &nv.chain, name)?;
    let sv = SecretVersion {
        version: nv.version.clone(),
        value,
        content_type: Some(content_type),
        attrs: attrs.clone(),
        tags: nv.tags.clone(),
        kid: Some(ctx.id(Kind::Key, name, &nv.version)),
        managed: true,
    };
    let cv = CertVersion { version: nv.version, cer: nv.cer, chain: nv.chain, attrs, tags: nv.tags };
    // Check every store first so a failure leaves nothing behind.
    for (deleted, kind) in [(v.certs.deleted.contains_key(&name.to_ascii_lowercase()), Kind::Certificate), (v.keys.deleted.contains_key(&name.to_ascii_lowercase()), Kind::Key), (v.secrets.deleted.contains_key(&name.to_ascii_lowercase()), Kind::Secret)] {
        if deleted {
            return Err(crate::in_deleted_state(kind, name));
        }
    }
    if v.keys.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|k| !k.managed) || v.secrets.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|s| !s.managed) {
        return Err(KvError::new(StatusCode::CONFLICT, "Conflict", format!("A key or secret named {name} already exists and is not managed by a certificate.")));
    }
    keys::add_managed(v, name, kv)?;
    v.secrets.push(Kind::Secret, name, sv)?;
    let stored = v.certs.push(Kind::Certificate, name, cv)?.clone();
    v.cert_policies.insert(name.to_ascii_lowercase(), policy.clone());
    Ok(stored)
}

fn key_ops_for(policy: &Value, m: &Material) -> Option<Vec<String>> {
    let usage: Vec<&str> = policy["x509_props"]["key_usage"].as_array()?.iter().filter_map(Value::as_str).collect();
    let mut ops = vec![];
    if usage.iter().any(|u| matches!(*u, "digitalSignature" | "nonRepudiation" | "keyCertSign" | "cRLSign")) {
        ops.extend(["sign", "verify"]);
    }
    if matches!(m, Material::Rsa(_)) && usage.iter().any(|u| matches!(*u, "keyEncipherment" | "dataEncipherment")) {
        ops.extend(["encrypt", "decrypt", "wrapKey", "unwrapKey"]);
    }
    if ops.is_empty() {
        return None;
    }
    Some(ops.into_iter().map(str::to_string).collect())
}

// ---------------------------------------------------------------------------
// Responses.

fn x5t(der: &[u8]) -> String {
    b64url(Sha1::digest(der))
}

fn bundle(ctx: &Ctx<'_>, name: &str, c: &CertVersion, policy: Option<&Value>) -> Value {
    let mut o = json!({
        "id": ctx.id(Kind::Certificate, name, &c.version),
        "kid": ctx.id(Kind::Key, name, &c.version),
        "sid": ctx.id(Kind::Secret, name, &c.version),
        "x5t": x5t(&c.cer),
        "cer": b64(&c.cer),
        "attributes": c.attrs.to_json(),
    });
    if let Some(t) = &c.tags {
        o["tags"] = json!(t);
    }
    if let Some(p) = policy {
        o["policy"] = p.clone();
    }
    o
}

fn item(ctx: &Ctx<'_>, name: &str, c: &CertVersion, with_version: bool) -> Value {
    let id = if with_version { ctx.id(Kind::Certificate, name, &c.version) } else { format!("{}/certificates/{name}", ctx.base) };
    let mut o = json!({ "id": id, "x5t": x5t(&c.cer), "attributes": c.attrs.to_json() });
    if let Some(t) = &c.tags {
        o["tags"] = json!(t);
    }
    o
}

fn deleted_info(ctx: &Ctx<'_>, d: &Deleted<CertVersion>, mut o: Value) -> Value {
    o["recoveryId"] = json!(format!("{}/deletedcertificates/{}", ctx.base, d.object.name));
    o["deletedDate"] = json!(d.deleted_date);
    o["scheduledPurgeDate"] = json!(d.deleted_date + RECOVERABLE_DAYS * 86400);
    o
}

// ---------------------------------------------------------------------------
// Operations.

fn create(ctx: &Ctx<'_>, name: &str) -> KvResult<Response> {
    check_name(name)?;
    let body = ctx.body()?;
    let old_policy = ctx.with_state(|v| Ok(v.cert_policies.get(&name.to_ascii_lowercase()).cloned()))?;
    let requested = body.get("policy").filter(|p| p.is_object()).cloned().or_else(|| old_policy.clone()).ok_or_else(|| KvError::bad("The certificate policy is required."))?;
    let mut policy = normalize_policy(ctx, name, &requested, old_policy.as_ref());
    if body.get("policy").is_none() {
        policy["attributes"] = old_policy.as_ref().map(|p| p["attributes"].clone()).unwrap_or(policy["attributes"].clone());
    }
    let issuer = policy["issuer"]["name"].as_str().unwrap_or("Unknown").to_string();
    let kp = &policy["key_props"];
    // Reuse the current key when the policy says so.
    let reuse = if kp["reuse_key"].as_bool().unwrap_or(false) {
        ctx.with_state(|v| Ok(v.keys.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).filter(|k| k.managed).map(|k| k.material.clone())))?
    } else {
        None
    };
    let material = match reuse {
        Some(m) => m,
        None => keys::generate(kp["kty"].as_str().unwrap_or("RSA"), kp["key_size"].as_u64(), kp["crv"].as_str())?.0,
    };
    let params = params_from_policy(&policy)?;
    let kp_rc = key_pair(&material)?;
    let mut csr_params = params.clone();
    csr_params.serial_number = None;
    let csr = csr_params.serialize_request(&kp_rc).map_err(|e| KvError::bad(format!("Cannot build the CSR: {e}")))?.der().to_vec();
    let mut attrs = Attrs::new();
    attrs.apply(body.get("attributes"));
    let mut op = PendingOp {
        name: name.to_string(),
        version: new_version(),
        material: material.clone(),
        csr,
        issuer: issuer.clone(),
        status: "inProgress".into(),
        status_details: Some("Pending certificate created. Certificate request is in progress. This may take some time based on the issuer provider. Please check again later.".into()),
        cancellation_requested: false,
        request_id: new_version(),
        error: None,
        attrs: attrs.clone(),
        tags: tags_of(&body),
    };
    let result = ctx.with_state(|v| {
        if v.certs.deleted.contains_key(&name.to_ascii_lowercase()) {
            return Err(crate::in_deleted_state(Kind::Certificate, name));
        }
        if !issuer.eq_ignore_ascii_case("Unknown") {
            // Self, and any configured issuer: issued at once (self-signed).
            let cert = params.self_signed(&kp_rc).map_err(|e| KvError::bad(format!("Cannot issue the certificate: {e}")))?;
            store_version(ctx, v, name, &policy, NewVersion { version: op.version.clone(), material: material.clone(), cer: cert.der().to_vec(), chain: vec![], attrs: attrs.clone(), tags: op.tags.clone() })?;
            op.status = "completed".into();
            op.status_details = None;
        } else {
            v.cert_policies.insert(name.to_ascii_lowercase(), policy.clone());
        }
        v.cert_ops.insert(name.to_ascii_lowercase(), op.clone());
        // The service always answers a create with an operation in progress (clients
        // poll before they fetch the certificate), even when it completes at once.
        let mut first = op.clone();
        first.status = "inProgress".into();
        Ok(op_json(ctx, &first))
    })?;
    let mut r = json_response(StatusCode::ACCEPTED, &result);
    let api = ctx.req.q("api-version").unwrap_or("7.5");
    set_header(&mut r, "location", format!("{}/certificates/{name}/pending?api-version={api}", ctx.base));
    set_header(&mut r, "retry-after", "1");
    Ok(r)
}

fn import(ctx: &Ctx<'_>, name: &str) -> KvResult<Response> {
    check_name(name)?;
    let body = ctx.body()?;
    let value = body.get("value").and_then(Value::as_str).ok_or_else(|| KvError::bad("The 'value' property is required."))?;
    let pwd = body.get("pwd").and_then(Value::as_str).unwrap_or("");
    let declared = body["policy"]["secret_props"]["contentType"].as_str();
    let is_pem = declared.is_some_and(|c| c.eq_ignore_ascii_case(PEM)) || value.contains("-----BEGIN");
    let (material, certs) = if is_pem {
        let text = if value.contains("-----BEGIN") { value.to_string() } else { String::from_utf8(b64_decode(value).unwrap_or_default()).unwrap_or_default() };
        let certs = pem_blocks(&text, "CERTIFICATE");
        (Material::from_pem(&text)?, certs)
    } else {
        let der = b64_decode(value.trim()).ok_or_else(|| KvError::bad("The certificate value is neither PEM nor base64 PKCS#12."))?;
        let c = crate::pfx::parse(&der, pwd).map_err(|e| KvError::bad(e.to_string()))?;
        let key = c.keys.first().ok_or_else(|| KvError::bad("The PKCS#12 data has no private key."))?;
        (Material::from_pkcs8(key)?, c.certs)
    };
    if certs.is_empty() {
        return Err(KvError::bad("No certificate found in the imported data."));
    }
    // The leaf is the certificate whose key matches.
    let spki = key_pair(&material)?.public_key_der();
    let leaf_index = certs.iter().position(|c| cert_info(c).is_ok_and(|i| i.spki == spki)).ok_or_else(|| KvError::bad("Private key and certificate do not match."))?;
    let mut chain = certs.clone();
    let cer = chain.remove(leaf_index);
    let info = cert_info(&cer)?;
    let mut base = body.get("policy").filter(|p| p.is_object()).cloned().unwrap_or(json!({}));
    // Fill what the certificate itself says.
    let mut derived = json!({
        "key_props": match &material {
            Material::Rsa(_) => json!({ "kty": "RSA", "key_size": material.key_size() }),
            Material::Ec(c, _) => json!({ "kty": "EC", "crv": c.name() }),
            Material::Oct(_) => json!({}),
        },
        "secret_props": { "contentType": if is_pem { PEM } else { PKCS12 } },
        "x509_props": { "subject": info.subject, "sans": info.sans, "validity_months": ((info.exp - info.nbf) / (86400 * 30)).max(1) },
        "issuer": { "name": "Unknown" },
    });
    merge_json(&mut derived, &base);
    base = derived;
    let old = ctx.with_state(|v| Ok(v.cert_policies.get(&name.to_ascii_lowercase()).cloned()))?;
    let policy = normalize_policy(ctx, name, &base, old.as_ref());
    let mut attrs = Attrs::new();
    attrs.apply(body.get("attributes"));
    let tags = tags_of(&body);
    ctx.with_state(|v| {
        let stored = store_version(ctx, v, name, &policy, NewVersion { version: new_version(), material, cer, chain, attrs, tags })?;
        Ok(bundle(ctx, name, &stored, Some(&policy)))
    })
    .map(|b| json_response(StatusCode::OK, &b))
}

fn merge(ctx: &Ctx<'_>, name: &str) -> KvResult<Response> {
    let body = ctx.body()?;
    let x5c: Vec<Vec<u8>> = body["x5c"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().and_then(b64_decode)).collect()).unwrap_or_default();
    if x5c.is_empty() {
        return Err(KvError::bad("The 'x5c' property is required."));
    }
    ctx.with_state(|v| {
        let op = v.cert_ops.get(&name.to_ascii_lowercase()).cloned().ok_or_else(|| KvError::new(StatusCode::NOT_FOUND, "PendingCertificateNotFound", format!("Pending certificate not found: {name}")))?;
        if op.status != "inProgress" {
            return Err(KvError::bad("The certificate operation is not in progress."));
        }
        let spki = key_pair(&op.material)?.public_key_der();
        let mut chain = x5c.clone();
        let cer = chain.remove(0);
        if cert_info(&cer)?.spki != spki {
            return Err(KvError::bad("Public key from x509 certificate and key of this instance doesn't match"));
        }
        let policy = v.cert_policies.get(&name.to_ascii_lowercase()).cloned().unwrap_or(json!({}));
        let mut attrs = op.attrs.clone();
        attrs.apply(body.get("attributes"));
        let tags = if body.get("tags").is_some() { tags_of(&body) } else { op.tags.clone() };
        let stored = store_version(ctx, v, name, &policy, NewVersion { version: op.version.clone(), material: op.material.clone(), cer, chain, attrs, tags })?;
        if let Some(o) = v.cert_ops.get_mut(&name.to_ascii_lowercase()) {
            o.status = "completed".into();
            o.status_details = None;
        }
        Ok(bundle(ctx, name, &stored, Some(&policy)))
    })
    .map(|b| json_response(StatusCode::CREATED, &b))
}

fn issuer_json(ctx: &Ctx<'_>, name: &str, i: &Value) -> Value {
    let mut o = i.clone();
    o["id"] = json!(format!("{}/certificates/issuers/{name}", ctx.base));
    if let Some(c) = o.get_mut("credentials").and_then(Value::as_object_mut) {
        c.remove("pwd");
    }
    o
}

fn contacts_json(ctx: &Ctx<'_>, c: &Value) -> Value {
    json!({ "id": format!("{}/certificates/contacts", ctx.base), "contacts": c })
}

fn cascade_delete(v: &mut Vault, name: &str) -> KvResult<()> {
    if v.keys.live.contains_key(&name.to_ascii_lowercase()) {
        v.keys.delete(Kind::Key, name)?;
    }
    if v.secrets.live.contains_key(&name.to_ascii_lowercase()) {
        v.secrets.delete(Kind::Secret, name)?;
    }
    Ok(())
}

fn backup(v: &Vault, name: &str) -> KvResult<Value> {
    let key = name.to_ascii_lowercase();
    let o = v.certs.live.get(&key).ok_or_else(|| crate::not_found(Kind::Certificate, name))?;
    let keys = v.keys.live.get(&key).map(|k| k.versions.iter().map(KeyVersion::to_json).collect::<KvResult<Vec<_>>>()).transpose()?;
    let secrets = v.secrets.live.get(&key).map(|s| s.versions.iter().map(|x| x.to_json(true)).collect::<Vec<_>>());
    Ok(json!({
        "name": o.name,
        "versions": o.versions.iter().map(CertVersion::to_json).collect::<Vec<_>>(),
        "policy": v.cert_policies.get(&key),
        "keys": keys,
        "secrets": secrets,
    }))
}

fn restore(ctx: &Ctx<'_>, doc: &Value) -> KvResult<Value> {
    let name = doc["name"].as_str().unwrap_or("").to_string();
    let key = name.to_ascii_lowercase();
    let versions: Vec<CertVersion> = doc["versions"].as_array().map(|a| a.iter().map(CertVersion::from_json).collect()).unwrap_or_default();
    if versions.is_empty() {
        return Err(KvError::bad("Empty backup."));
    }
    let key_versions = doc["keys"].as_array().map(|a| a.iter().map(KeyVersion::from_json).collect::<KvResult<Vec<_>>>()).transpose()?;
    let secret_versions: Option<Vec<SecretVersion>> = doc["secrets"].as_array().map(|a| a.iter().map(SecretVersion::from_json).collect());
    ctx.with_state(|v| {
        if v.certs.live.contains_key(&key) || v.keys.live.contains_key(&key) || v.secrets.live.contains_key(&key) {
            return Err(KvError::new(StatusCode::CONFLICT, "Conflict", format!("Certificate {name} already exists.")));
        }
        if v.certs.deleted.contains_key(&key) {
            return Err(crate::in_deleted_state(Kind::Certificate, &name));
        }
        if let Some(kv) = key_versions {
            v.keys.live.insert(key.clone(), Versioned { name: name.clone(), versions: kv });
        }
        if let Some(sv) = secret_versions {
            v.secrets.live.insert(key.clone(), Versioned { name: name.clone(), versions: sv });
        }
        let policy = doc.get("policy").filter(|p| !p.is_null()).cloned();
        if let Some(p) = &policy {
            v.cert_policies.insert(key.clone(), p.clone());
        }
        v.certs.live.insert(key.clone(), Versioned { name: name.clone(), versions });
        Ok(bundle(ctx, &name, v.certs.live[&key].latest().expect("versions"), policy.as_ref()))
    })
}

pub fn handle(ctx: &Ctx<'_>, segs: &[String]) -> KvResult<Response> {
    let m = ctx.req.method.clone();
    let ok = |v: Value| Ok(json_response(StatusCode::OK, &v));
    let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
    let lower: Vec<String> = rest.iter().map(|s| s.to_ascii_lowercase()).collect();
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();
    if segs[0].eq_ignore_ascii_case("deletedcertificates") {
        return match (m, rest.as_slice()) {
            (Method::GET, []) => {
                let items = ctx.with_state(|v| Ok(v.certs.deleted.values().map(|d| deleted_info(ctx, d, item(ctx, &d.object.name, d.object.latest().expect("versions"), false))).collect::<Vec<_>>()))?;
                ctx.page(items)
            }
            (Method::GET, [name]) => ctx
                .with_state(|v| {
                    let d = v.certs.deleted.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::deleted_not_found(Kind::Certificate, name))?;
                    let policy = v.cert_policies.get(&name.to_ascii_lowercase());
                    Ok(deleted_info(ctx, d, bundle(ctx, &d.object.name, d.object.latest().expect("versions"), policy)))
                })
                .and_then(ok),
            (Method::DELETE, [name]) => {
                ctx.with_state(|v| {
                    v.certs.purge(Kind::Certificate, name)?;
                    let key = name.to_ascii_lowercase();
                    v.keys.deleted.remove(&key);
                    v.secrets.deleted.remove(&key);
                    v.cert_policies.remove(&key);
                    v.cert_ops.remove(&key);
                    Ok(())
                })?;
                Ok(emulator_server::empty(StatusCode::NO_CONTENT))
            }
            (Method::POST, [name, "recover"]) => ctx
                .with_state(|v| {
                    let key = name.to_ascii_lowercase();
                    let o = v.certs.recover(Kind::Certificate, name)?.clone();
                    if v.keys.deleted.contains_key(&key) {
                        v.keys.recover(Kind::Key, name)?;
                    }
                    if v.secrets.deleted.contains_key(&key) {
                        v.secrets.recover(Kind::Secret, name)?;
                    }
                    Ok(bundle(ctx, &o.name, o.latest().expect("versions"), v.cert_policies.get(&key)))
                })
                .and_then(ok),
            _ => Err(method_not_allowed()),
        };
    }
    match (m.clone(), lower.as_slice()) {
        (Method::GET, []) => {
            let items = ctx.with_state(|v| Ok(v.certs.live.values().filter_map(|o| o.latest().map(|c| item(ctx, &o.name, c, false))).collect::<Vec<_>>()))?;
            return ctx.page(items);
        }
        (_, ["contacts"]) => {
            return match m {
                Method::GET => ctx.with_state(|v| v.contacts.clone().map(|c| contacts_json(ctx, &c)).ok_or_else(|| KvError::new(StatusCode::NOT_FOUND, "ContactsNotFound", "Contacts not found"))).and_then(ok),
                Method::PUT => {
                    let body = ctx.body()?;
                    let c = body.get("contacts").cloned().unwrap_or(json!([]));
                    ctx.with_state(|v| {
                        v.contacts = Some(c.clone());
                        Ok(contacts_json(ctx, &c))
                    })
                    .and_then(ok)
                }
                Method::DELETE => ctx.with_state(|v| v.contacts.take().map(|c| contacts_json(ctx, &c)).ok_or_else(|| KvError::new(StatusCode::NOT_FOUND, "ContactsNotFound", "Contacts not found"))).and_then(ok),
                _ => Err(method_not_allowed()),
            };
        }
        (Method::GET, ["issuers"]) => {
            let items = ctx.with_state(|v| Ok(v.issuers.values().map(|i| json!({ "id": format!("{}/certificates/issuers/{}", ctx.base, i["_name"].as_str().unwrap_or("")), "provider": i["provider"] })).collect::<Vec<_>>()))?;
            return ctx.page(items);
        }
        (_, ["issuers", _]) => {
            let name = rest[1];
            check_name(name)?;
            let key = name.to_ascii_lowercase();
            let strip = |mut i: Value| {
                if let Some(o) = i.as_object_mut() {
                    o.remove("_name");
                }
                issuer_json(ctx, name, &i)
            };
            return match m {
                Method::GET => ctx.with_state(|v| v.issuers.get(&key).cloned().map(strip).ok_or_else(|| KvError::new(StatusCode::NOT_FOUND, "CertificateIssuerNotFound", format!("Issuer not found: {name}")))).and_then(ok),
                Method::PUT | Method::PATCH => {
                    let body = ctx.body()?;
                    ctx.with_state(|v| {
                        let now = now_unix();
                        let mut i = match (m == Method::PATCH, v.issuers.get(&key)) {
                            (true, Some(old)) => {
                                let mut o = old.clone();
                                merge_json(&mut o, &body);
                                o
                            }
                            (true, None) => return Err(KvError::new(StatusCode::NOT_FOUND, "CertificateIssuerNotFound", format!("Issuer not found: {name}"))),
                            (false, _) => body.clone(),
                        };
                        if i.get("provider").and_then(Value::as_str).is_none() {
                            return Err(KvError::bad("The issuer provider is required."));
                        }
                        let created = v.issuers.get(&key).and_then(|o| o["attributes"]["created"].as_i64()).unwrap_or(now);
                        let enabled = i["attributes"].get("enabled").and_then(Value::as_bool).unwrap_or(true);
                        i["attributes"] = json!({ "enabled": enabled, "created": created, "updated": now });
                        i["_name"] = json!(name);
                        v.issuers.insert(key.clone(), i.clone());
                        Ok(strip(i))
                    })
                    .and_then(ok)
                }
                Method::DELETE => ctx.with_state(|v| v.issuers.remove(&key).map(strip).ok_or_else(|| KvError::new(StatusCode::NOT_FOUND, "CertificateIssuerNotFound", format!("Issuer not found: {name}")))).and_then(ok),
                _ => Err(method_not_allowed()),
            };
        }
        (Method::POST, ["restore"]) => {
            let body = ctx.body()?;
            let doc = read_backup(Kind::Certificate, body["value"].as_str().unwrap_or(""))?;
            return restore(ctx, &doc).and_then(ok);
        }
        _ => {}
    }
    let name = rest.first().copied().unwrap_or("");
    let key = name.to_ascii_lowercase();
    let pending_not_found = || KvError::new(StatusCode::NOT_FOUND, "PendingCertificateNotFound", format!("Pending certificate not found: {name}"));
    match (m, &lower[1..]) {
        (Method::POST, ["create"]) => create(ctx, name),
        (Method::POST, ["import"]) => import(ctx, name),
        (Method::GET, ["pending"]) => ctx.with_state(|v| v.cert_ops.get(&key).map(|o| op_json(ctx, o)).ok_or_else(pending_not_found)).and_then(ok),
        (Method::PATCH, ["pending"]) => {
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let o = v.cert_ops.get_mut(&key).ok_or_else(pending_not_found)?;
                if body["cancellation_requested"].as_bool() == Some(true) && o.status == "inProgress" {
                    o.cancellation_requested = true;
                    o.status = "cancelled".into();
                    o.status_details = Some("Certificate request cancelled.".into());
                }
                Ok(op_json(ctx, o))
            })
            .and_then(ok)
        }
        (Method::DELETE, ["pending"]) => ctx.with_state(|v| v.cert_ops.remove(&key).map(|o| op_json(ctx, &o)).ok_or_else(pending_not_found)).and_then(ok),
        (Method::POST, ["pending", "merge"]) => merge(ctx, name),
        (Method::GET, ["policy"]) => ctx
            .with_state(|v| v.cert_policies.get(&key).cloned().ok_or_else(|| crate::not_found(Kind::Certificate, name)))
            .and_then(ok),
        (Method::PATCH, ["policy"]) => {
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let cur = v.cert_policies.get(&key).cloned().ok_or_else(|| crate::not_found(Kind::Certificate, name))?;
                let mut merged = cur.clone();
                merge_json(&mut merged, &body);
                let p = normalize_policy(ctx, &v.certs.live.get(&key).map(|o| o.name.clone()).unwrap_or(name.to_string()), &merged, Some(&cur));
                v.cert_policies.insert(key.clone(), p.clone());
                Ok(p)
            })
            .and_then(ok)
        }
        (Method::GET, ["versions"]) => {
            let items = ctx.with_state(|v| {
                let o = v.certs.live.get(&key).ok_or_else(|| crate::not_found(Kind::Certificate, name))?;
                Ok(o.versions.iter().map(|c| item(ctx, &o.name, c, true)).collect::<Vec<_>>())
            })?;
            ctx.page(items)
        }
        (Method::POST, ["backup"]) => ctx.with_state(|v| Ok(json!({ "value": backup_blob(Kind::Certificate, backup(v, name)?) }))).and_then(ok),
        (Method::GET, []) | (Method::GET, [_]) => {
            let version = rest.get(1).copied();
            ctx.with_state(|v| {
                let c = v.certs.get(Kind::Certificate, name, version)?;
                let n = v.certs.live[&key].name.clone();
                let policy = if version.is_none() { v.cert_policies.get(&key) } else { None };
                Ok(bundle(ctx, &n, c, policy))
            })
            .and_then(ok)
        }
        (Method::PATCH, []) | (Method::PATCH, [_]) => {
            let version = rest.get(1).copied();
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let n = v.certs.live.get(&key).map(|o| o.name.clone()).ok_or_else(|| crate::not_found(Kind::Certificate, name))?;
                let ver = v.certs.get(Kind::Certificate, name, version)?.version.clone();
                if let Some(p) = body.get("policy").filter(|p| p.is_object()) {
                    let cur = v.cert_policies.get(&key).cloned().unwrap_or(json!({}));
                    let mut merged = cur.clone();
                    merge_json(&mut merged, p);
                    let np = normalize_policy(ctx, &n, &merged, Some(&cur));
                    v.cert_policies.insert(key.clone(), np);
                }
                let c = v.certs.get_mut(Kind::Certificate, name, Some(&ver))?;
                let (nbf, exp) = (c.attrs.nbf, c.attrs.exp);
                c.attrs.apply(body.get("attributes"));
                c.attrs.nbf = nbf;
                c.attrs.exp = exp;
                if body.get("tags").is_some() {
                    c.tags = tags_of(&body);
                }
                let (enabled, tags) = (c.attrs.enabled, c.tags.clone());
                let c = c.clone();
                // The key and secret follow the certificate's enabled state and tags.
                if let Some(k) = v.keys.live.get_mut(&key).and_then(|o| o.get_mut(Some(&ver))) {
                    k.attrs.enabled = enabled;
                    k.tags = tags.clone();
                }
                if let Some(s) = v.secrets.live.get_mut(&key).and_then(|o| o.get_mut(Some(&ver))) {
                    s.attrs.enabled = enabled;
                    s.tags = tags;
                }
                let policy = v.cert_policies.get(&key);
                Ok(bundle(ctx, &n, &c, policy))
            })
            .and_then(ok)
        }
        (Method::DELETE, []) => ctx
            .with_state(|v| {
                let d = v.certs.delete(Kind::Certificate, name)?.clone();
                cascade_delete(v, name)?;
                v.cert_ops.remove(&key);
                let policy = v.cert_policies.get(&key);
                Ok(deleted_info(ctx, &d, bundle(ctx, &d.object.name, d.object.latest().expect("versions"), policy)))
            })
            .and_then(ok),
        _ => Err(method_not_allowed()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_parsing() {
        assert!(parse_subject("CN=example.com, O=Contoso, C=US").is_ok());
        assert!(parse_subject("CN=\"a, b\"").is_ok());
        assert!(parse_subject("bogus").is_err());
    }

    #[test]
    fn self_signed_from_policy() {
        let policy = json!({ "x509_props": { "subject": "CN=test", "sans": { "dns_names": ["test.example"] }, "key_usage": ["digitalSignature"], "ekus": ["1.3.6.1.5.5.7.3.1"], "validity_months": 12 } });
        for m in [Material::generate_rsa(2048).unwrap(), Material::generate_ec(Curve::P256).unwrap(), Material::generate_ec(Curve::P384).unwrap()] {
            let kp = key_pair(&m).unwrap();
            let cert = params_from_policy(&policy).unwrap().self_signed(&kp).unwrap();
            let info = cert_info(cert.der()).unwrap();
            assert_eq!(info.subject, "CN=test");
            assert_eq!(info.spki, kp.public_key_der());
            let pfx = crate::pfx::build(Some(&m.to_pkcs8().unwrap()), &[cert.der().to_vec()], "x");
            let back = crate::pfx::parse(&pfx, "").unwrap();
            assert_eq!(back.certs[0], cert.der().to_vec());
        }
    }
}
