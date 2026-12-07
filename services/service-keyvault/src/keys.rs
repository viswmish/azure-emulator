// SPDX-License-Identifier: CC0-1.0

//! Keys and the cryptographic operations.

use crate::crypto::{Curve, Material};
use crate::secrets::method_not_allowed;
use crate::{backup_blob, check_name, new_version, now_unix, read_backup, tags_of, Attrs, Ctx, Deleted, Kind, KvError, KvResult, Vault, Version, Versioned, RECOVERABLE_DAYS};
use emulator_server::util::{b64url, b64url_decode};
use emulator_server::{json_response, Response};
use http::{Method, StatusCode};
use rand::RngCore;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub struct KeyVersion {
    pub version: String,
    pub material: Material,
    pub hsm: bool,
    pub key_ops: Vec<String>,
    pub attrs: Attrs,
    pub tags: Option<Map<String, Value>>,
    pub managed: bool,
    pub release_policy: Option<Value>,
}

impl Version for KeyVersion {
    fn version(&self) -> &str {
        &self.version
    }
    fn attrs(&self) -> &Attrs {
        &self.attrs
    }
}

impl KeyVersion {
    pub fn new(material: Material, hsm: bool, key_ops: Option<Vec<String>>, attrs: Attrs, tags: Option<Map<String, Value>>) -> Self {
        let key_ops = key_ops.unwrap_or_else(|| material.default_ops());
        KeyVersion { version: new_version(), material, hsm, key_ops, attrs, tags, managed: false, release_policy: None }
    }

    pub(crate) fn to_json(&self) -> KvResult<Value> {
        Ok(json!({
            "version": self.version,
            "jwk": self.material.jwk(true)?,
            "kty": self.material.kty(false),
            "hsm": self.hsm,
            "key_ops": self.key_ops,
            "attributes": self.attrs.to_json(),
            "tags": self.tags,
            "managed": self.managed,
            "release_policy": self.release_policy,
        }))
    }

    pub(crate) fn from_json(v: &Value) -> KvResult<Self> {
        let mut jwk = v["jwk"].clone();
        jwk["kty"] = v["kty"].clone();
        Ok(KeyVersion {
            version: v["version"].as_str().unwrap_or("").to_string(),
            material: Material::from_jwk(&jwk)?,
            hsm: v["hsm"].as_bool().unwrap_or(false),
            key_ops: str_list(&v["key_ops"]).unwrap_or_default(),
            attrs: Attrs::from_json(&v["attributes"]),
            tags: v["tags"].as_object().cloned(),
            managed: v["managed"].as_bool().unwrap_or(false),
            release_policy: v.get("release_policy").filter(|r| !r.is_null()).cloned(),
        })
    }

    fn allows(&self, op: &str) -> bool {
        self.key_ops.iter().any(|o| o.eq_ignore_ascii_case(op))
    }
}

fn str_list(v: &Value) -> Option<Vec<String>> {
    v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
}

/// The `JsonWebKey` of a version.
pub fn jwk(ctx: &Ctx<'_>, name: &str, k: &KeyVersion) -> Value {
    let mut j = k.material.jwk(false).unwrap_or_else(|_| json!({}));
    j["kid"] = json!(ctx.id(Kind::Key, name, &k.version));
    j["kty"] = json!(k.material.kty(k.hsm));
    j["key_ops"] = json!(k.key_ops);
    j
}

/// The `KeyBundle`.
pub fn bundle(ctx: &Ctx<'_>, name: &str, k: &KeyVersion) -> Value {
    let mut o = json!({ "key": jwk(ctx, name, k), "attributes": k.attrs.to_json() });
    if let Some(t) = &k.tags {
        o["tags"] = json!(t);
    }
    if k.managed {
        o["managed"] = json!(true);
    }
    if let Some(r) = &k.release_policy {
        o["release_policy"] = r.clone();
    }
    o
}

/// The `KeyItem` listings return.
fn item(ctx: &Ctx<'_>, name: &str, k: &KeyVersion, with_version: bool) -> Value {
    let kid = if with_version { ctx.id(Kind::Key, name, &k.version) } else { format!("{}/keys/{name}", ctx.base) };
    let mut o = json!({ "kid": kid, "attributes": k.attrs.to_json() });
    if let Some(t) = &k.tags {
        o["tags"] = json!(t);
    }
    if k.managed {
        o["managed"] = json!(true);
    }
    o
}

fn deleted_info(ctx: &Ctx<'_>, d: &Deleted<KeyVersion>, mut o: Value) -> Value {
    let name = &d.object.name;
    o["recoveryId"] = json!(format!("{}/deletedkeys/{name}", ctx.base));
    o["deletedDate"] = json!(d.deleted_date);
    o["scheduledPurgeDate"] = json!(d.deleted_date + RECOVERABLE_DAYS * 86400);
    o
}

fn deleted_bundle(ctx: &Ctx<'_>, d: &Deleted<KeyVersion>) -> Value {
    let latest = d.object.latest().expect("objects have versions");
    deleted_info(ctx, d, bundle(ctx, &d.object.name, latest))
}

fn usable(k: &KeyVersion, op: &str) -> KvResult<()> {
    if !k.attrs.enabled {
        return Err(KvError::forbidden(format!("Operation {op} is not allowed on a disabled key."), "KeyDisabled"));
    }
    let now = now_unix();
    if k.attrs.nbf.is_some_and(|n| n > now) {
        return Err(KvError::forbidden(format!("Operation {op} is not allowed on a key that is not yet valid."), "KeyNotYetValid"));
    }
    if k.attrs.exp.is_some_and(|e| e < now) && op != "verify" && op != "encrypt" && op != "wrapKey" {
        return Err(KvError::forbidden(format!("Operation {op} is not allowed on an expired key."), "KeyExpired"));
    }
    Ok(())
}

/// Generate material from a create request (also used by certificate policies).
pub fn generate(kty: &str, size: Option<u64>, crv: Option<&str>) -> KvResult<(Material, bool)> {
    let hsm = kty.to_ascii_uppercase().ends_with("-HSM");
    let base = kty.to_ascii_uppercase();
    let base = base.trim_end_matches("-HSM");
    let m = match base {
        "RSA" => Material::generate_rsa(size.unwrap_or(2048) as usize)?,
        "EC" => {
            let curve = match crv {
                Some(c) => Curve::parse(c).ok_or_else(|| KvError::bad(format!("Unsupported curve '{c}'.")))?,
                None => match size {
                    Some(384) => Curve::P384,
                    Some(521) => Curve::P521,
                    _ => Curve::P256,
                },
            };
            Material::generate_ec(curve)?
        }
        "OCT" => Material::generate_oct(size.unwrap_or(256) as usize)?,
        _ => return Err(KvError::bad(format!("Invalid key type '{kty}'."))),
    };
    Ok((m, hsm))
}

/// Store a key version created on behalf of a certificate.
pub fn add_managed(v: &mut Vault, name: &str, mut k: KeyVersion) -> KvResult<()> {
    k.managed = true;
    v.keys.push(Kind::Key, name, k)?;
    Ok(())
}

fn default_rotation_policy(ctx: &Ctx<'_>, name: &str) -> Value {
    json!({
        "id": format!("{}/keys/{name}/rotationpolicy", ctx.base),
        "lifetimeActions": [{ "trigger": { "timeBeforeExpiry": "P30D" }, "action": { "type": "Notify" } }],
        "attributes": { "expiryTime": null, "created": null, "updated": null },
    })
}

fn b64_field(body: &Value, field: &str) -> KvResult<Option<Vec<u8>>> {
    match body.get(field).and_then(Value::as_str) {
        None => Ok(None),
        Some(s) => b64url_decode(s).map(Some).ok_or_else(|| KvError::bad(format!("'{field}' is not base64url."))),
    }
}

fn crypto_op(ctx: &Ctx<'_>, name: &str, version: Option<&str>, op: &str) -> KvResult<Response> {
    let body = ctx.body()?;
    let alg = body.get("alg").and_then(Value::as_str).ok_or_else(|| KvError::bad("The 'alg' property is required."))?.to_string();
    let value = b64_field(&body, "value")?;
    let (canonical, k, kid) = ctx.with_state(|v| {
        let k = v.keys.get(Kind::Key, name, version)?.clone();
        let n = v.keys.live[&name.to_ascii_lowercase()].name.clone();
        let kid = ctx.id(Kind::Key, &n, &k.version);
        Ok((n, k, kid))
    })?;
    let _ = canonical;
    let canonical_op = match op {
        "encrypt" => "encrypt",
        "decrypt" => "decrypt",
        "sign" => "sign",
        "verify" => "verify",
        "wrapkey" => "wrapKey",
        "unwrapkey" => "unwrapKey",
        _ => return Err(method_not_allowed()),
    };
    usable(&k, canonical_op)?;
    if !k.allows(canonical_op) {
        return Err(KvError::forbidden(format!("Operation {canonical_op} is not permitted on this key."), "KeyOperationForbidden"));
    }
    let value = || value.clone().ok_or_else(|| KvError::bad("The 'value' property is required."));
    let aad = b64_field(&body, "aad")?.unwrap_or_default();
    let out = match canonical_op {
        "encrypt" => {
            let e = k.material.encrypt(&alg, &value()?, b64_field(&body, "iv")?, &aad)?;
            let mut o = json!({ "kid": kid, "value": b64url(&e.value) });
            if let Some(iv) = e.iv {
                o["iv"] = json!(b64url(iv));
            }
            if let Some(tag) = e.tag {
                o["tag"] = json!(b64url(tag));
            }
            if !aad.is_empty() {
                o["aad"] = json!(b64url(&aad));
            }
            o
        }
        "decrypt" => {
            let pt = k.material.decrypt(&alg, &value()?, b64_field(&body, "iv")?.as_deref(), &aad, b64_field(&body, "tag")?.as_deref())?;
            json!({ "kid": kid, "value": b64url(pt) })
        }
        "sign" => json!({ "kid": kid, "value": b64url(k.material.sign(&alg, &value()?)?) }),
        "verify" => {
            let digest = b64_field(&body, "digest")?.ok_or_else(|| KvError::bad("The 'digest' property is required."))?;
            json!({ "value": k.material.verify(&alg, &digest, &value()?)? })
        }
        "wrapKey" => json!({ "kid": kid, "value": b64url(k.material.wrap(&alg, &value()?)?) }),
        _ => json!({ "kid": kid, "value": b64url(k.material.unwrap(&alg, &value()?)?) }),
    };
    Ok(json_response(StatusCode::OK, &out))
}

const OPS: &[&str] = &["encrypt", "decrypt", "sign", "verify", "wrapkey", "unwrapkey"];

pub fn handle(ctx: &Ctx<'_>, segs: &[String]) -> KvResult<Response> {
    let m = ctx.req.method.clone();
    let ok = |v: Value| Ok(json_response(StatusCode::OK, &v));
    let first = segs[0].to_ascii_lowercase();
    let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
    if first == "rng" {
        if m != Method::POST {
            return Err(method_not_allowed());
        }
        let body = ctx.body()?;
        let count = body.get("count").and_then(Value::as_u64).filter(|c| (1..=128).contains(c)).ok_or_else(|| KvError::bad("count must be between 1 and 128."))?;
        let mut bytes = vec![0u8; count as usize];
        rand::thread_rng().fill_bytes(&mut bytes);
        return ok(json!({ "value": b64url(bytes) }));
    }
    if first == "deletedkeys" {
        return match (m, rest.as_slice()) {
            (Method::GET, []) => {
                let items = ctx.with_state(|v| {
                    Ok(v.keys.deleted.values().map(|d| deleted_info(ctx, d, item(ctx, &d.object.name, d.object.latest().expect("versions"), false))).collect::<Vec<_>>())
                })?;
                ctx.page(items)
            }
            (Method::GET, [name]) => ctx
                .with_state(|v| {
                    let d = v.keys.deleted.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::deleted_not_found(Kind::Key, name))?;
                    Ok(deleted_bundle(ctx, d))
                })
                .and_then(ok),
            (Method::DELETE, [name]) => {
                ctx.with_state(|v| {
                    if v.keys.deleted.get(&name.to_ascii_lowercase()).and_then(|d| d.object.latest()).is_some_and(|k| k.managed) {
                        return Err(KvError::forbidden("A managed key cannot be purged; purge the certificate instead.", "ForbiddenByPolicy"));
                    }
                    v.keys.purge(Kind::Key, name)
                })?;
                Ok(emulator_server::empty(StatusCode::NO_CONTENT))
            }
            (Method::POST, [name, "recover"]) => ctx
                .with_state(|v| {
                    let o = v.keys.recover(Kind::Key, name)?;
                    Ok(bundle(ctx, &o.name, o.latest().expect("versions")))
                })
                .and_then(ok),
            _ => Err(method_not_allowed()),
        };
    }
    let lower: Vec<String> = rest.iter().map(|s| s.to_ascii_lowercase()).collect();
    let lower: Vec<&str> = lower.iter().map(String::as_str).collect();
    match (m.clone(), lower.as_slice()) {
        (Method::POST, [_, op]) if OPS.contains(op) => return crypto_op(ctx, rest[0], None, op),
        (Method::POST, [_, _, op]) if OPS.contains(op) => return crypto_op(ctx, rest[0], Some(rest[1]), op),
        (Method::POST, [_, "release"]) | (Method::POST, [_, _, "release"]) => {
            return Ok(emulator_server::errors::not_implemented("Key Vault", "secure key release", &ctx.req.request_id));
        }
        _ => {}
    }
    match (m, rest.as_slice()) {
        (Method::GET, []) => {
            let items = ctx.with_state(|v| Ok(v.keys.live.values().filter_map(|o| o.latest().map(|k| item(ctx, &o.name, k, false))).collect::<Vec<_>>()))?;
            ctx.page(items)
        }
        (Method::POST, ["restore"]) => {
            let body = ctx.body()?;
            let doc = read_backup(Kind::Key, body["value"].as_str().unwrap_or(""))?;
            let name = doc["name"].as_str().unwrap_or("").to_string();
            let versions = doc["versions"].as_array().map(|a| a.iter().map(KeyVersion::from_json).collect::<KvResult<Vec<_>>>()).transpose()?.unwrap_or_default();
            ctx.with_state(|v| {
                let key = name.to_ascii_lowercase();
                if v.keys.live.contains_key(&key) {
                    return Err(KvError::new(StatusCode::CONFLICT, "Conflict", format!("Key {name} already exists.")));
                }
                if v.keys.deleted.contains_key(&key) {
                    return Err(crate::in_deleted_state(Kind::Key, &name));
                }
                if versions.is_empty() {
                    return Err(KvError::bad("Empty backup."));
                }
                v.keys.live.insert(key.clone(), Versioned { name: name.clone(), versions });
                Ok(bundle(ctx, &name, v.keys.live[&key].latest().expect("versions")))
            })
            .and_then(ok)
        }
        (Method::POST, [name, c]) if c.eq_ignore_ascii_case("create") => {
            check_name(name)?;
            let body = ctx.body()?;
            let kty = body.get("kty").and_then(Value::as_str).ok_or_else(|| KvError::bad("The 'kty' property is required."))?;
            let (material, hsm) = generate(kty, body.get("key_size").and_then(Value::as_u64), body.get("crv").and_then(Value::as_str))?;
            let mut attrs = Attrs::new();
            attrs.apply(body.get("attributes"));
            let mut k = KeyVersion::new(material, hsm, str_list(&body["key_ops"]), attrs, tags_of(&body));
            k.release_policy = body.get("release_policy").filter(|r| !r.is_null()).cloned();
            ctx.with_state(|v| {
                if v.keys.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|k| k.managed) {
                    return Err(KvError::forbidden(format!("Key {name} is managed by a certificate."), "ForbiddenByPolicy"));
                }
                let stored = v.keys.push(Kind::Key, name, k)?.clone();
                Ok(bundle(ctx, name, &stored))
            })
            .and_then(ok)
        }
        (Method::PUT, [name]) => {
            check_name(name)?;
            let body = ctx.body()?;
            let key = body.get("key").ok_or_else(|| KvError::bad("The 'key' property is required."))?;
            let material = Material::from_jwk(key)?;
            let hsm = body.get("Hsm").and_then(Value::as_bool).unwrap_or(false) || key["kty"].as_str().is_some_and(|k| k.ends_with("-HSM"));
            let mut attrs = Attrs::new();
            attrs.apply(body.get("attributes"));
            let mut k = KeyVersion::new(material, hsm, str_list(&key["key_ops"]).filter(|o| !o.is_empty()), attrs, tags_of(&body));
            k.release_policy = body.get("release_policy").filter(|r| !r.is_null()).cloned();
            ctx.with_state(|v| {
                let stored = v.keys.push(Kind::Key, name, k)?.clone();
                Ok(bundle(ctx, name, &stored))
            })
            .and_then(ok)
        }
        (Method::DELETE, [name]) => ctx
            .with_state(|v| {
                if v.keys.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|k| k.managed) {
                    return Err(KvError::forbidden(format!("Key {name} is managed by a certificate; delete the certificate instead."), "ForbiddenByPolicy"));
                }
                let d = v.keys.delete(Kind::Key, name)?;
                Ok(deleted_bundle(ctx, d))
            })
            .and_then(ok),
        (Method::GET, [name, s]) if s.eq_ignore_ascii_case("versions") => {
            let items = ctx.with_state(|v| {
                let o = v.keys.live.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::not_found(Kind::Key, name))?;
                Ok(o.versions.iter().map(|k| item(ctx, &o.name, k, true)).collect::<Vec<_>>())
            })?;
            ctx.page(items)
        }
        (Method::POST, [name, s]) if s.eq_ignore_ascii_case("backup") => ctx
            .with_state(|v| {
                let o = v.keys.live.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::not_found(Kind::Key, name))?;
                let versions = o.versions.iter().map(KeyVersion::to_json).collect::<KvResult<Vec<_>>>()?;
                Ok(json!({ "value": backup_blob(Kind::Key, json!({ "name": o.name, "versions": versions })) }))
            })
            .and_then(ok),
        (Method::POST, [name, s]) if s.eq_ignore_ascii_case("rotate") => ctx
            .with_state(|v| {
                let cur = v.keys.get(Kind::Key, name, None)?.clone();
                if cur.managed {
                    return Err(KvError::forbidden(format!("Key {name} is managed by a certificate."), "ForbiddenByPolicy"));
                }
                let material = match &cur.material {
                    Material::Rsa(_) => Material::generate_rsa(cur.material.key_size().unwrap_or(2048))?,
                    Material::Ec(c, _) => Material::generate_ec(*c)?,
                    Material::Oct(k) => Material::generate_oct(k.len() * 8)?,
                };
                let mut attrs = Attrs::new();
                attrs.exportable = cur.attrs.exportable;
                let mut k = KeyVersion::new(material, cur.hsm, Some(cur.key_ops.clone()), attrs, cur.tags.clone());
                k.release_policy = cur.release_policy.clone();
                let n = v.keys.live[&name.to_ascii_lowercase()].name.clone();
                let stored = v.keys.push(Kind::Key, name, k)?.clone();
                Ok(bundle(ctx, &n, &stored))
            })
            .and_then(ok),
        (Method::GET, [name, s]) if s.eq_ignore_ascii_case("rotationpolicy") => ctx
            .with_state(|v| {
                let n = v.keys.live.get(&name.to_ascii_lowercase()).map(|o| o.name.clone()).ok_or_else(|| crate::not_found(Kind::Key, name))?;
                Ok(v.rotation_policies.get(&name.to_ascii_lowercase()).cloned().unwrap_or_else(|| default_rotation_policy(ctx, &n)))
            })
            .and_then(ok),
        (Method::PUT, [name, s]) if s.eq_ignore_ascii_case("rotationpolicy") => {
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let n = v.keys.live.get(&name.to_ascii_lowercase()).map(|o| o.name.clone()).ok_or_else(|| crate::not_found(Kind::Key, name))?;
                let now = now_unix();
                let created = v.rotation_policies.get(&name.to_ascii_lowercase()).and_then(|p| p["attributes"]["created"].as_i64()).unwrap_or(now);
                let mut p = json!({
                    "id": format!("{}/keys/{n}/rotationpolicy", ctx.base),
                    "lifetimeActions": body.get("lifetimeActions").cloned().unwrap_or(json!([])),
                    "attributes": { "expiryTime": body["attributes"].get("expiryTime").cloned().unwrap_or(Value::Null), "created": created, "updated": now },
                });
                if p["lifetimeActions"].is_null() {
                    p["lifetimeActions"] = json!([]);
                }
                v.rotation_policies.insert(name.to_ascii_lowercase(), p.clone());
                Ok(p)
            })
            .and_then(ok)
        }
        (Method::GET, [name]) | (Method::GET, [name, _]) => {
            let version = rest.get(1).copied();
            ctx.with_state(|v| {
                let k = v.keys.get(Kind::Key, name, version)?;
                let n = v.keys.live[&name.to_ascii_lowercase()].name.clone();
                Ok(bundle(ctx, &n, k))
            })
            .and_then(ok)
        }
        (Method::PATCH, [name]) | (Method::PATCH, [name, _]) => {
            let version = rest.get(1).copied();
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let n = v.keys.live.get(&name.to_ascii_lowercase()).map(|o| o.name.clone()).ok_or_else(|| crate::not_found(Kind::Key, name))?;
                let k = v.keys.get_mut(Kind::Key, name, version)?;
                if k.managed {
                    return Err(KvError::forbidden(format!("Key {name} is managed by a certificate."), "ForbiddenByPolicy"));
                }
                k.attrs.apply(body.get("attributes"));
                if let Some(ops) = str_list(&body["key_ops"]) {
                    k.key_ops = ops;
                }
                if body.get("tags").is_some() {
                    k.tags = tags_of(&body);
                }
                if let Some(r) = body.get("release_policy").filter(|r| !r.is_null()) {
                    k.release_policy = Some(r.clone());
                }
                Ok(bundle(ctx, &n, k))
            })
            .and_then(ok)
        }
        _ => Err(method_not_allowed()),
    }
}
