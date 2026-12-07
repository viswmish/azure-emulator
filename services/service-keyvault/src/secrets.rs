// SPDX-License-Identifier: CC0-1.0

//! Secrets.

use crate::{backup_blob, check_name, new_version, read_backup, tags_of, Attrs, Ctx, Deleted, Kind, KvError, KvResult, Version, Versioned, RECOVERABLE_DAYS};
use emulator_server::{json_response, Response};
use http::{Method, StatusCode};
use serde_json::{json, Map, Value};

const MAX_SECRET_BYTES: usize = 25 * 1024;

#[derive(Debug, Clone)]
pub struct SecretVersion {
    pub version: String,
    pub value: String,
    pub content_type: Option<String>,
    pub attrs: Attrs,
    pub tags: Option<Map<String, Value>>,
    /// Set for a certificate's secret: the key id it pairs with.
    pub kid: Option<String>,
    pub managed: bool,
}

impl Version for SecretVersion {
    fn version(&self) -> &str {
        &self.version
    }
    fn attrs(&self) -> &Attrs {
        &self.attrs
    }
}

impl SecretVersion {
    pub(crate) fn to_json(&self, version: bool) -> Value {
        json!({
            "version": self.version,
            "value": self.value,
            "contentType": self.content_type,
            "attributes": self.attrs.to_json(),
            "tags": self.tags,
            "kid": self.kid,
            "managed": self.managed,
            "_withVersion": version,
        })
    }

    pub(crate) fn from_json(v: &Value) -> Self {
        SecretVersion {
            version: v["version"].as_str().unwrap_or("").to_string(),
            value: v["value"].as_str().unwrap_or("").to_string(),
            content_type: v["contentType"].as_str().map(str::to_string),
            attrs: Attrs::from_json(&v["attributes"]),
            tags: v["tags"].as_object().cloned(),
            kid: v["kid"].as_str().map(str::to_string),
            managed: v["managed"].as_bool().unwrap_or(false),
        }
    }
}

/// The `SecretBundle` (`with_value`) or `SecretItem` the API returns.
pub fn bundle(ctx: &Ctx<'_>, name: &str, s: &SecretVersion, with_value: bool, with_version: bool) -> Value {
    let id = if with_version { ctx.id(Kind::Secret, name, &s.version) } else { format!("{}/secrets/{name}", ctx.base) };
    let mut o = json!({ "id": id, "attributes": s.attrs.to_json() });
    if with_value {
        o["value"] = json!(s.value);
    }
    if let Some(ct) = &s.content_type {
        o["contentType"] = json!(ct);
    }
    if let Some(t) = &s.tags {
        o["tags"] = json!(t);
    }
    if let Some(k) = &s.kid {
        o["kid"] = json!(k);
    }
    if s.managed {
        o["managed"] = json!(true);
    }
    o
}

fn deleted_bundle(ctx: &Ctx<'_>, d: &Deleted<SecretVersion>, with_value: bool) -> Value {
    let name = &d.object.name;
    let latest = d.object.latest().expect("objects have versions");
    let mut o = bundle(ctx, name, latest, with_value, with_value);
    if !with_value {
        o["id"] = json!(format!("{}/secrets/{name}", ctx.base));
    }
    o["recoveryId"] = json!(format!("{}/deletedsecrets/{name}", ctx.base));
    o["deletedDate"] = json!(d.deleted_date);
    o["scheduledPurgeDate"] = json!(d.deleted_date + RECOVERABLE_DAYS * 86400);
    o
}

fn check_readable(s: &SecretVersion, op: &str) -> KvResult<()> {
    if !s.attrs.enabled {
        return Err(KvError::forbidden(format!("Operation {op} is not allowed on a disabled secret."), "SecretDisabled"));
    }
    Ok(())
}

/// Store a secret version (also used for certificate secrets).
pub fn set(ctx: &Ctx<'_>, name: &str, s: SecretVersion) -> KvResult<Value> {
    ctx.with_state(|v| {
        let stored = v.secrets.push(Kind::Secret, name, s)?.clone();
        Ok(bundle(ctx, name, &stored, true, true))
    })
}

pub fn handle(ctx: &Ctx<'_>, segs: &[String]) -> KvResult<Response> {
    let m = ctx.req.method.clone();
    let ok = |v: Value| Ok(json_response(StatusCode::OK, &v));
    let deleted = segs[0].eq_ignore_ascii_case("deletedsecrets");
    let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
    if deleted {
        return match (m, rest.as_slice()) {
            (Method::GET, []) => {
                let items = ctx.with_state(|v| Ok(v.secrets.deleted.values().map(|d| deleted_bundle(ctx, d, false)).collect::<Vec<_>>()))?;
                ctx.page(items)
            }
            (Method::GET, [name]) => ctx.with_state(|v| {
                let d = v.secrets.deleted.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::deleted_not_found(Kind::Secret, name))?;
                Ok(deleted_bundle(ctx, d, false))
            }).and_then(ok),
            (Method::DELETE, [name]) => {
                ctx.with_state(|v| {
                    if v.secrets.deleted.get(&name.to_ascii_lowercase()).and_then(|d| d.object.latest()).is_some_and(|s| s.managed) {
                        return Err(KvError::forbidden("A managed secret cannot be purged; purge the certificate instead.", "ForbiddenByPolicy"));
                    }
                    v.secrets.purge(Kind::Secret, name)
                })?;
                Ok(emulator_server::empty(StatusCode::NO_CONTENT))
            }
            (Method::POST, [name, "recover"]) => ctx.with_state(|v| {
                let o = v.secrets.recover(Kind::Secret, name)?;
                Ok(bundle(ctx, &o.name, o.latest().expect("versions"), false, true))
            }).and_then(ok),
            _ => Err(method_not_allowed()),
        };
    }
    match (m, rest.as_slice()) {
        (Method::GET, []) => {
            let items = ctx.with_state(|v| {
                Ok(v.secrets.live.values().filter_map(|o| o.latest().map(|s| bundle(ctx, &o.name, s, false, false))).collect::<Vec<_>>())
            })?;
            ctx.page(items)
        }
        (Method::POST, ["restore"]) => {
            let body = ctx.body()?;
            let doc = read_backup(Kind::Secret, body["value"].as_str().unwrap_or(""))?;
            let name = doc["name"].as_str().unwrap_or("").to_string();
            let versions: Vec<SecretVersion> = doc["versions"].as_array().map(|a| a.iter().map(SecretVersion::from_json).collect()).unwrap_or_default();
            ctx.with_state(|v| {
                let key = name.to_ascii_lowercase();
                if v.secrets.live.contains_key(&key) {
                    return Err(KvError::new(StatusCode::CONFLICT, "Conflict", format!("Secret {name} already exists.")));
                }
                if v.secrets.deleted.contains_key(&key) {
                    return Err(crate::in_deleted_state(Kind::Secret, &name));
                }
                v.secrets.live.insert(key.clone(), Versioned { name: name.clone(), versions });
                let o = &v.secrets.live[&key];
                Ok(bundle(ctx, &name, o.latest().ok_or_else(|| KvError::bad("Empty backup."))?, false, true))
            })
            .and_then(ok)
        }
        (Method::PUT, [name]) => {
            check_name(name)?;
            let body = ctx.body()?;
            let value = body.get("value").and_then(Value::as_str).ok_or_else(|| KvError::bad("Property value is required."))?.to_string();
            if value.len() > MAX_SECRET_BYTES {
                return Err(KvError::bad("Secret value exceeds the maximum size of 25 KB."));
            }
            let managed = ctx.with_state(|v| Ok(v.secrets.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|s| s.managed)))?;
            if managed {
                return Err(KvError::forbidden(format!("Secret {name} is managed by a certificate; update the certificate instead."), "ForbiddenByPolicy"));
            }
            let mut attrs = Attrs::new();
            attrs.apply(body.get("attributes"));
            let s = SecretVersion {
                version: new_version(),
                value,
                content_type: body.get("contentType").and_then(Value::as_str).map(str::to_string),
                attrs,
                tags: tags_of(&body),
                kid: None,
                managed: false,
            };
            set(ctx, name, s).and_then(ok)
        }
        (Method::GET, [name]) => ctx.with_state(|v| {
            let s = v.secrets.get(Kind::Secret, name, None)?;
            check_readable(s, "get")?;
            let n = v.secrets.live[&name.to_ascii_lowercase()].name.clone();
            Ok(bundle(ctx, &n, s, true, true))
        }).and_then(ok),
        (Method::DELETE, [name]) => ctx.with_state(|v| {
            if v.secrets.live.get(&name.to_ascii_lowercase()).and_then(|o| o.latest()).is_some_and(|s| s.managed) {
                return Err(KvError::forbidden(format!("Secret {name} is managed by a certificate; delete the certificate instead."), "ForbiddenByPolicy"));
            }
            let d = v.secrets.delete(Kind::Secret, name)?;
            Ok(deleted_bundle(ctx, d, false))
        }).and_then(ok),
        (Method::GET, [name, "versions"]) => {
            let items = ctx.with_state(|v| {
                let o = v.secrets.live.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::not_found(Kind::Secret, name))?;
                Ok(o.versions.iter().map(|s| bundle(ctx, &o.name, s, false, true)).collect::<Vec<_>>())
            })?;
            ctx.page(items)
        }
        (Method::POST, [name, "backup"]) => ctx.with_state(|v| {
            let o = v.secrets.live.get(&name.to_ascii_lowercase()).ok_or_else(|| crate::not_found(Kind::Secret, name))?;
            let doc = json!({ "name": o.name, "versions": o.versions.iter().map(|s| s.to_json(true)).collect::<Vec<_>>() });
            Ok(json!({ "value": backup_blob(Kind::Secret, doc) }))
        }).and_then(ok),
        (Method::GET, [name, version]) => ctx.with_state(|v| {
            let s = v.secrets.get(Kind::Secret, name, Some(version))?;
            check_readable(s, "get")?;
            let n = v.secrets.live[&name.to_ascii_lowercase()].name.clone();
            Ok(bundle(ctx, &n, s, true, true))
        }).and_then(ok),
        (Method::PATCH, [name]) | (Method::PATCH, [name, _]) => {
            let version = rest.get(1).copied();
            let body = ctx.body()?;
            ctx.with_state(|v| {
                let n = v.secrets.live.get(&name.to_ascii_lowercase()).map(|o| o.name.clone()).ok_or_else(|| crate::not_found(Kind::Secret, name))?;
                let s = v.secrets.get_mut(Kind::Secret, name, version)?;
                s.attrs.apply(body.get("attributes"));
                if let Some(ct) = body.get("contentType").and_then(Value::as_str) {
                    s.content_type = Some(ct.to_string());
                }
                if body.get("tags").is_some() {
                    s.tags = tags_of(&body);
                }
                Ok(bundle(ctx, &n, s, false, true))
            })
            .and_then(ok)
        }
        _ => Err(method_not_allowed()),
    }
}

pub fn method_not_allowed() -> KvError {
    KvError::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The requested method is not allowed for this resource.")
}
