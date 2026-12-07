// SPDX-License-Identifier: CC0-1.0

//! Asynchronous operations. Work in the emulator always finishes before the
//! response is written, but where the REST spec allows no synchronous success
//! code ARM answers `202 Accepted`, and clients then poll. The operation is
//! recorded as already `Succeeded`: `Azure-AsyncOperation` points at its status,
//! `Location` at its result.

use emulator_server::arm::{ArmContext, ArmError};
use emulator_server::{json_response, set_header, Response};
use http::StatusCode;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct Operations {
    ops: HashMap<String, (StatusCode, Option<Value>)>,
}

const OPS_API_VERSION: &str = "2020-01-01";

/// A `202 Accepted` for work that is already done. `result` is what the
/// `Location` URL returns (`None` = `204 No Content`).
pub fn accepted(ctx: &ArmContext<'_>, body: Option<&Value>, result: Option<Value>) -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    let status = if result.is_some() { StatusCode::OK } else { StatusCode::NO_CONTENT };
    ctx.engine.state::<Operations>().lock().ops.insert(id.clone(), (status, result));
    let base = format!("{}/subscriptions/{}/providers/Microsoft.Resources", ctx.req.origin, ctx.subscription);
    let mut resp = match body {
        Some(b) => json_response(StatusCode::ACCEPTED, b),
        None => emulator_server::empty(StatusCode::ACCEPTED),
    };
    set_header(&mut resp, "azure-asyncoperation", &format!("{base}/emulatorOperations/{id}?api-version={OPS_API_VERSION}"));
    set_header(&mut resp, "location", &format!("{base}/emulatorOperationResults/{id}?api-version={OPS_API_VERSION}"));
    set_header(&mut resp, "retry-after", "0");
    resp
}

/// `GET .../emulatorOperations/{id}` (status) or `.../emulatorOperationResults/{id}`.
pub fn get(ctx: &ArmContext<'_>, id: &str, result: bool) -> Result<Response, ArmError> {
    let entry = ctx.engine.state::<Operations>().lock().ops.get(id).cloned();
    let (status, value) = entry.ok_or_else(|| ArmError::not_found("OperationNotFound", format!("The operation '{id}' could not be found.")))?;
    if !result {
        return Ok(json_response(StatusCode::OK, &json!({ "id": id, "name": id, "status": "Succeeded" })));
    }
    Ok(match value {
        Some(v) => json_response(status, &v),
        None => emulator_server::empty(StatusCode::NO_CONTENT),
    })
}
