// SPDX-License-Identifier: CC0-1.0

//! Error bodies in the formats Azure services use.

use crate::{response, util, Response};
use http::StatusCode;

/// ARM / Key Vault / App Configuration style: `{"error":{"code":..,"message":..}}`.
pub fn json_error(status: StatusCode, code: &str, message: &str, request_id: &str) -> Response {
    let body = serde_json::json!({ "error": { "code": code, "message": message } });
    let mut resp = crate::json_response(status, &body);
    crate::set_header(&mut resp, "x-ms-error-code", code);
    if !request_id.is_empty() {
        crate::set_header(&mut resp, "x-ms-request-id", request_id);
    }
    resp
}

/// Azure Storage (Blob, Queue) style XML error, with the `x-ms-error-code` header
/// SDKs read the code from.
pub fn storage_xml_error(status: StatusCode, code: &str, message: &str, request_id: &str) -> Response {
    let full = format!(
        "{message}\nRequestId:{request_id}\nTime:{}",
        util::iso8601(util::now())
    );
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>{}</Code><Message>{}</Message></Error>",
        util::xml_escape(code),
        util::xml_escape(&full)
    );
    let mut resp = response(status, "application/xml", body);
    crate::set_header(&mut resp, "x-ms-error-code", code);
    crate::set_header(&mut resp, "x-ms-request-id", request_id);
    resp
}

/// Azure Table storage JSON (OData) error.
pub fn table_json_error(status: StatusCode, code: &str, message: &str, request_id: &str) -> Response {
    let full = format!(
        "{message}\nRequestId:{request_id}\nTime:{}",
        util::iso8601(util::now())
    );
    let body = serde_json::json!({
        "odata.error": { "code": code, "message": { "lang": "en-US", "value": full } }
    });
    let mut resp = response(
        status,
        "application/json;odata=minimalmetadata;streaming=true;charset=utf-8",
        serde_json::to_vec(&body).unwrap_or_default(),
    );
    crate::set_header(&mut resp, "x-ms-error-code", code);
    crate::set_header(&mut resp, "x-ms-request-id", request_id);
    resp
}

/// Cosmos DB style: `{"code":..,"message":..}`.
pub fn cosmos_error(status: StatusCode, code: &str, message: &str, request_id: &str) -> Response {
    let body = serde_json::json!({ "code": code, "message": message });
    let mut resp = crate::json_response(status, &body);
    crate::set_header(&mut resp, "x-ms-activity-id", request_id);
    resp
}

/// The answer for an operation the emulator does not implement: `501`, in the
/// service's own error shape, so a client sees an honest refusal instead of a
/// fabricated success.
pub fn not_implemented(service: &str, operation: &str, request_id: &str) -> Response {
    json_error(
        StatusCode::NOT_IMPLEMENTED,
        "NotImplemented",
        &format!(
            "The Azure emulator does not implement {operation} for {service} yet. \
             See issues/things-that-do-not-work in the emulator repository."
        ),
        request_id,
    )
}
