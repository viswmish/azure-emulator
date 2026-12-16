// SPDX-License-Identifier: CC0-1.0

//! The request console's relay: requests run in process, with credentials added.

use azure_emulator_router::{build_router, new_engine};
use emulator_server::console::relay;
use serde_json::{json, Value};
use std::sync::Arc;

fn router() -> Arc<emulator_server::MultiServiceRouter> {
    let r = Arc::new(build_router(new_engine()));
    emulator_server::internal::set_router(&r);
    r
}

async fn send(r: &emulator_server::MultiServiceRouter, spec: Value) -> Value {
    relay(r, &spec).await.expect("relayed")
}

const SUB: &str = "00000000-0000-0000-0000-000000000000";

#[tokio::test]
async fn blob_by_real_host_name_with_auto_auth() {
    let r = router();
    let rg = format!("https://management.azure.com/subscriptions/{SUB}/resourceGroups/console-rg");
    let out = send(&r, json!({"method":"PUT","url":format!("{rg}?api-version=2021-04-01"),"headers":{"Content-Type":"application/json"},"body":"{\"location\":\"eastus\"}"})).await;
    assert!(out["status"] == 201 || out["status"] == 200, "{out}");
    let out = send(&r, json!({"method":"PUT","url":format!("{rg}/providers/Microsoft.Storage/storageAccounts/consolestore?api-version=2023-05-01"),
        "headers":[["Content-Type","application/json"]],"body":"{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}"})).await;
    assert!(out["status"].as_u64().unwrap() < 300, "{out}");

    let b = "https://consolestore.blob.core.windows.net";
    let out = send(&r, json!({"method":"PUT","url":format!("{b}/docs?restype=container")})).await;
    assert_eq!(out["status"], 201, "{out}");
    assert_eq!(out["service"], "Blob");
    assert_eq!(out["addedHeaders"], json!(["Authorization", "x-ms-version"]));
    let out = send(&r, json!({"method":"PUT","url":format!("{b}/docs/hello.txt"),
        "headers":{"x-ms-blob-type":"BlockBlob","Content-Type":"text/plain"},"body":"aGVsbG8gY29uc29sZQ==","bodyEncoding":"base64"})).await;
    assert_eq!(out["status"], 201, "{out}");
    let out = send(&r, json!({"method":"GET","url":format!("{b}/docs/hello.txt")})).await;
    assert_eq!(out["status"], 200, "{out}");
    assert_eq!(out["body"], "hello console");
    assert!(out["headers"].as_array().unwrap().iter().any(|h| h[0] == "content-type" && h[1] == "text/plain"), "{out}");

    // Without auto auth the same read is anonymous, and the private blob is hidden.
    let out = send(&r, json!({"method":"GET","url":format!("{b}/docs/hello.txt"),"auth":"none"})).await;
    assert_eq!(out["status"], 404, "{out}");
}

#[tokio::test]
async fn foreign_hosts_are_refused() {
    let r = router();
    for url in ["https://example.com/", "http://10.0.0.5:9298/__admin/health", "https://evil.example.net/x", "ftp://127.0.0.1/"] {
        let err = relay(&r, &json!({"method":"GET","url":url})).await.expect_err(url);
        assert!(err.contains("not served by the emulator") || err.contains("Only http"), "{url}: {err}");
    }
    let err = relay(&r, &json!({"method":"POST","url":"http://127.0.0.1:9298/__admin/console/send"})).await.unwrap_err();
    assert!(err.contains("its own relay"), "{err}");
    let ok = send(&r, json!({"method":"GET","url":"http://127.0.0.1:9298/__admin/health"})).await;
    assert_eq!(ok["status"], 200);
    assert!(ok["body"].as_str().unwrap().contains("healthy"));
}

#[tokio::test]
async fn cosmos_gets_an_aad_authorization() {
    let r = router();
    let rg = format!("https://management.azure.com/subscriptions/{SUB}/resourceGroups/console-rg");
    send(&r, json!({"method":"PUT","url":format!("{rg}?api-version=2021-04-01"),"headers":{"Content-Type":"application/json"},"body":"{\"location\":\"eastus\"}"})).await;
    let out = send(&r, json!({"method":"PUT","url":format!("{rg}/providers/Microsoft.DocumentDB/databaseAccounts/console-cosmos?api-version=2024-05-15"),
        "headers":{"Content-Type":"application/json"},"body":"{\"location\":\"eastus\",\"properties\":{\"databaseAccountOfferType\":\"Standard\",\"locations\":[{\"locationName\":\"eastus\"}]}}"})).await;
    assert!(out["status"].as_u64().unwrap() < 300, "{out}");
    let c = "https://console-cosmos.documents.azure.com";
    let out = send(&r, json!({"method":"POST","url":format!("{c}/dbs"),"headers":{"Content-Type":"application/json"},"body":"{\"id\":\"shop\"}"})).await;
    assert_eq!(out["status"], 201, "{out}");
    assert_eq!(out["service"], "Cosmos");
    assert_eq!(out["addedHeaders"], json!(["Authorization", "x-ms-version", "x-ms-date"]));
    // A plain bearer header is not Cosmos DB's protocol: the service refuses it.
    let out = send(&r, json!({"method":"GET","url":format!("{c}/dbs"),"auth":"none","headers":{"x-ms-version":"2018-12-31","x-ms-date":"Wed, 16 Dec 2026 00:00:00 GMT"}})).await;
    assert_eq!(out["status"], 401, "{out}");
}
