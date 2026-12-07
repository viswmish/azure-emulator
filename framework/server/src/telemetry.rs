// SPDX-License-Identifier: CC0-1.0

//! Usage statistics, kept LOCALLY.
//!
//! The AWS emulator reports aggregate usage to AWS. This emulator has no backend to
//! report to and sends nothing anywhere: it only counts calls per service and
//! status class, serves the counts at `GET /__admin/stats`, and (when on) writes
//! them to `<home>/usage.json` at shutdown. `-t off`, `EMULATOR_TELEMETRY=off` or
//! `[telemetry] enabled = false` turn even that off. Records never contain request
//! or response content, credentials or resource names.

use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
pub struct UsageStats {
    enabled: AtomicBool,
    counts: Mutex<BTreeMap<String, [u64; 4]>>,
}

impl UsageStats {
    pub fn new(enabled: bool) -> Self {
        UsageStats { enabled: AtomicBool::new(enabled), counts: Mutex::new(BTreeMap::new()) }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    /// Count one call: `[2xx, 4xx, 5xx, other]`.
    pub fn record(&self, service: &str, status: u16) {
        if !self.enabled() {
            return;
        }
        let slot = match status {
            200..=299 => 0,
            400..=499 => 1,
            500..=599 => 2,
            _ => 3,
        };
        self.counts.lock().entry(service.to_string()).or_default()[slot] += 1;
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let counts = self.counts.lock();
        let services: serde_json::Map<String, serde_json::Value> = counts
            .iter()
            .map(|(k, v)| {
                (k.clone(), serde_json::json!({ "success": v[0], "clientError": v[1], "serverError": v[2], "other": v[3] }))
            })
            .collect();
        serde_json::json!({ "enabled": self.enabled(), "transmitted": false, "services": services })
    }

    pub fn write_to_home(&self) {
        if !self.enabled() {
            return;
        }
        let dir = crate::config::home_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("usage.json"), serde_json::to_vec_pretty(&self.snapshot()).unwrap_or_default());
    }
}
