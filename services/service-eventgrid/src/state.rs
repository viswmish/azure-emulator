// SPDX-License-Identifier: CC0-1.0

//! What Event Grid keeps: topics and domains, event subscriptions, system
//! topics, and namespaces (pull delivery).

use crate::model::Schema;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};

/// A custom topic or a domain.
#[derive(Debug, Clone)]
pub struct Topic {
    pub name: String,
    /// The ARM id, as created.
    pub id: String,
    pub domain: bool,
    pub schema: Schema,
    pub mapping: Option<Value>,
}

/// A push event subscription.
#[derive(Debug, Clone)]
pub struct Subscription {
    pub name: String,
    pub id: String,
    /// The id of what it subscribes to (topic, domain, domain topic, system
    /// topic, or a storage account), lowercase.
    pub scope: String,
    pub props: Value,
    /// The webhook URL with its query (ARM only returns the base URL).
    pub endpoint_url: Option<String>,
}

/// A locked or waiting event in a namespace subscription's queue.
#[derive(Debug, Clone)]
pub struct Pending {
    pub event: Value,
    pub enqueued: i64,
    pub visible_at: i64,
    pub delivery_count: u32,
    pub lock: Option<(String, i64)>,
}

#[derive(Debug, Clone, Default)]
pub struct NsSubscription {
    pub name: String,
    pub props: Value,
    pub queue: VecDeque<Pending>,
}

#[derive(Debug, Clone, Default)]
pub struct NsTopic {
    pub name: String,
    pub subs: BTreeMap<String, NsSubscription>,
}

#[derive(Debug, Clone, Default)]
pub struct Namespace {
    pub name: String,
    pub id: String,
    pub topics: BTreeMap<String, NsTopic>,
}

/// One delivery outcome (also logged), kept for troubleshooting and tests.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub subscription: String,
    pub event_ids: Vec<String>,
    pub attempts: u32,
    pub result: String,
}

#[derive(Default)]
pub struct EgState {
    /// Topics and domains by lowercase name.
    pub topics: BTreeMap<String, Topic>,
    /// Push subscriptions by lowercase id.
    pub subs: BTreeMap<String, Subscription>,
    /// System topic id (lowercase) → its source resource id (as given).
    pub system_topics: BTreeMap<String, String>,
    pub namespaces: BTreeMap<String, Namespace>,
    pub outcomes: VecDeque<Outcome>,
}

impl EgState {
    pub fn record(&mut self, o: Outcome) {
        if self.outcomes.len() >= 500 {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(o);
    }
}

/// The id an event subscription's id hangs off: drop `/eventSubscriptions/{name}`
/// and an extension's `/providers/Microsoft.EventGrid`.
pub fn scope_of(sub_id: &str) -> String {
    let lower = sub_id.to_ascii_lowercase();
    let cut = lower.rfind("/eventsubscriptions/").map(|i| &sub_id[..i]).unwrap_or(sub_id);
    let l = cut.to_ascii_lowercase();
    let cut = if l.ends_with("/providers/microsoft.eventgrid") { &cut[..cut.len() - "/providers/microsoft.eventgrid".len()] } else { cut };
    cut.to_ascii_lowercase()
}
