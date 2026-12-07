// SPDX-License-Identifier: CC0-1.0

//! The key directory the authenticator verifies shared-key credentials against.
//!
//! Services that hand out keys (a storage account's `listKeys`, a Cosmos DB
//! account's master keys, an App Configuration store's access keys, a Service Bus
//! authorization rule) write them here; the framework's authenticator reads them.
//! Keys are created only through [`KeyDirectory::register`] / [`mint_key`]: a
//! service never verifies a signature itself.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// A storage account (Blob, Queue, Table share the same keys).
    Storage,
    Cosmos,
    AppConfig,
    ServiceBus,
    EventGrid,
}

/// One named secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// `key1`/`key2`, a credential id, an authorization rule name.
    pub name: String,
    /// The secret exactly as handed out (base64 for most kinds).
    pub value: String,
    /// Read-only keys (Cosmos DB read-only keys, App Configuration read-only keys).
    pub read_only: bool,
    /// Service Bus rule rights (`Listen`, `Send`, `Manage`); empty for other kinds.
    pub rights: Vec<String>,
    /// Service Bus entity the rule is scoped to (`queue1`), if any.
    pub scope: Option<String>,
}

#[derive(Debug, Default)]
pub struct KeyDirectory {
    keys: HashMap<(KeyKind, String), Vec<KeyEntry>>,
}

impl KeyDirectory {
    /// Add or replace the key `entry.name` of `(kind, resource)`.
    pub fn register(&mut self, kind: KeyKind, resource: &str, entry: KeyEntry) {
        let list = self.keys.entry((kind, resource.to_ascii_lowercase())).or_default();
        list.retain(|k| !(k.name == entry.name && k.scope == entry.scope));
        list.push(entry);
    }

    /// Add a key without replacing others of the same name (a Service Bus rule's
    /// primary and secondary keys share the rule's name).
    pub fn add(&mut self, kind: KeyKind, resource: &str, entry: KeyEntry) {
        self.keys.entry((kind, resource.to_ascii_lowercase())).or_default().push(entry);
    }

    pub fn remove_resource(&mut self, kind: KeyKind, resource: &str) {
        self.keys.remove(&(kind, resource.to_ascii_lowercase()));
    }

    pub fn remove_key(&mut self, kind: KeyKind, resource: &str, name: &str, scope: Option<&str>) {
        if let Some(list) = self.keys.get_mut(&(kind, resource.to_ascii_lowercase())) {
            list.retain(|k| !(k.name == name && k.scope.as_deref() == scope));
        }
    }

    pub fn keys(&self, kind: KeyKind, resource: &str) -> Vec<KeyEntry> {
        self.keys.get(&(kind, resource.to_ascii_lowercase())).cloned().unwrap_or_default()
    }

    pub fn has_resource(&self, kind: KeyKind, resource: &str) -> bool {
        self.keys.contains_key(&(kind, resource.to_ascii_lowercase()))
    }
}

/// A new random 64-byte key, base64-encoded, as Azure storage and Cosmos keys are.
pub fn mint_key() -> String {
    crate::util::random_key(64)
}

/// A new 32-byte key, base64-encoded, as Service Bus and Event Grid keys are.
pub fn mint_short_key() -> String {
    crate::util::random_key(32)
}

/// Register the well-known development keys (Azurite's `devstoreaccount1`, the
/// Cosmos DB emulator key, the Service Bus emulator key) so connection strings
/// written for those emulators work unchanged.
pub fn register_well_known(dir: &mut KeyDirectory) {
    let entry = |name: &str, value: &str| KeyEntry {
        name: name.into(),
        value: value.into(),
        read_only: false,
        rights: Vec::new(),
        scope: None,
    };
    dir.register(KeyKind::Storage, crate::DEV_STORAGE_ACCOUNT, entry("key1", crate::DEV_STORAGE_KEY));
    dir.register(KeyKind::AppConfig, crate::BARE_HOST_RESOURCE, entry(crate::DEV_APPCONFIG_ID, crate::DEV_APPCONFIG_SECRET));
    dir.register(KeyKind::Cosmos, crate::BARE_HOST_RESOURCE, entry("primaryMasterKey", crate::DEV_COSMOS_KEY));
    dir.register(
        KeyKind::ServiceBus,
        crate::BARE_HOST_RESOURCE,
        KeyEntry {
            rights: vec!["Manage".into(), "Send".into(), "Listen".into()],
            ..entry(crate::DEV_SERVICEBUS_KEY_NAME, crate::DEV_SERVICEBUS_KEY)
        },
    );
}
