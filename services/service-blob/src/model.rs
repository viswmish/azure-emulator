// SPDX-License-Identifier: CC0-1.0

//! Blob storage state.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use emulator_server::util::{new_etag, now};
use emulator_server::RouteKey;
use std::collections::{BTreeMap, HashMap};
use storage_common::{AccessPolicy, Lease, ServiceProperties};

#[derive(Debug, Default)]
pub struct BlobState {
    pub accounts: HashMap<String, Account>,
}

impl BlobState {
    pub fn account(&mut self, name: &str) -> &mut Account {
        self.accounts.entry(name.to_ascii_lowercase()).or_insert_with(Account::new)
    }
}

#[derive(Debug)]
pub struct Account {
    pub props: ServiceProperties,
    pub containers: BTreeMap<String, Container>,
}

impl Account {
    fn new() -> Self {
        Account { props: ServiceProperties::new(RouteKey::Blob), containers: BTreeMap::new() }
    }
}

#[derive(Debug, Clone)]
pub struct Container {
    pub name: String,
    pub meta: BTreeMap<String, String>,
    pub etag: String,
    pub last_modified: DateTime<Utc>,
    /// `container` or `blob`.
    pub public: Option<String>,
    pub lease: Lease,
    pub acl: Vec<AccessPolicy>,
    pub blobs: BTreeMap<String, Blob>,
    /// Snapshots by blob name, oldest first.
    pub snapshots: BTreeMap<String, Vec<Blob>>,
}

impl Container {
    pub fn new(name: &str, meta: BTreeMap<String, String>, public: Option<String>) -> Self {
        Container {
            name: name.to_string(),
            meta,
            etag: new_etag(),
            last_modified: now(),
            public,
            lease: Lease::default(),
            acl: Vec::new(),
            blobs: BTreeMap::new(),
            snapshots: BTreeMap::new(),
        }
    }

    pub fn touch(&mut self) {
        self.etag = new_etag();
        self.last_modified = now();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Block,
    Page,
    Append,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Block => "BlockBlob",
            Kind::Page => "PageBlob",
            Kind::Append => "AppendBlob",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s.to_ascii_lowercase().as_str() {
            "blockblob" => Some(Kind::Block),
            "pageblob" => Some(Kind::Page),
            "appendblob" => Some(Kind::Append),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpProps {
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub content_language: Option<String>,
    pub content_disposition: Option<String>,
    pub cache_control: Option<String>,
    /// Base64 MD5.
    pub content_md5: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CopyInfo {
    pub id: String,
    pub source: String,
    pub status: String,
    pub progress: String,
    pub completed: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Blob {
    pub name: String,
    pub kind: Kind,
    /// Committed content (for page blobs: the full, zero-filled size).
    pub data: Bytes,
    /// Committed block list of a block blob: (block id, size).
    pub committed: Vec<(String, usize)>,
    /// Uncommitted blocks, in upload order (a re-upload replaces the earlier one).
    pub uncommitted: Vec<(String, Bytes)>,
    /// Whether the blob exists (false: only uncommitted blocks so far).
    pub exists: bool,
    /// Written page ranges of a page blob: start → end (inclusive), 512-aligned.
    pub pages: BTreeMap<u64, u64>,
    pub sequence_number: i64,
    pub append_count: u32,
    pub sealed: bool,
    pub http: HttpProps,
    pub meta: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
    pub etag: String,
    pub last_modified: DateTime<Utc>,
    pub created: DateTime<Utc>,
    pub lease: Lease,
    /// Explicitly set access tier (block blobs).
    pub tier: Option<String>,
    pub tier_changed: Option<DateTime<Utc>>,
    /// The snapshot timestamp (snapshots only).
    pub snapshot: Option<String>,
    pub copy: Option<CopyInfo>,
}

impl Blob {
    pub fn new(name: &str, kind: Kind) -> Self {
        let t = now();
        Blob {
            name: name.to_string(),
            kind,
            data: Bytes::new(),
            committed: Vec::new(),
            uncommitted: Vec::new(),
            exists: true,
            pages: BTreeMap::new(),
            sequence_number: 0,
            append_count: 0,
            sealed: false,
            http: HttpProps::default(),
            meta: BTreeMap::new(),
            tags: BTreeMap::new(),
            etag: new_etag(),
            last_modified: t,
            created: t,
            lease: Lease::default(),
            tier: None,
            tier_changed: None,
            snapshot: None,
            copy: None,
        }
    }

    pub fn touch(&mut self) {
        self.etag = new_etag();
        self.last_modified = now();
    }

    pub fn size(&self) -> u64 {
        self.data.len() as u64
    }

    pub fn tier(&self) -> (&str, bool) {
        match (&self.tier, self.kind) {
            (Some(t), _) => (t.as_str(), false),
            (None, Kind::Block) => ("Hot", true),
            (None, _) => ("", true),
        }
    }

    /// The bytes of committed block `index`.
    pub fn committed_block(&self, index: usize) -> Bytes {
        let offset: usize = self.committed[..index].iter().map(|(_, n)| n).sum();
        let len = self.committed[index].1;
        self.data.slice(offset..offset + len)
    }
}
