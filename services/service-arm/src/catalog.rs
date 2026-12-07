// SPDX-License-Identifier: CC0-1.0

//! The resource-type catalog generated from azure-rest-api-specs by
//! `tools/spec-catalog/generate.py` (see `catalog/arm-catalog.json`).

use once_cell::sync::Lazy;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NameRule {
    pub pattern: Option<String>,
    #[serde(rename = "minLength")]
    pub min_length: Option<usize>,
    #[serde(rename = "maxLength")]
    pub max_length: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeEntry {
    /// Provider namespace in its canonical casing.
    pub ns: String,
    /// Type path below the namespace in canonical casing (`storageAccounts/blobServices`).
    #[serde(rename = "type")]
    pub type_path: String,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub preview: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub ops: Vec<String>,
    #[serde(default)]
    pub lists: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub lro: Vec<String>,
    #[serde(default)]
    pub name: Option<NameRule>,
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub location: bool,
    #[serde(rename = "fixedName", default)]
    pub fixed_name: Option<String>,
    /// Success status codes per operation (`PUT`, `DELETE`, `POST:listKeys`, ...).
    #[serde(default)]
    pub codes: std::collections::BTreeMap<String, Vec<u16>>,
}

impl TypeEntry {
    /// `Microsoft.Storage/storageAccounts`.
    pub fn full_type(&self) -> String {
        format!("{}/{}", self.ns, self.type_path)
    }

    pub fn supports(&self, api_version: &str) -> bool {
        self.versions.iter().chain(self.preview.iter()).any(|v| v.eq_ignore_ascii_case(api_version))
    }

    /// All versions, newest first (what ARM prints in its refusals).
    pub fn all_versions_desc(&self) -> Vec<String> {
        let mut all: Vec<String> = self.versions.iter().chain(self.preview.iter()).cloned().collect();
        all.sort();
        all.dedup();
        all.reverse();
        all
    }

    pub fn latest_stable(&self) -> Option<&str> {
        self.versions.last().map(String::as_str).or(self.preview.last().map(String::as_str))
    }

    /// The first of `preferred` the spec allows for `op` (or the first preference
    /// when the spec lists none).
    pub fn pick_status(&self, op: &str, preferred: &[u16]) -> u16 {
        let allowed = self
            .codes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(op))
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[]);
        preferred.iter().copied().find(|c| allowed.contains(c)).or_else(|| allowed.first().copied()).unwrap_or(preferred[0])
    }

    pub fn has_op(&self, method: &str) -> bool {
        self.ops.iter().any(|o| o == method)
    }

    pub fn has_action(&self, action: &str) -> bool {
        self.actions.iter().any(|a| a.eq_ignore_ascii_case(action))
    }

    pub fn is_lro(&self, method: &str) -> bool {
        self.lro.iter().any(|o| o == method)
    }

    /// The canonical casing of segment `i` of the type path.
    pub fn type_segments(&self) -> Vec<&str> {
        self.type_path.split('/').collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderEntry {
    pub ns: String,
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Catalog {
    pub source: String,
    pub providers: BTreeMap<String, ProviderEntry>,
    pub types: BTreeMap<String, TypeEntry>,
}

static CATALOG: Lazy<Catalog> = Lazy::new(|| {
    let mut c: Catalog = serde_json::from_str(include_str!("../catalog/arm-catalog.json")).expect("embedded ARM catalog parses");
    add_builtin(&mut c);
    c
});

/// Types ARM itself serves that live outside `providers/` paths in the specs.
fn add_builtin(c: &mut Catalog) {
    let versions = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    c.types.entry("microsoft.resources/resourcegroups".into()).or_insert(TypeEntry {
        ns: "Microsoft.Resources".into(),
        type_path: "resourceGroups".into(),
        versions: versions(&["2014-04-01", "2015-01-01", "2016-02-01", "2016-06-01", "2016-07-01", "2016-09-01", "2017-05-10", "2018-02-01", "2018-05-01", "2019-03-01", "2019-05-01", "2019-05-10", "2019-07-01", "2019-08-01", "2019-10-01", "2020-06-01", "2020-08-01", "2020-10-01", "2021-01-01", "2021-04-01", "2022-09-01", "2023-07-01", "2024-03-01", "2024-07-01", "2024-11-01", "2025-03-01", "2025-04-01"]),
        preview: vec![],
        scopes: vec!["subscription".into()],
        ops: versions(&["DELETE", "GET", "HEAD", "PATCH", "PUT"]),
        lists: vec!["subscription".into()],
        actions: vec!["exportTemplate".into()],
        lro: vec!["DELETE".into()],
        name: Some(NameRule { pattern: Some(r"^[-\w\._\(\)]+$".into()), min_length: Some(1), max_length: Some(90) }),
        required: vec![],
        location: true,
        fixed_name: None,
        codes: Default::default(),
    });
    c.providers.entry("microsoft.resources".into()).or_insert(ProviderEntry { ns: "Microsoft.Resources".into(), actions: vec![] });
}

pub fn catalog() -> &'static Catalog {
    &CATALOG
}

pub fn lookup(full_type_lower: &str) -> Option<&'static TypeEntry> {
    CATALOG.types.get(full_type_lower)
}

pub fn provider(ns_lower: &str) -> Option<&'static ProviderEntry> {
    CATALOG.providers.get(ns_lower)
}

/// Every type of a namespace.
pub fn types_of(ns_lower: &str) -> impl Iterator<Item = &'static TypeEntry> {
    let prefix = format!("{ns_lower}/");
    CATALOG.types.iter().filter(move |(k, _)| k.starts_with(&prefix)).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_loads() {
        let sa = lookup("microsoft.storage/storageaccounts").expect("storage accounts are in the catalog");
        assert_eq!(sa.ns, "Microsoft.Storage");
        assert!(sa.location);
        assert!(sa.has_action("listKeys"));
        assert!(catalog().types.len() > 4000);
        assert!(lookup("microsoft.resources/resourcegroups").is_some());
    }
}
