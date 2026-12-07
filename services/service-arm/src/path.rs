// SPDX-License-Identifier: CC0-1.0

//! Parsing ARM request paths.

/// A path addressing a resource (or a collection, or an action) below a
/// `providers/{namespace}` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePath {
    /// Raw scope segments before the last `providers` (empty = tenant).
    pub scope_segments: Vec<String>,
    pub subscription: Option<String>,
    pub resource_group: Option<String>,
    /// Namespace as the client spelled it.
    pub namespace: String,
    pub types: Vec<String>,
    pub names: Vec<String>,
    /// A trailing single segment: a collection type (GET) or an action (POST).
    pub tail: Option<String>,
}

impl ResourcePath {
    /// Lowercase full type of the instance (`microsoft.storage/storageaccounts`).
    pub fn instance_type(&self) -> String {
        format!("{}/{}", self.namespace, self.types.join("/")).to_ascii_lowercase()
    }

    /// Lowercase full type of the collection the tail names.
    pub fn collection_type(&self) -> Option<String> {
        let tail = self.tail.as_ref()?;
        let mut t = self.types.clone();
        t.push(tail.clone());
        Some(format!("{}/{}", self.namespace, t.join("/")).to_ascii_lowercase())
    }

    /// Whether the scope is itself a resource (an extension resource).
    pub fn scope_is_resource(&self) -> bool {
        self.scope_segments.iter().any(|s| s.eq_ignore_ascii_case("providers"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmTarget {
    Subscriptions,
    Subscription(String),
    Tenants,
    /// `/subscriptions/{s}/locations` or `/locations`.
    Locations,
    /// `/subscriptions/{s}/providers` or `/providers`.
    ProviderList,
    ResourceGroups(String),
    ResourceGroup { subscription: String, name: String, action: Option<String> },
    /// `/subscriptions/{s}[/resourceGroups/{rg}]/resources`.
    ResourceList { subscription: String, resource_group: Option<String> },
    /// `/subscriptions/{s}/tagNames[...]`
    TagNames { subscription: String, rest: Vec<String> },
    Resource(ResourcePath),
    Unknown,
}

fn is_namespace(s: &str) -> bool {
    let mut parts = s.split('.');
    let first = parts.next().unwrap_or("");
    !first.is_empty() && first.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && parts.clone().count() >= 1
        && parts.all(|p| !p.is_empty())
}

pub fn parse(segs: &[String]) -> ArmTarget {
    // Legacy deployment paths without `providers/Microsoft.Resources`:
    // `/subscriptions/{s}[/resourcegroups/{rg}]/deployments/{name}/operations`.
    let dep_at = match segs.iter().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().as_slice() {
        [a, _, b, _, c, ..] if a == "subscriptions" && b == "resourcegroups" && c == "deployments" => Some(4),
        [a, _, c, ..] if a == "subscriptions" && c == "deployments" => Some(2),
        _ => None,
    };
    if let Some(i) = dep_at {
        let mut v = segs[..i].to_vec();
        v.push("providers".into());
        v.push("Microsoft.Resources".into());
        v.extend_from_slice(&segs[i..]);
        return parse(&v);
    }
    let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
    let l: Vec<&str> = lower.iter().map(String::as_str).collect();
    // Find the last `providers/{namespace}`.
    let last_providers = (0..segs.len().saturating_sub(1)).rev().find(|&i| l[i] == "providers" && is_namespace(&segs[i + 1]));
    if let Some(i) = last_providers {
        let scope_segments: Vec<String> = segs[..i].to_vec();
        let (subscription, resource_group) = match l.as_slice() {
            ["subscriptions", s, "resourcegroups", _, ..] if i >= 4 => (Some(s.to_string()), Some(segs[3].clone())),
            ["subscriptions", _, ..] if i >= 2 => (Some(segs[1].clone()), None),
            _ => (None, None),
        };
        let rest = &segs[i + 2..];
        let mut types = Vec::new();
        let mut names = Vec::new();
        let mut j = 0;
        while j + 1 < rest.len() {
            types.push(rest[j].clone());
            names.push(rest[j + 1].clone());
            j += 2;
        }
        let tail = (j < rest.len()).then(|| rest[j].clone());
        return ArmTarget::Resource(ResourcePath {
            scope_segments,
            subscription: subscription.map(|s| segs.get(1).cloned().unwrap_or(s)),
            resource_group,
            namespace: segs[i + 1].clone(),
            types,
            names,
            tail,
        });
    }
    match l.as_slice() {
        ["subscriptions"] => ArmTarget::Subscriptions,
        ["subscriptions", _] => ArmTarget::Subscription(segs[1].clone()),
        ["tenants"] => ArmTarget::Tenants,
        ["locations"] | ["subscriptions", _, "locations"] => ArmTarget::Locations,
        ["providers"] | ["subscriptions", _, "providers"] => ArmTarget::ProviderList,
        ["subscriptions", _, "resourcegroups"] => ArmTarget::ResourceGroups(segs[1].clone()),
        ["subscriptions", _, "resourcegroups", _] => {
            ArmTarget::ResourceGroup { subscription: segs[1].clone(), name: segs[3].clone(), action: None }
        }
        ["subscriptions", _, "resourcegroups", _, "resources"] => {
            ArmTarget::ResourceList { subscription: segs[1].clone(), resource_group: Some(segs[3].clone()) }
        }
        ["subscriptions", _, "resourcegroups", _, action] => ArmTarget::ResourceGroup {
            subscription: segs[1].clone(),
            name: segs[3].clone(),
            action: Some(action.to_string()),
        },
        ["subscriptions", _, "resources"] => ArmTarget::ResourceList { subscription: segs[1].clone(), resource_group: None },
        ["subscriptions", _, "tagnames", ..] => ArmTarget::TagNames { subscription: segs[1].clone(), rest: segs[3..].to_vec() },
        _ => ArmTarget::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(path: &str) -> ArmTarget {
        let segs: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
        parse(&segs)
    }

    #[test]
    fn parses() {
        assert_eq!(p("/subscriptions"), ArmTarget::Subscriptions);
        assert!(matches!(p("/subscriptions/s/resourcegroups/rg"), ArmTarget::ResourceGroup { .. }));
        let ArmTarget::Resource(r) = p("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a/blobServices/default/containers/c") else { panic!() };
        assert_eq!(r.instance_type(), "microsoft.storage/storageaccounts/blobservices/containers");
        assert_eq!(r.names, vec!["a", "default", "c"]);
        assert_eq!(r.resource_group.as_deref(), Some("rg"));
        let ArmTarget::Resource(r) = p("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a/listKeys") else { panic!() };
        assert_eq!(r.tail.as_deref(), Some("listKeys"));
        let ArmTarget::Resource(r) = p("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a/providers/Microsoft.Authorization/roleAssignments/x") else { panic!() };
        assert!(r.scope_is_resource());
        assert_eq!(r.instance_type(), "microsoft.authorization/roleassignments");
        let ArmTarget::Resource(r) = p("/subscriptions/s/resourcegroups/rg/deployments/d/operations") else { panic!() };
        assert_eq!(r.instance_type(), "microsoft.resources/deployments");
        assert_eq!(r.tail.as_deref(), Some("operations"));
        let ArmTarget::Resource(r) = p("/subscriptions/s/providers/Microsoft.Storage") else { panic!() };
        assert!(r.types.is_empty() && r.tail.is_none());
    }
}
