// SPDX-License-Identifier: CC0-1.0

//! Azure public-cloud regions (name, display name, geography group).

use serde_json::{json, Value};

pub const REGIONS: &[(&str, &str, &str)] = &[
    ("eastus", "East US", "US"),
    ("eastus2", "East US 2", "US"),
    ("southcentralus", "South Central US", "US"),
    ("westus2", "West US 2", "US"),
    ("westus3", "West US 3", "US"),
    ("australiaeast", "Australia East", "Asia Pacific"),
    ("southeastasia", "Southeast Asia", "Asia Pacific"),
    ("northeurope", "North Europe", "Europe"),
    ("swedencentral", "Sweden Central", "Europe"),
    ("uksouth", "UK South", "Europe"),
    ("westeurope", "West Europe", "Europe"),
    ("centralus", "Central US", "US"),
    ("southafricanorth", "South Africa North", "Africa"),
    ("centralindia", "Central India", "Asia Pacific"),
    ("eastasia", "East Asia", "Asia Pacific"),
    ("japaneast", "Japan East", "Asia Pacific"),
    ("koreacentral", "Korea Central", "Asia Pacific"),
    ("newzealandnorth", "New Zealand North", "Asia Pacific"),
    ("canadacentral", "Canada Central", "Canada"),
    ("francecentral", "France Central", "Europe"),
    ("germanywestcentral", "Germany West Central", "Europe"),
    ("italynorth", "Italy North", "Europe"),
    ("norwayeast", "Norway East", "Europe"),
    ("polandcentral", "Poland Central", "Europe"),
    ("spaincentral", "Spain Central", "Europe"),
    ("switzerlandnorth", "Switzerland North", "Europe"),
    ("mexicocentral", "Mexico Central", "Mexico"),
    ("uaenorth", "UAE North", "Middle East"),
    ("brazilsouth", "Brazil South", "South America"),
    ("israelcentral", "Israel Central", "Middle East"),
    ("qatarcentral", "Qatar Central", "Middle East"),
    ("northcentralus", "North Central US", "US"),
    ("westus", "West US", "US"),
    ("japanwest", "Japan West", "Asia Pacific"),
    ("centraluseuap", "Central US EUAP", "US"),
    ("eastus2euap", "East US 2 EUAP", "US"),
    ("westcentralus", "West Central US", "US"),
    ("southafricawest", "South Africa West", "Africa"),
    ("australiacentral", "Australia Central", "Asia Pacific"),
    ("australiacentral2", "Australia Central 2", "Asia Pacific"),
    ("australiasoutheast", "Australia Southeast", "Asia Pacific"),
    ("jioindiawest", "Jio India West", "Asia Pacific"),
    ("koreasouth", "Korea South", "Asia Pacific"),
    ("southindia", "South India", "Asia Pacific"),
    ("westindia", "West India", "Asia Pacific"),
    ("canadaeast", "Canada East", "Canada"),
    ("francesouth", "France South", "Europe"),
    ("germanynorth", "Germany North", "Europe"),
    ("norwaywest", "Norway West", "Europe"),
    ("switzerlandwest", "Switzerland West", "Europe"),
    ("ukwest", "UK West", "Europe"),
    ("uaecentral", "UAE Central", "Middle East"),
    ("brazilsoutheast", "Brazil Southeast", "South America"),
];

/// Normalise a location as ARM does: `East US` → `eastus`.
pub fn normalize(location: &str) -> String {
    location.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase()
}

pub fn is_known(location: &str) -> bool {
    let n = normalize(location);
    n == "global" || REGIONS.iter().any(|(name, _, _)| *name == n)
}

pub fn display_names() -> Vec<&'static str> {
    REGIONS.iter().map(|(_, d, _)| *d).collect()
}

pub fn list(subscription: Option<&str>) -> Value {
    let value: Vec<Value> = REGIONS
        .iter()
        .map(|(name, display, group)| {
            let id = match subscription {
                Some(s) => format!("/subscriptions/{s}/locations/{name}"),
                None => format!("/locations/{name}"),
            };
            json!({
                "id": id,
                "name": name,
                "type": "Region",
                "displayName": display,
                "regionalDisplayName": format!("({group}) {display}"),
                "metadata": { "regionType": "Physical", "regionCategory": "Recommended", "geographyGroup": group },
            })
        })
        .collect();
    json!({ "value": value })
}
