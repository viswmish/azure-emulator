// SPDX-License-Identifier: CC0-1.0

//! Event subscription filters: included event types, subject prefix and suffix,
//! and advanced filters (`NumberIn`, `StringContains`, `IsNullOrUndefined`, ...).

use crate::model::Event;
use serde_json::Value;

pub const MAX_ADVANCED_FILTERS: usize = 25;
pub const MAX_FILTER_VALUES: usize = 25;

const OPERATORS: &[&str] = &[
    "NumberIn", "NumberNotIn", "NumberLessThan", "NumberGreaterThan", "NumberLessThanOrEquals", "NumberGreaterThanOrEquals",
    "NumberInRange", "NumberNotInRange", "BoolEquals", "StringContains", "StringNotContains", "StringBeginsWith",
    "StringNotBeginsWith", "StringEndsWith", "StringNotEndsWith", "StringIn", "StringNotIn", "IsNullOrUndefined", "IsNotNull",
];

/// Check a filter (`properties.filter`, or a namespace subscription's
/// `filtersConfiguration` with its `filters` list) before it is stored.
pub fn validate(filter: &Value) -> Result<(), String> {
    let advanced = filter.get("advancedFilters").or_else(|| filter.get("filters")).and_then(Value::as_array).cloned().unwrap_or_default();
    if advanced.len() > MAX_ADVANCED_FILTERS {
        return Err(format!("An event subscription can have at most {MAX_ADVANCED_FILTERS} advanced filters."));
    }
    for f in &advanced {
        let op = f["operatorType"].as_str().unwrap_or("");
        if !OPERATORS.contains(&op) {
            return Err(format!("'{op}' is not a valid advanced filter operator."));
        }
        if f["key"].as_str().unwrap_or("").is_empty() {
            return Err("Every advanced filter needs a key.".into());
        }
        if let Some(values) = f["values"].as_array() {
            if values.len() > MAX_FILTER_VALUES {
                return Err(format!("An advanced filter can have at most {MAX_FILTER_VALUES} values."));
            }
        }
    }
    Ok(())
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.to_lowercase()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// One advanced filter against one value of the event (array elements are tried
/// one at a time by the caller).
fn test_one(op: &str, f: &Value, v: Option<&Value>) -> bool {
    let values = f["values"].as_array().cloned().unwrap_or_default();
    let value = &f["value"];
    match op {
        "IsNullOrUndefined" => v.is_none_or(Value::is_null),
        "IsNotNull" => v.is_some_and(|x| !x.is_null()),
        _ => {
            let Some(v) = v.filter(|x| !x.is_null()) else {
                // A missing field fails positive operators and passes negative ones.
                return op.contains("Not");
            };
            match op {
                "NumberIn" | "NumberNotIn" => {
                    let found = num(v).is_some_and(|n| values.iter().filter_map(num).any(|x| x == n));
                    found != (op == "NumberNotIn")
                }
                "NumberLessThan" => num(v).zip(num(value)).is_some_and(|(a, b)| a < b),
                "NumberGreaterThan" => num(v).zip(num(value)).is_some_and(|(a, b)| a > b),
                "NumberLessThanOrEquals" => num(v).zip(num(value)).is_some_and(|(a, b)| a <= b),
                "NumberGreaterThanOrEquals" => num(v).zip(num(value)).is_some_and(|(a, b)| a >= b),
                "NumberInRange" | "NumberNotInRange" => {
                    let inside = num(v).is_some_and(|n| {
                        values.iter().any(|r| {
                            let r = r.as_array().cloned().unwrap_or_default();
                            matches!((r.first().and_then(num), r.get(1).and_then(num)), (Some(lo), Some(hi)) if n >= lo && n <= hi)
                        })
                    });
                    inside != (op == "NumberNotInRange")
                }
                "BoolEquals" => v.as_bool().is_some_and(|b| Some(b) == value.as_bool()),
                _ => {
                    let Some(t) = text(v) else { return op.contains("Not") };
                    let wanted: Vec<String> = values.iter().filter_map(text).collect();
                    let any = |pred: &dyn Fn(&str) -> bool| wanted.iter().any(|w| pred(w));
                    match op {
                        "StringContains" => any(&|w| t.contains(w)),
                        "StringNotContains" => !any(&|w| t.contains(w)),
                        "StringBeginsWith" => any(&|w| t.starts_with(w)),
                        "StringNotBeginsWith" => !any(&|w| t.starts_with(w)),
                        "StringEndsWith" => any(&|w| t.ends_with(w)),
                        "StringNotEndsWith" => !any(&|w| t.ends_with(w)),
                        "StringIn" => any(&|w| t == w),
                        "StringNotIn" => !any(&|w| t == w),
                        _ => false,
                    }
                }
            }
        }
    }
}

fn advanced(f: &Value, e: &Event, on_arrays: bool) -> bool {
    let op = f["operatorType"].as_str().unwrap_or("");
    let key = f["key"].as_str().unwrap_or("");
    match e.field(key) {
        Some(Value::Array(items)) if on_arrays => {
            if op.contains("Not") {
                items.iter().all(|i| test_one(op, f, Some(i)))
            } else {
                items.iter().any(|i| test_one(op, f, Some(i)))
            }
        }
        other => test_one(op, f, other),
    }
}

/// Whether `e` passes `filter`.
pub fn matches(filter: &Value, e: &Event) -> bool {
    if let Some(types) = filter["includedEventTypes"].as_array() {
        if !types.is_empty() && !types.iter().filter_map(Value::as_str).any(|t| t.eq_ignore_ascii_case(e.event_type())) {
            return false;
        }
    }
    let case = filter["isSubjectCaseSensitive"].as_bool().unwrap_or(false);
    let norm = |s: &str| if case { s.to_string() } else { s.to_lowercase() };
    let subject = norm(e.subject());
    if let Some(p) = filter["subjectBeginsWith"].as_str().filter(|p| !p.is_empty()) {
        if !subject.starts_with(&norm(p)) {
            return false;
        }
    }
    if let Some(p) = filter["subjectEndsWith"].as_str().filter(|p| !p.is_empty()) {
        if !subject.ends_with(&norm(p)) {
            return false;
        }
    }
    let on_arrays = filter["enableAdvancedFilteringOnArrays"].as_bool().unwrap_or(false);
    let list = filter.get("advancedFilters").or_else(|| filter.get("filters")).and_then(Value::as_array).cloned().unwrap_or_default();
    list.iter().all(|f| advanced(f, e, on_arrays))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Event, Schema};
    use serde_json::json;

    fn ev() -> Event {
        Event { schema: Schema::EventGrid, json: json!({"id":"1","eventType":"Order.Created","subject":"/orders/EU/42","data":{"total":120,"tags":["a","vip"],"region":"eu-west"}}), domain_topic: None }
    }

    #[test]
    fn filters() {
        let e = ev();
        assert!(matches(&json!({"includedEventTypes":["order.created"],"subjectBeginsWith":"/orders/eu"}), &e));
        assert!(!matches(&json!({"subjectBeginsWith":"/orders/eu","isSubjectCaseSensitive":true}), &e));
        assert!(matches(&json!({"advancedFilters":[{"operatorType":"NumberGreaterThan","key":"data.total","value":100},{"operatorType":"StringBeginsWith","key":"data.region","values":["EU"]}]}), &e));
        assert!(!matches(&json!({"advancedFilters":[{"operatorType":"NumberInRange","key":"data.total","values":[[0,100]]}]}), &e));
        assert!(matches(&json!({"enableAdvancedFilteringOnArrays":true,"advancedFilters":[{"operatorType":"StringIn","key":"data.tags","values":["vip"]}]}), &e));
        assert!(matches(&json!({"advancedFilters":[{"operatorType":"IsNullOrUndefined","key":"data.missing"}]}), &e));
        assert!(validate(&json!({"advancedFilters":[{"operatorType":"Nope","key":"x"}]})).is_err());
    }
}
