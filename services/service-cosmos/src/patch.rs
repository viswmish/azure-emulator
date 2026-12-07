// SPDX-License-Identifier: CC0-1.0

//! Partial document update: `add`, `set`, `replace`, `remove`, `incr` and `move`
//! on JSON-pointer paths.

use serde_json::Value;

pub const MAX_OPERATIONS: usize = 10;

fn unescape(t: &str) -> String {
    t.replace("~1", "/").replace("~0", "~")
}

fn split(path: &str) -> Result<Vec<String>, String> {
    if !path.starts_with('/') || path == "/" {
        return Err(format!("Invalid patch path '{path}'."));
    }
    Ok(path[1..].split('/').map(unescape).collect())
}

fn parent<'a>(doc: &'a mut Value, tokens: &[String], path: &str) -> Result<&'a mut Value, String> {
    let mut cur = doc;
    for t in &tokens[..tokens.len() - 1] {
        cur = match cur {
            Value::Object(m) => m.get_mut(t),
            Value::Array(a) => t.parse::<usize>().ok().and_then(move |i| a.get_mut(i)),
            _ => None,
        }
        .ok_or_else(|| format!("The patch path '{path}' does not exist."))?;
    }
    Ok(cur)
}

fn get<'a>(doc: &'a Value, path: &str) -> Result<&'a Value, String> {
    let tokens = split(path)?;
    let mut cur = doc;
    for t in &tokens {
        cur = match cur {
            Value::Object(m) => m.get(t),
            Value::Array(a) => t.parse::<usize>().ok().and_then(|i| a.get(i)),
            _ => None,
        }
        .ok_or_else(|| format!("The patch path '{path}' does not exist."))?;
    }
    Ok(cur)
}

fn remove(doc: &mut Value, path: &str) -> Result<Value, String> {
    let tokens = split(path)?;
    let last = tokens.last().expect("non-empty").clone();
    let p = parent(doc, &tokens, path)?;
    match p {
        Value::Object(m) => m.shift_remove(&last).ok_or_else(|| format!("The patch path '{path}' does not exist.")),
        Value::Array(a) => match last.parse::<usize>() {
            Ok(i) if i < a.len() => Ok(a.remove(i)),
            _ => Err(format!("The patch path '{path}' does not exist.")),
        },
        _ => Err(format!("The patch path '{path}' does not exist.")),
    }
}

/// `add` inserts into arrays; `set` replaces array elements; both create object members.
fn put(doc: &mut Value, path: &str, value: Value, insert: bool, must_exist: bool) -> Result<(), String> {
    let tokens = split(path)?;
    let last = tokens.last().expect("non-empty").clone();
    let p = parent(doc, &tokens, path)?;
    match p {
        Value::Object(m) => {
            if must_exist && !m.contains_key(&last) {
                return Err(format!("The patch path '{path}' does not exist."));
            }
            m.insert(last, value);
            Ok(())
        }
        Value::Array(a) => {
            if last == "-" && !must_exist {
                a.push(value);
                return Ok(());
            }
            let i: usize = last.parse().map_err(|_| format!("'{last}' is not a valid array index."))?;
            if insert && !must_exist {
                if i > a.len() {
                    return Err(format!("The array index in '{path}' is out of range."));
                }
                a.insert(i, value);
            } else {
                let slot = a.get_mut(i).ok_or_else(|| format!("The array index in '{path}' is out of range."))?;
                *slot = value;
            }
            Ok(())
        }
        _ => Err(format!("The patch path '{path}' does not exist.")),
    }
}

/// Apply operations to a copy of the document; the caller keeps it on success.
pub fn apply(doc: &Value, ops: &[Value]) -> Result<Value, String> {
    if ops.is_empty() {
        return Err("The patch request has no operations.".into());
    }
    if ops.len() > MAX_OPERATIONS {
        return Err(format!("A patch request can have at most {MAX_OPERATIONS} operations."));
    }
    let mut out = doc.clone();
    for op in ops {
        let kind = op.get("op").and_then(Value::as_str).ok_or("Each patch operation needs an 'op'.")?.to_ascii_lowercase();
        let path = op.get("path").and_then(Value::as_str).ok_or("Each patch operation needs a 'path'.")?;
        let value = op.get("value").cloned();
        match kind.as_str() {
            "add" => put(&mut out, path, value.ok_or("'add' needs a value.")?, true, false)?,
            "set" => put(&mut out, path, value.ok_or("'set' needs a value.")?, false, false)?,
            "replace" => put(&mut out, path, value.ok_or("'replace' needs a value.")?, false, true)?,
            "remove" => {
                remove(&mut out, path)?;
            }
            "incr" => {
                let by = value.as_ref().and_then(Value::as_f64).ok_or("'incr' needs a number.")?;
                let by_int = value.as_ref().and_then(Value::as_i64);
                let next = match get(&out, path) {
                    Ok(Value::Number(n)) => match (n.as_i64(), by_int) {
                        (Some(a), Some(b)) => Value::from(a + b),
                        _ => serde_json::Number::from_f64(n.as_f64().unwrap_or(0.0) + by).map(Value::Number).ok_or("The increment overflowed.")?,
                    },
                    Ok(_) => return Err(format!("The value at '{path}' is not a number.")),
                    Err(_) => value.clone().expect("checked"),
                };
                put(&mut out, path, next, false, false)?;
            }
            "move" => {
                let from = op.get("from").and_then(Value::as_str).ok_or("'move' needs a 'from'.")?;
                if path.starts_with(&format!("{from}/")) {
                    return Err("A value cannot be moved into one of its children.".into());
                }
                let v = remove(&mut out, from)?;
                put(&mut out, path, v, false, false)?;
            }
            other => return Err(format!("Unknown patch operation '{other}'.")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ops() {
        let d = json!({"a": 1, "arr": [1, 2], "o": {"x": 1}});
        let r = apply(
            &d,
            &[
                json!({"op": "add", "path": "/arr/1", "value": 9}),
                json!({"op": "set", "path": "/new", "value": "n"}),
                json!({"op": "incr", "path": "/a", "value": 5}),
                json!({"op": "remove", "path": "/o/x"}),
                json!({"op": "move", "from": "/new", "path": "/moved"}),
                json!({"op": "add", "path": "/arr/-", "value": 3}),
            ],
        )
        .unwrap();
        assert_eq!(r, json!({"a": 6, "arr": [1, 9, 2, 3], "o": {}, "moved": "n"}));
        assert!(apply(&d, &[json!({"op": "replace", "path": "/nope", "value": 1})]).is_err());
        assert!(apply(&d, &[json!({"op": "remove", "path": "/nope"})]).is_err());
    }
}
