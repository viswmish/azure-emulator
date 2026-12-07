#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Generate the ARM resource-type catalog from Azure/azure-rest-api-specs.

This plays the part the Smithy models play in the AWS emulator: the catalog is the
machine-readable contract the generic Azure Resource Manager control plane serves
from. For every resource type of every resource provider it records

* the API versions the provider publishes (stable and preview),
* where the type lives (resource group, subscription, tenant, management group,
  or as an extension resource on any scope),
* which instance operations exist (PUT / GET / PATCH / DELETE / HEAD),
* which collection lists exist (by resource group, by subscription, under a parent),
* the POST/GET actions on an instance (`listKeys`, `regenerateKey`, `restart`, ...)
  and on the provider (`checkNameAvailability`),
* the name constraints of the resource's name parameter (pattern, length),
* whether a PUT must carry `location` (tracked resources) and its other required
  top-level members, and which operations are long-running.

Usage:
    python3 tools/spec-catalog/generate.py <azure-rest-api-specs checkout> [out.json]

The checkout only needs `specification/*/resource-manager/**/*.json`
(a sparse checkout of that pattern is ~3 GB).
"""
import json
import os
import re
import sys
from collections import defaultdict

SPEC_ROOT = sys.argv[1] if len(sys.argv) > 1 else "azure-rest-api-specs"
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
    os.path.dirname(__file__), "..", "..", "services", "service-arm", "catalog", "arm-catalog.json")

VERSION_RE = re.compile(r"/(stable|preview)/(\d{4}-\d{2}-\d{2}(?:-[A-Za-z0-9.]+)?)/")
NS_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+$")
SCOPE_PARAMS = {"scope", "resourceuri", "resourceid", "resourcescope", "parentresourceid"}

_file_cache = {}


def load(path):
    if path not in _file_cache:
        try:
            with open(path, encoding="utf-8-sig") as f:
                _file_cache[path] = json.load(f)
        except Exception:
            _file_cache[path] = None
    return _file_cache[path]


def resolve(ref, base_file, depth=0):
    """Resolve a JSON reference, returning (node, file_it_lives_in)."""
    if depth > 12 or not isinstance(ref, str):
        return None, base_file
    file_part, _, pointer = ref.partition("#")
    target = os.path.normpath(os.path.join(os.path.dirname(base_file), file_part)) if file_part else base_file
    doc = load(target)
    if doc is None:
        return None, target
    node = doc
    for part in [p for p in pointer.split("/") if p]:
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return None, target
        node = node[part]
    if isinstance(node, dict) and "$ref" in node and len(node) == 1:
        return resolve(node["$ref"], target, depth + 1)
    return node, target


def deref(node, file, depth=0):
    while isinstance(node, dict) and "$ref" in node and depth < 12:
        node, file = resolve(node["$ref"], file, depth)
        depth += 1
    return node, file


def schema_info(schema, file, depth=0, seen=None):
    """(required top-level members, requires_location, has_properties) of a PUT body."""
    seen = seen or set()
    schema, file = deref(schema, file)
    if not isinstance(schema, dict) or depth > 8:
        return set(), False
    required = set(schema.get("required", []))
    location = "location" in required
    for ref_node in schema.get("allOf", []):
        if isinstance(ref_node, dict) and "$ref" in ref_node:
            name = ref_node["$ref"].rsplit("/", 1)[-1]
            if name.endswith("TrackedResource") or name in ("TrackedResourceBase",):
                location = True
            key = (ref_node["$ref"], file)
            if key in seen:
                continue
            seen.add(key)
        r, l = schema_info(ref_node, file, depth + 1, seen)
        required |= r
        location = location or l
    return required, location


def param_list(op, path_item, file):
    out = []
    for p in list(path_item.get("parameters", [])) + list(op.get("parameters", [])):
        node, _ = deref(p, file)
        if isinstance(node, dict):
            out.append(node)
    return out


def classify(path):
    """Split an ARM path template into (scope, namespace, segments-after-namespace)."""
    segs = [s for s in path.split("?")[0].split("/") if s]
    lower = [s.lower() for s in segs]
    idx = None
    for i in range(len(segs) - 1):
        if lower[i] == "providers" and NS_RE.match(segs[i + 1]):
            idx = i
    if idx is None:
        return None
    before = lower[:idx]
    if not before:
        scope = "tenant"
    elif before[0].startswith("{") and before[0].strip("{}").lower() in SCOPE_PARAMS or (
            len(before) == 1 and before[0].startswith("{")):
        scope = "extension"
    elif before[:1] == ["subscriptions"] and len(before) == 2:
        scope = "subscription"
    elif before[:1] == ["subscriptions"] and len(before) == 4 and before[2] == "resourcegroups":
        scope = "resourceGroup"
    elif "managementgroups" in before and before[-2] == "managementgroups":
        scope = "managementGroup"
    elif "providers" in before:
        scope = "extension"  # e.g. .../providers/Microsoft.Compute/virtualMachines/{vm}/providers/Microsoft.Insights/...
    else:
        scope = "other"
    return scope, segs[idx + 1], segs[idx + 2:]


catalog = {}
provider_actions = defaultdict(lambda: defaultdict(set))
files = []
for dirpath, dirnames, filenames in os.walk(os.path.join(SPEC_ROOT, "specification")):
    dirnames[:] = [d for d in dirnames if d.lower() != "examples"]
    if "resource-manager" not in dirpath.replace("\\", "/"):
        continue
    for fn in filenames:
        if fn.endswith(".json"):
            files.append(os.path.join(dirpath, fn))
files.sort()

for i, file in enumerate(files):
    m = VERSION_RE.search(file.replace("\\", "/"))
    doc = load(file)
    if not isinstance(doc, dict) or "paths" not in doc and "x-ms-paths" not in doc:
        continue
    api_version = (doc.get("info") or {}).get("version") or (m.group(2) if m else None)
    if not api_version or not re.match(r"^\d{4}-\d{2}-\d{2}", str(api_version)):
        continue
    preview = "preview" in str(api_version) or (m and m.group(1) == "preview")
    paths = dict(doc.get("paths") or {})
    paths.update(doc.get("x-ms-paths") or {})
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        c = classify(path)
        if not c:
            continue
        scope, ns, rest = c
        types, names, tail = [], [], None
        j = 0
        while j < len(rest):
            if j + 1 < len(rest):
                types.append(rest[j])
                names.append(rest[j + 1])
                j += 2
            else:
                tail = rest[j]
                j += 1
        for method, op in item.items():
            method = method.upper()
            if method not in ("GET", "PUT", "PATCH", "DELETE", "POST", "HEAD") or not isinstance(op, dict):
                continue
            if tail is None and not types:
                continue
            if tail is not None and tail.startswith("{"):
                continue
            if tail is not None and not types and method != "GET":
                # Provider-level action: /providers/Microsoft.X/checkNameAvailability
                provider_actions[ns.lower()][tail].add(method)
                continue
            if tail is not None and method == "POST":
                rtype_segs = types
            elif tail is not None:
                rtype_segs = types + [tail]
            else:
                rtype_segs = types
            key = (ns + "/" + "/".join(rtype_segs)).lower()
            entry = catalog.setdefault(key, {
                "ns": ns, "type": "/".join(rtype_segs), "versions": set(), "previewVersions": set(),
                "scopes": set(), "ops": set(), "lists": set(), "actions": defaultdict(set),
                "lro": set(), "name": None, "required": None, "location": False, "fixedName": None,
                "codes": defaultdict(set),
            })
            (entry["previewVersions"] if preview else entry["versions"]).add(str(api_version))
            entry["scopes"].add(scope)
            long_running = bool(op.get("x-ms-long-running-operation"))
            codes = {int(c) for c in (op.get("responses") or {}) if str(c).isdigit() and 200 <= int(c) < 300}
            code_key = method if tail is None else ("POST:" + tail if method == "POST" else None)
            if code_key and codes:
                entry["codes"][code_key] |= codes
            if tail is None:
                entry["ops"].add(method)
                if long_running:
                    entry["lro"].add(method)
                last_name = names[-1] if names else None
                if last_name and not last_name.startswith("{"):
                    entry["fixedName"] = last_name
                params = param_list(op, item, file)
                if last_name and last_name.startswith("{") and entry["name"] is None:
                    pname = last_name.strip("{}")
                    for p in params:
                        if p.get("in") == "path" and p.get("name") == pname:
                            cons = {k: p[k] for k in ("pattern", "minLength", "maxLength") if k in p}
                            if cons:
                                entry["name"] = cons
                            break
                if method == "PUT" and entry["required"] is None:
                    for p in params:
                        if p.get("in") == "body":
                            req, loc = schema_info(p.get("schema"), file)
                            entry["required"] = sorted(req - {"location"})
                            entry["location"] = loc
                            break
                    else:
                        rb = op.get("requestBody")
                        if rb:
                            entry["required"] = []
            elif method == "POST":
                entry["actions"][tail].add("POST")
                if long_running:
                    entry["lro"].add("POST:" + tail)
            elif method == "GET":
                if rtype_segs != types:
                    # A collection of the child type `tail` under the parent.
                    entry["lists"].add("parent" if names else scope)
    if i % 2000 == 0:
        print(f"{i}/{len(files)} files, {len(catalog)} types", file=sys.stderr)


def version_key(v):
    return v


out_types = {}
for key, e in sorted(catalog.items()):
    versions = sorted(e["versions"])
    preview_versions = sorted(e["previewVersions"])
    if not versions and not preview_versions or not (e["ops"] or e["lists"]):
        continue
    t = {
        "ns": e["ns"],
        "type": e["type"],
        "versions": versions,
        "scopes": sorted(e["scopes"]),
        "ops": sorted(e["ops"]),
    }
    if preview_versions:
        t["preview"] = preview_versions
    if e["lists"]:
        t["lists"] = sorted(e["lists"])
    if e["actions"]:
        t["actions"] = sorted(e["actions"].keys())
    if e["lro"]:
        t["lro"] = sorted(e["lro"])
    if e["name"]:
        t["name"] = e["name"]
    if e["required"]:
        t["required"] = e["required"]
    if e["location"]:
        t["location"] = True
    if e["fixedName"]:
        t["fixedName"] = e["fixedName"]
    if e["codes"]:
        t["codes"] = {k: sorted(v) for k, v in sorted(e["codes"].items())}
    out_types[key] = t

providers = {}
for ns_lower in sorted({t["ns"].lower() for t in out_types.values()} | set(provider_actions)):
    proper = next((t["ns"] for t in out_types.values() if t["ns"].lower() == ns_lower), ns_lower)
    actions = sorted(provider_actions.get(ns_lower, {}).keys())
    providers[ns_lower] = {"ns": proper, "actions": actions}

os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)
with open(OUT, "w") as f:
    json.dump({"source": "Azure/azure-rest-api-specs (resource-manager)", "providers": providers, "types": out_types},
              f, separators=(",", ":"), sort_keys=True)
print(f"wrote {OUT}: {len(providers)} providers, {len(out_types)} resource types", file=sys.stderr)
