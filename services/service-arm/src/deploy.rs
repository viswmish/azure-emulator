// SPDX-License-Identifier: CC0-1.0

//! ARM template deployments (`Microsoft.Resources/deployments`).
//!
//! A deployment is evaluated synchronously: parameters are bound and checked,
//! resources are expanded (copy loops, nested child resources, symbolic names of
//! language version 2.0), ordered by `dependsOn` (plus the implicit dependencies of
//! `reference()`/`list*()` on resources of the same template), and each is created
//! through the same code path as a direct `PUT` — so API-version checks, parent
//! checks and provider hooks apply exactly as they do to direct calls. Nested
//! deployments (Bicep modules) recurse with their own scope. Outputs are evaluated
//! last. `Complete` mode deletes the resource group's resources the template does
//! not name.
//!
//! The deployment record keeps the outcome (`Succeeded` or `Failed` with ARM's
//! `DeploymentFailed` error), its outputs, output resources and operations.

use crate::path::{self, ArmTarget, ResourcePath};
use crate::template::{self, Evaluator, Host};
use crate::{api_version, resources, state, ArmState};
use emulator_server::arm::{hooks_for, ArmContext, ArmError};
use emulator_server::{json_response, Response};
use http::{Method, StatusCode};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

const MAX_NESTING: usize = 10;

/// Deployment operations, keyed by lowercase deployment id.
#[derive(Debug, Default)]
pub struct DeployState {
    pub operations: HashMap<String, Vec<Value>>,
    pub templates: HashMap<String, Value>,
}

fn invalid_template(message: impl Into<String>) -> ArmError {
    ArmError::bad_request("InvalidTemplate", format!("Deployment template validation failed: '{}'.", message.into()))
}

fn deployment_scope_prefix(sub: &str, rg: Option<&str>) -> String {
    match rg {
        Some(rg) => format!("/subscriptions/{sub}/resourceGroups/{rg}"),
        None => format!("/subscriptions/{sub}"),
    }
}

pub fn handle(ctx: &ArmContext<'_>, rp: &ResourcePath) -> Result<Response, ArmError> {
    let req = ctx.req;
    api_version(req)?;
    let sub = rp.subscription.clone().unwrap_or_else(|| emulator_server::EMULATOR_SUBSCRIPTION_ID.to_string());
    let rg = rp.resource_group.clone();
    if rp.subscription.is_none() || rp.scope_is_resource() {
        return Ok(emulator_server::errors::not_implemented(
            "Azure Resource Manager",
            "deployments at tenant or management-group scope",
            &req.request_id,
        ));
    }
    let rg_canonical = match &rg {
        Some(rg) => Some(
            state(ctx.engine)
                .lock()
                .resource_group(&sub, rg)
                .and_then(|v| v["name"].as_str().map(str::to_string))
                .ok_or_else(|| ArmError::not_found("ResourceGroupNotFound", format!("Resource group '{rg}' could not be found.")))?,
        ),
        None => None,
    };
    let scope = deployment_scope_prefix(&sub, rg_canonical.as_deref());
    // Collection list.
    if rp.types.is_empty() {
        let prefix = format!("{scope}/providers/Microsoft.Resources/deployments/").to_ascii_lowercase();
        let st = state(ctx.engine);
        let s = st.lock();
        let value: Vec<Value> = s
            .resources
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
            .map(|(_, v)| v.clone())
            .collect();
        return Ok(json_response(StatusCode::OK, &json!({ "value": value })));
    }
    let name = rp.names[0].clone();
    let id = format!("{scope}/providers/Microsoft.Resources/deployments/{name}");
    let key = id.to_ascii_lowercase();

    // Operations.
    if rp.types.len() == 2 || rp.tail.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("operations")) && req.method == Method::GET {
        let ops = ctx.engine.state::<DeployState>().lock().operations.get(&key).cloned();
        let Some(ops) = ops else {
            return Err(ArmError::not_found("DeploymentNotFound", format!("Deployment '{name}' could not be found.")));
        };
        if rp.types.len() == 2 {
            let op_id = &rp.names[1];
            return ops
                .into_iter()
                .find(|o| o["operationId"].as_str() == Some(op_id))
                .map(|o| json_response(StatusCode::OK, &o))
                .ok_or_else(|| ArmError::not_found("DeploymentOperationNotFound", format!("Deployment operation '{op_id}' could not be found.")));
        }
        return Ok(json_response(StatusCode::OK, &json!({ "value": ops })));
    }

    if let Some(action) = rp.tail.as_deref() {
        let existing = state(ctx.engine).lock().resources.get(&key).cloned();
        return match action.to_ascii_lowercase().as_str() {
            "validate" => {
                let body = req.body_json().map_err(|e| ArmError::bad_request("InvalidRequestContent", e))?;
                let mut d = Deployment::new(ctx, &sub, rg_canonical.clone(), &name, &body, 0)?;
                let instances = d.expand()?;
                d.order(&instances)?;
                let validated: Vec<Value> = instances.iter().map(|i| json!({ "id": i.id })).collect();
                Ok(json_response(StatusCode::OK, &json!({
                    "id": id, "name": name, "type": "Microsoft.Resources/deployments",
                    "properties": {
                        "templateHash": template_hash(&d.template),
                        "parameters": d.reported_parameters(),
                        "mode": d.mode,
                        "provisioningState": "Succeeded",
                        "validatedResources": validated,
                    }
                })))
            }
            "exporttemplate" => {
                let t = ctx.engine.state::<DeployState>().lock().templates.get(&key).cloned();
                match (existing, t) {
                    (Some(_), Some(t)) => Ok(json_response(StatusCode::OK, &json!({ "template": t }))),
                    _ => Err(ArmError::not_found("DeploymentNotFound", format!("Deployment '{name}' could not be found."))),
                }
            }
            "cancel" => match existing {
                Some(_) => Err(ArmError::conflict("DeploymentCannotBeCancelled", format!("The deployment '{name}' cannot be cancelled because it has already completed."))),
                None => Err(ArmError::not_found("DeploymentNotFound", format!("Deployment '{name}' could not be found."))),
            },
            "whatif" => Ok(emulator_server::errors::not_implemented("Azure Resource Manager", "deployments/whatIf", &req.request_id)),
            _ => Err(resources::not_found_uri(ctx)),
        };
    }

    match req.method.clone() {
        Method::PUT => {
            let body = req.body_json().map_err(|e| ArmError::bad_request("InvalidRequestContent", e))?;
            let (record, _created) = run_deployment(ctx, &sub, rg_canonical.as_deref(), &name, &body, 0)?;
            Ok(json_response(StatusCode::CREATED, &record))
        }
        Method::GET => state(ctx.engine)
            .lock()
            .resources
            .get(&key)
            .cloned()
            .map(|v| json_response(StatusCode::OK, &v))
            .ok_or_else(|| ArmError::not_found("DeploymentNotFound", format!("Deployment '{name}' could not be found."))),
        Method::HEAD => {
            let exists = state(ctx.engine).lock().resources.contains_key(&key);
            Ok(emulator_server::empty(if exists { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }))
        }
        Method::DELETE => {
            let existed = state(ctx.engine).lock().resources.remove(&key).is_some();
            ctx.engine.state::<DeployState>().lock().operations.remove(&key);
            Ok(emulator_server::empty(if existed { StatusCode::ACCEPTED } else { StatusCode::NO_CONTENT }))
        }
        m => Err(crate::method_not_allowed(&m)),
    }
}

fn template_hash(t: &Value) -> String {
    let digest = emulator_server::util::sha256(t.to_string().as_bytes());
    let n = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    n.to_string()
}

/// Run a deployment and store its record. Errors inside the deployment produce a
/// `Failed` record (like ARM); errors in the request itself are returned.
pub fn run_deployment(
    ctx: &ArmContext<'_>,
    sub: &str,
    rg: Option<&str>,
    name: &str,
    body: &Value,
    depth: usize,
) -> Result<(Value, bool), ArmError> {
    let started = Instant::now();
    let scope = deployment_scope_prefix(sub, rg);
    let id = format!("{scope}/providers/Microsoft.Resources/deployments/{name}");
    let key = id.to_ascii_lowercase();
    let mut d = Deployment::new(ctx, sub, rg.map(str::to_string), name, body, depth)?;
    // Preflight: parameter binding and template expansion fail the request itself.
    d.preflight()?;
    let outcome = d.run();
    let elapsed = started.elapsed();
    let mut props = json!({
        "templateHash": template_hash(&d.template),
        "parameters": d.reported_parameters(),
        "mode": d.mode,
        "provisioningState": "Succeeded",
        "timestamp": emulator_server::util::iso8601(chrono::Utc::now()),
        "duration": format!("PT{:.3}S", elapsed.as_secs_f64()),
        "correlationId": ctx.req.request_id,
        "providers": [],
        "dependencies": [],
        "outputResources": d.output_resources.iter().map(|id| json!({ "id": id })).collect::<Vec<_>>(),
    });
    match outcome {
        Ok(outputs) => {
            props["outputs"] = outputs;
        }
        Err(e) => {
            props["provisioningState"] = json!("Failed");
            props["error"] = json!({
                "code": "DeploymentFailed",
                "target": id,
                "message": "At least one resource deployment operation failed. Please list deployment operations for details. Please see https://aka.ms/arm-deployment-operations for usage details.",
                "details": [{ "code": e.code, "message": e.message }],
            });
        }
    }
    let mut record = json!({
        "id": id,
        "name": name,
        "type": "Microsoft.Resources/deployments",
        "properties": props,
    });
    if let Some(loc) = body.get("location") {
        record["location"] = loc.clone();
    }
    if let Some(tags) = body.get("tags") {
        record["tags"] = tags.clone();
    }
    let created = {
        let st = state(ctx.engine);
        let mut s = st.lock();
        s.resources.insert(key.clone(), record.clone()).is_none()
    };
    {
        let ds = ctx.engine.state::<DeployState>();
        let mut ds = ds.lock();
        ds.operations.insert(key.clone(), d.operations.clone());
        ds.templates.insert(key, d.template.clone());
    }
    Ok((record, created))
}

/// One resource instance after copy expansion.
#[derive(Debug, Clone)]
struct Instance {
    index: usize,
    decl: Value,
    symbolic: Option<String>,
    copy: Option<(String, i64)>,
    rtype: String,
    name: String,
    api_version: String,
    id: String,
    sub: String,
    rg: Option<String>,
    /// Raw `scope` of an extension resource (an id).
    #[allow(dead_code)]
    scope: Option<String>,
    parent: Option<usize>,
    existing: bool,
}

struct Deployment<'a, 'c> {
    ctx: &'a ArmContext<'c>,
    sub: String,
    rg: Option<String>,
    name: String,
    template: Value,
    mode: String,
    provided: Map<String, Value>,
    params: HashMap<String, Value>,
    vars: HashMap<String, Value>,
    var_stack: Vec<String>,
    copy_stack: Vec<(String, i64)>,
    /// Symbolic name / declared name / id (lowercase) → instance index.
    lookup: HashMap<String, usize>,
    instances: Vec<Instance>,
    deployed: HashSet<usize>,
    pub output_resources: Vec<String>,
    pub operations: Vec<Value>,
    depth: usize,
}

impl<'a, 'c> Deployment<'a, 'c> {
    fn new(ctx: &'a ArmContext<'c>, sub: &str, rg: Option<String>, name: &str, body: &Value, depth: usize) -> Result<Self, ArmError> {
        let props = body.get("properties").cloned().unwrap_or(Value::Null);
        let template = if let Some(t) = props.get("template").filter(|t| t.is_object()) {
            t.clone()
        } else if let Some(link) = props.get("templateLink") {
            if let Some(spec_id) = link.get("id").and_then(Value::as_str) {
                let st = state(ctx.engine);
                let s = st.lock();
                s.get_any(spec_id)
                    .and_then(|v| v.pointer("/properties/mainTemplate").cloned())
                    .ok_or_else(|| ArmError::bad_request("TemplateSpecNotFound", format!("The template spec version '{spec_id}' was not found.")))?
            } else {
                return Err(ArmError::bad_request(
                    "InvalidTemplateLink",
                    "templateLink.uri is not supported by the Azure emulator (it does not fetch remote URLs); pass the template inline or use a template spec (templateLink.id).",
                ));
            }
        } else {
            return Err(ArmError::bad_request("InvalidDeployment", "The deployment must have either a template or a templateLink."));
        };
        if props.get("parametersLink").is_some() {
            return Err(ArmError::bad_request("InvalidParametersLink", "parametersLink is not supported by the Azure emulator; pass parameters inline."));
        }
        let mode = props.get("mode").and_then(Value::as_str).unwrap_or("Incremental").to_string();
        let provided = props.get("parameters").and_then(Value::as_object).cloned().unwrap_or_default();
        if let Some(defs) = template.get("parameters").and_then(Value::as_object) {
            for k in provided.keys() {
                if !defs.keys().any(|d| d.eq_ignore_ascii_case(k)) {
                    return Err(invalid_template(format!(
                        "The template parameters '{k}' in the parameters file are not valid; they are not present in the original template and can therefore not be provided at deployment time. The only supported parameters for this template are '{}'",
                        defs.keys().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
            }
        } else if !provided.is_empty() {
            return Err(invalid_template("The template has no parameters but parameters were provided"));
        }
        Ok(Deployment {
            ctx,
            sub: sub.to_string(),
            rg,
            name: name.to_string(),
            template,
            mode,
            provided,
            params: HashMap::new(),
            vars: HashMap::new(),
            var_stack: Vec::new(),
            copy_stack: Vec::new(),
            lookup: HashMap::new(),
            instances: Vec::new(),
            deployed: HashSet::new(),
            output_resources: Vec::new(),
            operations: Vec::new(),
            depth,
        })
    }

    fn eval(&mut self, v: &Value) -> Result<Value, ArmError> {
        let mut ev = Evaluator::new(self);
        ev.eval_value(v).map_err(invalid_template)
    }

    fn eval_string(&mut self, v: &Value, what: &str) -> Result<String, ArmError> {
        match self.eval(v)? {
            Value::String(s) => Ok(s),
            Value::Null => Err(invalid_template(format!("The resource {what} is missing"))),
            other => Ok(template::to_str(&other)),
        }
    }

    fn reported_parameters(&mut self) -> Value {
        let defs = self.template.get("parameters").and_then(Value::as_object).cloned().unwrap_or_default();
        let mut out = Map::new();
        for (k, def) in defs {
            let ty = def.get("type").and_then(Value::as_str).unwrap_or("String").to_string();
            let secure = ty.to_ascii_lowercase().starts_with("secure");
            let mut entry = json!({ "type": ty });
            if !secure {
                if let Ok(v) = Host::parameter(self, &k) {
                    entry["value"] = v;
                }
            }
            out.insert(k, entry);
        }
        Value::Object(out)
    }

    /// Expand resources into instances (copy loops, nested children).
    fn expand(&mut self) -> Result<Vec<Instance>, ArmError> {
        let decls: Vec<(Option<String>, Value)> = match self.template.get("resources") {
            Some(Value::Array(a)) => a.iter().map(|d| (None, d.clone())).collect(),
            Some(Value::Object(o)) => o.iter().map(|(k, d)| (Some(k.clone()), d.clone())).collect(),
            _ => Vec::new(),
        };
        let mut out = Vec::new();
        for (symbolic, decl) in decls {
            self.expand_decl(&mut out, symbolic, decl, None)?;
        }
        self.instances = out.clone();
        self.lookup.clear();
        for inst in &out {
            if let Some(s) = &inst.symbolic {
                self.lookup.insert(s.to_ascii_lowercase(), inst.index);
            }
            self.lookup.insert(inst.id.to_ascii_lowercase(), inst.index);
            self.lookup.entry(inst.name.to_ascii_lowercase()).or_insert(inst.index);
            self.lookup.entry(format!("{}/{}", inst.rtype, inst.name).to_ascii_lowercase()).or_insert(inst.index);
        }
        Ok(out)
    }

    fn expand_decl(&mut self, out: &mut Vec<Instance>, symbolic: Option<String>, decl: Value, parent: Option<usize>) -> Result<(), ArmError> {
        let copy = decl.get("copy").cloned();
        let iterations: Vec<Option<(String, i64)>> = match &copy {
            Some(c) => {
                let loop_name = c.get("name").and_then(Value::as_str).map(str::to_string).or(symbolic.clone()).unwrap_or_else(|| "copy".into());
                let count = self.eval(c.get("count").unwrap_or(&json!(1)))?;
                let n = count.as_i64().ok_or_else(|| invalid_template("The copy count must be an integer"))?;
                if !(0..=800).contains(&n) {
                    return Err(invalid_template(format!("The copy count '{n}' must be between 0 and 800")));
                }
                (0..n).map(|i| Some((loop_name.clone(), i))).collect()
            }
            None => vec![None],
        };
        for iteration in iterations {
            if let Some(c) = &iteration {
                self.copy_stack.push(c.clone());
            }
            let result = self.expand_one(out, symbolic.clone(), &decl, parent, iteration.clone());
            if iteration.is_some() {
                self.copy_stack.pop();
            }
            result?;
        }
        Ok(())
    }

    fn expand_one(&mut self, out: &mut Vec<Instance>, symbolic: Option<String>, decl: &Value, parent: Option<usize>, copy: Option<(String, i64)>) -> Result<(), ArmError> {
        let mut rtype = self.eval_string(decl.get("type").unwrap_or(&Value::Null), "type")?;
        let mut name = self.eval_string(decl.get("name").unwrap_or(&Value::Null), "name")?;
        if let Some(p) = parent.map(|p| out[p].clone()) {
            if !rtype.contains('/') || !rtype.split('/').next().unwrap_or("").contains('.') {
                rtype = format!("{}/{}", p.rtype, rtype);
            }
            if name.split('/').count() < rtype.split('/').count() - 1 {
                name = format!("{}/{}", p.name, name);
            }
        }
        let api = match decl.get("apiVersion") {
            Some(v) => self.eval_string(v, "apiVersion")?,
            None if rtype.contains('@') => rtype.split('@').nth(1).unwrap_or("").to_string(),
            None => String::new(),
        };
        let rtype = rtype.split('@').next().unwrap_or("").to_string();
        let target_sub = match decl.get("subscriptionId") {
            Some(v) => self.eval_string(v, "subscriptionId")?,
            None => self.sub.clone(),
        };
        let target_rg = match decl.get("resourceGroup") {
            Some(v) => Some(self.eval_string(v, "resourceGroup")?),
            None if decl.get("subscriptionId").is_some() => None,
            None => self.rg.clone(),
        };
        let scope = match decl.get("scope") {
            Some(v) => {
                let s = self.eval_string(v, "scope")?;
                // A symbolic or declared name in `scope` (language version 2.0 / `scope: 'name'`).
                let resolved = self
                    .lookup_instance_in(out, &s)
                    .map(|i| out[i].id.clone())
                    .unwrap_or(s);
                Some(resolved)
            }
            None => None,
        };
        let id = instance_id(&rtype, &name, &target_sub, target_rg.as_deref(), scope.as_deref());
        let index = out.len();
        let existing = decl.get("existing").and_then(Value::as_bool).unwrap_or(false);
        out.push(Instance {
            index,
            decl: decl.clone(),
            symbolic: symbolic.clone(),
            copy,
            rtype,
            name,
            api_version: api,
            id,
            sub: target_sub,
            rg: target_rg,
            scope,
            parent,
            existing,
        });
        if let Some(children) = decl.get("resources").and_then(Value::as_array) {
            for child in children.clone() {
                self.expand_decl(out, None, child, Some(index))?;
            }
        }
        Ok(())
    }

    fn lookup_instance_in(&self, list: &[Instance], key: &str) -> Option<usize> {
        let k = key.to_ascii_lowercase();
        list.iter()
            .find(|i| i.symbolic.as_deref().map(str::to_ascii_lowercase).as_deref() == Some(k.as_str()))
            .or_else(|| list.iter().find(|i| i.id.eq_ignore_ascii_case(key)))
            .map(|i| i.index)
    }

    /// Instances a `dependsOn` entry names.
    fn resolve_dependency(&self, instances: &[Instance], dep: &str) -> Vec<usize> {
        let d = dep.to_ascii_lowercase();
        let by_loop: Vec<usize> = instances
            .iter()
            .filter(|i| i.copy.as_ref().is_some_and(|(l, _)| l.eq_ignore_ascii_case(dep)) && i.decl.get("copy").is_some())
            .map(|i| i.index)
            .collect();
        if !by_loop.is_empty() {
            return by_loop;
        }
        let matches: Vec<usize> = instances
            .iter()
            .filter(|i| {
                i.symbolic.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(dep))
                    || i.id.eq_ignore_ascii_case(dep)
                    || i.name.eq_ignore_ascii_case(dep)
                    || format!("{}/{}", i.rtype, i.name).eq_ignore_ascii_case(dep)
                    || i.id.to_ascii_lowercase().ends_with(&format!("/{d}"))
            })
            .map(|i| i.index)
            .collect();
        matches
    }

    /// Topological order of instances.
    fn order(&mut self, instances: &[Instance]) -> Result<Vec<usize>, ArmError> {
        let n = instances.len();
        let mut deps: Vec<HashSet<usize>> = vec![HashSet::new(); n];
        let ref_re = regex::Regex::new(r#"(?i)(?:reference|list\w*)\(\s*'([^']+)'"#).expect("static regex");
        for inst in instances {
            if let Some(p) = inst.parent {
                deps[inst.index].insert(p);
            }
            let saved = self.copy_stack.clone();
            if let Some(c) = &inst.copy {
                self.copy_stack.push(c.clone());
            }
            let list = match inst.decl.get("dependsOn") {
                Some(v) => self.eval(v),
                None => Ok(json!([])),
            };
            self.copy_stack = saved;
            for d in list?.as_array().cloned().unwrap_or_default() {
                let d = template::to_str(&d);
                let targets = self.resolve_dependency(instances, &d);
                if targets.is_empty() {
                    return Err(invalid_template(format!("The resource '{d}' is not defined in the template")));
                }
                for t in targets {
                    if t != inst.index {
                        deps[inst.index].insert(t);
                    }
                }
            }
            // Implicit: reference('x') / listKeys('x') of a resource in this template.
            let text = inst.decl.to_string();
            for cap in ref_re.captures_iter(&text) {
                for t in self.resolve_dependency(instances, &cap[1]) {
                    if t != inst.index {
                        deps[inst.index].insert(t);
                    }
                }
            }
        }
        let mut order = Vec::with_capacity(n);
        let mut done = vec![false; n];
        while order.len() < n {
            let next = (0..n).find(|&i| !done[i] && deps[i].iter().all(|d| done[*d]));
            match next {
                Some(i) => {
                    done[i] = true;
                    order.push(i);
                }
                None => {
                    let stuck: Vec<String> = (0..n).filter(|&i| !done[i]).map(|i| instances[i].name.clone()).collect();
                    return Err(invalid_template(format!("Circular dependency detected on resource: '{}'", stuck.join("', '"))));
                }
            }
        }
        Ok(order)
    }

    fn preflight(&mut self) -> Result<(), ArmError> {
        if self.depth > MAX_NESTING {
            return Err(invalid_template("The deployment nesting depth exceeds the limit of 10"));
        }
        // Bind every parameter up front so a missing value fails before any resource.
        let names: Vec<String> = self.template.get("parameters").and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        for n in names {
            Host::parameter(self, &n).map_err(invalid_template)?;
        }
        let instances = self.expand()?;
        self.order(&instances)?;
        Ok(())
    }

    fn run(&mut self) -> Result<Value, ArmError> {
        let instances = self.expand()?;
        let order = self.order(&instances)?;
        for idx in order {
            let inst = self.instances[idx].clone();
            self.deploy_instance(&inst)?;
        }
        if self.mode.eq_ignore_ascii_case("complete") {
            if let Some(rg) = self.rg.clone() {
                self.complete_mode_cleanup(&rg)?;
            }
        }
        self.outputs()
    }

    fn deploy_instance(&mut self, inst: &Instance) -> Result<(), ArmError> {
        let saved = self.copy_stack.clone();
        if let Some(c) = &inst.copy {
            self.copy_stack.push(c.clone());
        }
        let result = self.deploy_instance_inner(inst);
        self.copy_stack = saved;
        result
    }

    fn deploy_instance_inner(&mut self, inst: &Instance) -> Result<(), ArmError> {
        if let Some(cond) = inst.decl.get("condition") {
            let c = self.eval(cond)?;
            if c == json!(false) || c == json!("false") || c == json!("False") {
                return Ok(());
            }
        }
        let started = Instant::now();
        if inst.existing {
            let exists = state(self.ctx.engine).lock().get_any(&inst.id).is_some();
            if !exists {
                return Err(ArmError::not_found("ResourceNotFound", format!("The Resource '{}' was not found.", inst.id)));
            }
            self.deployed.insert(inst.index);
            return Ok(());
        }
        let mut body: Map<String, Value> = Map::new();
        for (k, v) in inst.decl.as_object().cloned().unwrap_or_default() {
            if matches!(
                k.as_str(),
                "type" | "apiVersion" | "name" | "dependsOn" | "copy" | "condition" | "resources" | "comments" | "scope" | "resourceGroup" | "subscriptionId" | "existing" | "import"
            ) {
                continue;
            }
            body.insert(k, v);
        }
        let lower_type = inst.rtype.to_ascii_lowercase();
        // A nested deployment's own template is evaluated by the nested
        // deployment, not here.
        let nested_template = if lower_type == "microsoft.resources/deployments" {
            body.get_mut("properties").and_then(Value::as_object_mut).and_then(|p| p.remove("template"))
        } else {
            None
        };
        let mut body = self.eval(&Value::Object(body))?;
        if let (Some(t), Some(p)) = (nested_template, body.get_mut("properties").and_then(Value::as_object_mut)) {
            p.insert("template".into(), t);
        }
        let outcome: Result<(String, &'static str), ArmError> = if lower_type == "microsoft.resources/deployments" {
            self.nested_deployment(inst, &body)
        } else if lower_type == "microsoft.resources/resourcegroups" {
            self.create_resource_group(inst, &body)
        } else {
            self.put_resource(inst, body)
        };
        let duration = format!("PT{:.3}S", started.elapsed().as_secs_f64());
        let op_id = format!("{:016X}", rand_u64());
        match outcome {
            Ok((id, status)) => {
                self.deployed.insert(inst.index);
                if !self.output_resources.contains(&id) {
                    self.output_resources.push(id.clone());
                }
                self.operations.push(json!({
                    "id": format!("{}/providers/Microsoft.Resources/deployments/{}/operations/{op_id}", deployment_scope_prefix(&self.sub, self.rg.as_deref()), self.name),
                    "operationId": op_id,
                    "properties": {
                        "provisioningOperation": "Create",
                        "provisioningState": "Succeeded",
                        "timestamp": emulator_server::util::iso8601(chrono::Utc::now()),
                        "duration": duration,
                        "trackingId": uuid::Uuid::new_v4().to_string(),
                        "serviceRequestId": uuid::Uuid::new_v4().to_string(),
                        "statusCode": status,
                        "targetResource": { "id": id, "resourceType": inst.rtype, "resourceName": inst.name },
                    }
                }));
                Ok(())
            }
            Err(e) => {
                self.operations.push(json!({
                    "id": format!("{}/providers/Microsoft.Resources/deployments/{}/operations/{op_id}", deployment_scope_prefix(&self.sub, self.rg.as_deref()), self.name),
                    "operationId": op_id,
                    "properties": {
                        "provisioningOperation": "Create",
                        "provisioningState": "Failed",
                        "timestamp": emulator_server::util::iso8601(chrono::Utc::now()),
                        "duration": duration,
                        "statusCode": e.status.canonical_reason().unwrap_or("BadRequest").replace(' ', ""),
                        "statusMessage": { "status": "Failed", "error": { "code": e.code, "message": e.message } },
                        "targetResource": { "id": inst.id, "resourceType": inst.rtype, "resourceName": inst.name },
                    }
                }));
                Err(e)
            }
        }
    }

    fn put_resource(&mut self, inst: &Instance, body: Value) -> Result<(String, &'static str), ArmError> {
        let segs: Vec<String> = inst.id.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
        let ArmTarget::Resource(rp) = path::parse(&segs) else {
            return Err(invalid_template(format!("'{}' is not a valid resource id", inst.id)));
        };
        if inst.api_version.is_empty() {
            return Err(invalid_template(format!("The resource '{}' has no apiVersion", inst.name)));
        }
        let ctx = ArmContext { engine: self.ctx.engine, req: self.ctx.req, subscription: &inst.sub, resource_group: inst.rg.as_deref() };
        let (resource, created) = resources::put(&ctx, &rp, body, &inst.api_version)?;
        Ok((resource["id"].as_str().unwrap_or(&inst.id).to_string(), if created { "Created" } else { "OK" }))
    }

    fn create_resource_group(&mut self, inst: &Instance, body: &Value) -> Result<(String, &'static str), ArmError> {
        let location = body.get("location").and_then(Value::as_str).map(crate::locations::normalize)
            .ok_or_else(|| ArmError::bad_request("LocationRequired", "The location property is required for this definition."))?;
        let st = state(self.ctx.engine);
        let mut s = st.lock();
        let key = ArmState::rg_key(&inst.sub, &inst.name);
        let existed = s.resource_groups.contains_key(&key);
        let id = format!("/subscriptions/{}/resourceGroups/{}", inst.sub, inst.name);
        s.resource_groups.insert(key, json!({
            "id": id, "name": inst.name, "type": "Microsoft.Resources/resourceGroups", "location": location,
            "tags": body.get("tags").cloned().unwrap_or(json!({})),
            "properties": { "provisioningState": "Succeeded" },
        }));
        Ok((id, if existed { "OK" } else { "Created" }))
    }

    fn nested_deployment(&mut self, inst: &Instance, body: &Value) -> Result<(String, &'static str), ArmError> {
        let mut nested_body = body.clone();
        let inner = body.pointer("/properties/expressionEvaluationOptions/scope").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("inner"));
        if !inner {
            // Outer scope: the nested template sees the parent's parameters and variables.
            if let Some(t) = nested_body.pointer_mut("/properties/template").and_then(Value::as_object_mut) {
                let mut params = Map::new();
                if let Some(defs) = self.template.get("parameters").and_then(Value::as_object).cloned() {
                    for (k, def) in defs {
                        let v = Host::parameter(self, &k).map_err(invalid_template)?;
                        params.insert(k.clone(), json!({ "type": def.get("type").cloned().unwrap_or(json!("object")), "defaultValue": v }));
                    }
                }
                t.insert("parameters".into(), Value::Object(params));
                let mut vars = Map::new();
                if let Some(defs) = self.template.get("variables").and_then(Value::as_object).cloned() {
                    for k in defs.keys() {
                        if k == "copy" {
                            continue;
                        }
                        vars.insert(k.clone(), Host::variable(self, k).map_err(invalid_template)?);
                    }
                }
                t.insert("variables".into(), Value::Object(vars));
            }
            if let Some(p) = nested_body.get_mut("properties").and_then(Value::as_object_mut) {
                p.remove("parameters");
            }
        }
        let rg = inst.rg.clone();
        if let Some(rg) = &rg {
            let exists = state(self.ctx.engine).lock().resource_group(&inst.sub, rg).is_some();
            if !exists {
                return Err(ArmError::not_found("ResourceGroupNotFound", format!("Resource group '{rg}' could not be found.")));
            }
        }
        let (record, created) = run_deployment(self.ctx, &inst.sub, rg.as_deref(), &inst.name, &nested_body, self.depth + 1)?;
        if record.pointer("/properties/provisioningState").and_then(Value::as_str) == Some("Failed") {
            let detail = record.pointer("/properties/error/details/0").cloned().unwrap_or(json!({}));
            return Err(ArmError::bad_request(
                detail["code"].as_str().unwrap_or("DeploymentFailed"),
                format!("Nested deployment '{}' failed: {}", inst.name, detail["message"].as_str().unwrap_or("")),
            ));
        }
        if let Some(list) = record.pointer("/properties/outputResources").and_then(Value::as_array) {
            for r in list {
                if let Some(id) = r["id"].as_str() {
                    if !self.output_resources.iter().any(|x| x.eq_ignore_ascii_case(id)) {
                        self.output_resources.push(id.to_string());
                    }
                }
            }
        }
        Ok((record["id"].as_str().unwrap_or("").to_string(), if created { "Created" } else { "OK" }))
    }

    fn complete_mode_cleanup(&mut self, rg: &str) -> Result<(), ArmError> {
        let mut keep: HashSet<String> = self.output_resources.iter().map(|s| s.to_ascii_lowercase()).collect();
        keep.extend(self.instances.iter().filter(|i| i.existing).map(|i| i.id.to_ascii_lowercase()));
        let prefix = format!("{}/", ArmState::rg_key(&self.sub, rg));
        let doomed: Vec<String> = {
            let st = state(self.ctx.engine);
            let s = st.lock();
            s.resources
                .iter()
                .filter(|(k, v)| {
                    k.starts_with(&prefix)
                        && !keep.contains(*k)
                        && !keep.iter().any(|kept| k.starts_with(&format!("{kept}/")))
                        && v["type"].as_str() != Some("Microsoft.Resources/deployments")
                })
                .map(|(k, _)| k.clone())
                .collect()
        };
        resources::delete_ids(self.ctx, doomed)
    }

    fn outputs(&mut self) -> Result<Value, ArmError> {
        let defs = self.template.get("outputs").and_then(Value::as_object).cloned().unwrap_or_default();
        let mut out = Map::new();
        for (k, def) in defs {
            if let Some(cond) = def.get("condition") {
                if self.eval(cond)? == json!(false) {
                    continue;
                }
            }
            let ty = def.get("type").cloned().unwrap_or(json!("String"));
            let value = if let Some(copy) = def.get("copy") {
                let n = self.eval(copy.get("count").unwrap_or(&json!(0)))?.as_i64().unwrap_or(0);
                let mut items = Vec::new();
                for i in 0..n {
                    self.copy_stack.push((k.clone(), i));
                    let r = self.eval(copy.get("input").unwrap_or(&Value::Null));
                    self.copy_stack.pop();
                    items.push(r?);
                }
                json!(items)
            } else {
                self.eval(def.get("value").unwrap_or(&Value::Null))?
            };
            out.insert(k, json!({ "type": ty, "value": value }));
        }
        Ok(Value::Object(out))
    }
}

fn rand_u64() -> u64 {
    let b = uuid::Uuid::new_v4();
    u64::from_le_bytes(b.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// The id a template resource gets.
fn instance_id(rtype: &str, name: &str, sub: &str, rg: Option<&str>, scope: Option<&str>) -> String {
    let lower = rtype.to_ascii_lowercase();
    if lower == "microsoft.resources/resourcegroups" {
        return format!("/subscriptions/{sub}/resourceGroups/{name}");
    }
    let mut parts = rtype.split('/');
    let ns = parts.next().unwrap_or("");
    let types: Vec<&str> = parts.collect();
    let names: Vec<&str> = name.split('/').collect();
    let base = match scope {
        Some(s) => s.trim_end_matches('/').to_string(),
        None => deployment_scope_prefix(sub, rg),
    };
    let mut id = format!("{base}/providers/{ns}");
    for (i, t) in types.iter().enumerate() {
        id.push_str(&format!("/{t}/{}", names.get(i).copied().unwrap_or("")));
    }
    id
}

impl Host for Deployment<'_, '_> {
    fn parameter(&mut self, name: &str) -> Result<Value, String> {
        if let Some(v) = self.params.get(&name.to_ascii_lowercase()) {
            return Ok(v.clone());
        }
        let defs = self.template.get("parameters").and_then(Value::as_object).cloned().unwrap_or_default();
        let (pname, def) = defs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(k, v)| (k.clone(), v.clone()))
            .ok_or_else(|| format!("The template parameter '{name}' is not found"))?;
        let provided = self.provided.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone());
        let value = match provided {
            Some(p) if p.get("reference").is_some() => {
                return Err(format!(
                    "The parameter '{pname}' is a Key Vault reference; the Azure emulator does not resolve Key Vault references in deployments yet"
                ))
            }
            Some(p) => p.get("value").cloned().unwrap_or(Value::Null),
            None => match def.get("defaultValue") {
                Some(d) => {
                    let d = d.clone();
                    let mut ev = Evaluator::new(self);
                    ev.eval_value(&d)?
                }
                None if def.get("nullable").and_then(Value::as_bool) == Some(true) => Value::Null,
                None => return Err(format!("The value for the template parameter '{pname}' at line '1' and column '1' is not provided")),
            },
        };
        if let Some(allowed) = def.get("allowedValues").and_then(Value::as_array) {
            if !value.is_null() && !allowed.iter().any(|a| a == &value || (a.as_str().is_some() && a.as_str().map(str::to_ascii_lowercase) == value.as_str().map(str::to_ascii_lowercase))) {
                return Err(format!(
                    "The provided value '{}' for the template parameter '{pname}' is not valid. The value must be one of the allowed values: {}",
                    template::to_str(&value),
                    allowed.iter().map(template::to_str).collect::<Vec<_>>().join(", ")
                ));
            }
        }
        if let Some(s) = value.as_str() {
            let n = s.chars().count() as u64;
            if def.get("minLength").and_then(Value::as_u64).is_some_and(|m| n < m) || def.get("maxLength").and_then(Value::as_u64).is_some_and(|m| n > m) {
                return Err(format!("The provided value for the template parameter '{pname}' does not meet its length constraints"));
            }
        }
        if let Some(i) = value.as_i64() {
            if def.get("minValue").and_then(Value::as_i64).is_some_and(|m| i < m) || def.get("maxValue").and_then(Value::as_i64).is_some_and(|m| i > m) {
                return Err(format!("The provided value '{i}' for the template parameter '{pname}' is outside its allowed range"));
            }
        }
        self.params.insert(name.to_ascii_lowercase(), value.clone());
        Ok(value)
    }

    fn variable(&mut self, name: &str) -> Result<Value, String> {
        let key = name.to_ascii_lowercase();
        if let Some(v) = self.vars.get(&key) {
            return Ok(v.clone());
        }
        if self.var_stack.contains(&key) {
            return Err(format!("The variable '{name}' refers to itself"));
        }
        let defs = self.template.get("variables").and_then(Value::as_object).cloned().unwrap_or_default();
        // `copy` variables: [{ name, count, input }].
        if let Some(copies) = defs.get("copy").and_then(Value::as_array) {
            if let Some(c) = copies.iter().find(|c| c.get("name").and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(name))) {
                let c = c.clone();
                self.var_stack.push(key.clone());
                let n = {
                    let mut ev = Evaluator::new(self);
                    ev.eval_value(c.get("count").unwrap_or(&json!(0)))?
                };
                let mut items = Vec::new();
                for i in 0..n.as_i64().unwrap_or(0) {
                    self.copy_stack.push((name.to_string(), i));
                    let input = c.get("input").cloned().unwrap_or(Value::Null);
                    let r = {
                        let mut ev = Evaluator::new(self);
                        ev.eval_value(&input)
                    };
                    self.copy_stack.pop();
                    items.push(r?);
                }
                self.var_stack.pop();
                let v = json!(items);
                self.vars.insert(key, v.clone());
                return Ok(v);
            }
        }
        let def = defs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
            .ok_or_else(|| format!("The template variable '{name}' is not found"))?;
        self.var_stack.push(key.clone());
        let r = {
            let mut ev = Evaluator::new(self);
            ev.eval_value(&def)
        };
        self.var_stack.pop();
        let v = r?;
        self.vars.insert(key, v.clone());
        Ok(v)
    }

    fn resource_group(&self) -> Value {
        match &self.rg {
            Some(rg) => {
                let st = state(self.ctx.engine);
                let s = st.lock();
                s.resource_group(&self.sub, rg).cloned().unwrap_or(json!({}))
            }
            None => json!({}),
        }
    }

    fn subscription(&self) -> Value {
        json!({
            "id": format!("/subscriptions/{}", self.sub),
            "subscriptionId": self.sub,
            "tenantId": emulator_server::EMULATOR_TENANT_ID,
            "displayName": "Azure Emulator",
        })
    }

    fn deployment(&self) -> Value {
        json!({
            "name": self.name,
            "properties": { "templateHash": template_hash(&self.template), "mode": self.mode },
            "location": "",
        })
    }

    fn reference(&mut self, name_or_id: &str, full: bool) -> Result<Value, String> {
        let id = if name_or_id.starts_with('/') {
            name_or_id.to_string()
        } else {
            let k = name_or_id.to_ascii_lowercase();
            let idx = self.lookup.get(&k).copied().ok_or_else(|| format!("The Resource '{name_or_id}' is not defined in the template"))?;
            self.instances[idx].id.clone()
        };
        let st = state(self.ctx.engine);
        let s = st.lock();
        let r = s.get_any(&id).cloned().ok_or_else(|| format!("The Resource '{id}' was not found"))?;
        drop(s);
        let mut r = r;
        let ty = r["type"].as_str().unwrap_or("").to_ascii_lowercase();
        for hook in hooks_for(self.ctx.engine, &ty) {
            hook.on_get(self.ctx, &ty, &mut r);
        }
        if full {
            let mut out = r.clone();
            if let Some(o) = out.as_object_mut() {
                o.insert("resourceId".into(), json!(id));
                if ty == "microsoft.resources/deployments" {
                    o.insert("outputs".into(), r.pointer("/properties/outputs").cloned().unwrap_or(json!({})));
                }
            }
            Ok(out)
        } else {
            Ok(r.get("properties").cloned().unwrap_or(json!({})))
        }
    }

    fn list_action(&mut self, id: &str, action: &str, body: &Value) -> Result<Value, String> {
        let id = if id.starts_with('/') {
            id.to_string()
        } else {
            let idx = self.lookup.get(&id.to_ascii_lowercase()).copied().ok_or_else(|| format!("The Resource '{id}' is not defined in the template"))?;
            self.instances[idx].id.clone()
        };
        let resource = state(self.ctx.engine).lock().get_any(&id).cloned().ok_or_else(|| format!("The Resource '{id}' was not found"))?;
        let ty = resource["type"].as_str().unwrap_or("").to_ascii_lowercase();
        for hook in hooks_for(self.ctx.engine, &ty) {
            if let Some(r) = hook.on_action(self.ctx, &ty, action, &resource, body) {
                return r.map_err(|e| format!("{}: {}", e.code, e.message));
            }
        }
        Err(format!("The action '{action}' on '{ty}' is not implemented by the Azure emulator"))
    }

    fn copy_index(&self, loop_name: Option<&str>) -> Result<i64, String> {
        match loop_name {
            Some(n) => self
                .copy_stack
                .iter()
                .rev()
                .find(|(l, _)| l.eq_ignore_ascii_case(n))
                .map(|(_, i)| *i)
                .ok_or_else(|| format!("The copy loop '{n}' is not in scope for copyIndex")),
            None => self.copy_stack.last().map(|(_, i)| *i).ok_or_else(|| "The template function 'copyIndex' is not expected at this location".into()),
        }
    }

    fn user_function(&mut self, name: &str, args: Vec<Value>) -> Result<Value, String> {
        let (ns, member) = name.split_once('.').ok_or("bad function name")?;
        let funcs = self.template.get("functions").and_then(Value::as_array).cloned().unwrap_or_default();
        let def = funcs
            .iter()
            .find(|f| f.get("namespace").and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(ns)))
            .and_then(|f| f.get("members"))
            .and_then(|m| m.as_object())
            .and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(member)).map(|(_, v)| v.clone()))
            .ok_or_else(|| format!("The template function '{name}' is not defined"))?;
        let params: Vec<String> = def
            .get("parameters")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|p| p.get("name").and_then(Value::as_str).map(str::to_string)).collect())
            .unwrap_or_default();
        // User functions see only their own parameters.
        let saved_params = std::mem::take(&mut self.params);
        let saved_provided = std::mem::take(&mut self.provided);
        let saved_template_params = self.template.get("parameters").cloned();
        let mut defs = Map::new();
        for (p, v) in params.iter().zip(args) {
            self.params.insert(p.to_ascii_lowercase(), v);
            defs.insert(p.clone(), json!({}));
        }
        self.template["parameters"] = Value::Object(defs);
        let output = def.pointer("/output/value").cloned().unwrap_or(Value::Null);
        let r = {
            let mut ev = Evaluator::new(self);
            ev.eval_value(&output)
        };
        self.params = saved_params;
        self.provided = saved_provided;
        match saved_template_params {
            Some(p) => self.template["parameters"] = p,
            None => {
                if let Some(o) = self.template.as_object_mut() {
                    o.remove("parameters");
                }
            }
        }
        r
    }

    fn current_scope(&self) -> (String, Option<String>) {
        (self.sub.clone(), self.rg.clone())
    }
}

/// A resource as `exportTemplate` writes it.
pub fn export_resource(v: &Value) -> Value {
    let ty = v["type"].as_str().unwrap_or("");
    let id = v["id"].as_str().unwrap_or("");
    let after = id.rsplit_once("/providers/").map(|(_, a)| a).unwrap_or("");
    let names: Vec<&str> = after.split('/').skip(1).step_by(2).collect();
    let api = crate::catalog::lookup(&ty.to_ascii_lowercase()).and_then(|e| e.latest_stable()).unwrap_or("2023-01-01");
    let mut out = json!({ "type": ty, "apiVersion": api, "name": names.join("/") });
    for k in ["location", "tags", "sku", "kind", "identity", "zones", "plan"] {
        if let Some(x) = v.get(k) {
            out[k] = x.clone();
        }
    }
    if let Some(mut p) = v.get("properties").cloned() {
        if let Some(o) = p.as_object_mut() {
            o.remove("provisioningState");
        }
        out["properties"] = p;
    }
    out
}
