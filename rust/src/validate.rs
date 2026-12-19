// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Pre-run policy validator + workspace builder. Defence in depth; scope is re-checked at execution.
use crate::engine::VulnWorkspace;
use crate::error::PolicyViolation;
use crate::redact::scrub;
use crate::registry::{audit_registry, GuardedRegistry, Operator, SENSITIVE_PARAM_KEYS};
use crate::runtime::{run_env, RunEnv};
use crate::scope::check_target;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

fn secret_value_re() -> Regex {
    Regex::new(r"(?i)(apikey|api_key|password|passwd|token|secret)\s*[=:]").unwrap()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSpec {
    pub id: String,
    pub glyph: String,
    #[serde(default)]
    pub params: HashMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSpec {
    pub nodes: Vec<NodeSpec>,
    #[serde(default)]
    pub connections: Vec<(String, String)>,
}

impl WorkflowSpec {
    pub fn sha256(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or(Value::Null);
        // Python: json.dumps(self.model_dump(), sort_keys=True)  -- default separators WITH spaces
        hex::encode(Sha256::digest(python_dumps_sorted(&v).as_bytes()))
    }
}

fn python_dumps_sorted(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}: {}",
                        serde_json::to_string(k).unwrap(),
                        python_dumps_sorted(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(python_dumps_sorted).collect();
            format!("[{}]", parts.join(", "))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

fn targets_of(params: &HashMap<String, Value>) -> Vec<String> {
    match params.get("targets") {
        None => Vec::new(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().unwrap_or("<invalid>").to_string())
            .collect(),
        Some(_) => vec!["<invalid>".into()],
    }
}

fn node_id_ok(id: &str) -> bool {
    let re = Regex::new(r"^[A-Za-z0-9_\-]{1,40}$").unwrap();
    re.is_match(id)
}

pub fn validate(spec: &WorkflowSpec, reg: &GuardedRegistry, env: &RunEnv) -> Vec<String> {
    let mut issues = audit_registry(reg);
    let guard = &env.guard;
    let mut ops: HashMap<String, crate::registry::GlyphSpec> = HashMap::new();
    let ids: Vec<String> = spec.nodes.iter().map(|n| n.id.clone()).collect();
    if ids.len() != ids.iter().collect::<HashSet<_>>().len() {
        issues.push("duplicate node ids".into());
    }
    for n in &spec.nodes {
        if !node_id_ok(&n.id) {
            issues.push(format!("{}: invalid node id", n.id));
        }
        if !n.glyph.contains(':') {
            issues.push(format!("{}: glyph must be TOOLBOX:name", n.id));
            continue;
        }
        let (tb, name) = n.glyph.split_once(':').unwrap();
        match reg.resolve(tb, name) {
            Ok(Some(Operator::Guarded(op))) => {
                ops.insert(n.id.clone(), op.spec.clone());
                let s = &op.spec;
                for (k, v) in &n.params {
                    if !s.params.contains(k) {
                        issues.push(format!("{}: unknown param {k:?}", n.id));
                    }
                    let vs = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if SENSITIVE_PARAM_KEYS
                        .iter()
                        .any(|p| k.eq_ignore_ascii_case(p))
                        || secret_value_re().is_match(&vs)
                        || scrub(&vs) != vs
                    {
                        issues.push(format!(
                            "{}: param {k:?} looks like a secret; secrets are never stored in workspaces",
                            n.id
                        ));
                    }
                }
                for t in targets_of(&n.params) {
                    if let Err(exc) =
                        check_target(&guard.roe, &guard.config.policy, &t, Some((guard.now)()))
                    {
                        issues.push(format!("{}: target {t:?} out of scope: {exc}", n.id));
                    }
                }
                if let Some(tool) = &s.tool {
                    let profile = s.profile.clone().or_else(|| {
                        n.params
                            .get("profile")
                            .and_then(|v| v.as_str().map(|s| s.to_string()))
                    });
                    if !guard.roe.tool_allowed(tool, profile.as_deref()) {
                        issues.push(format!(
                            "{}: tool {tool} (profile {}) not permitted by ROE",
                            n.id,
                            n.params
                                .get("profile")
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "None".into())
                        ));
                    }
                }
            }
            _ => {
                issues.push(format!("{}: unknown or unguarded glyph {}", n.id, n.glyph));
            }
        }
    }

    let mut wired: HashSet<String> = HashSet::new();
    let mut edges: HashMap<String, HashSet<String>> =
        ids.iter().map(|i| (i.clone(), HashSet::new())).collect();
    for (o, i) in &spec.connections {
        let Some((on, op_)) = o.split_once('.') else {
            issues.push(format!("bad connection {o}->{i}"));
            continue;
        };
        let Some((inn, ip)) = i.split_once('.') else {
            issues.push(format!("bad connection {o}->{i}"));
            continue;
        };
        if !ops.contains_key(on) || !ops.contains_key(inn) {
            issues.push(format!("connection {o}->{i}: unknown node"));
            continue;
        }
        let so = &ops[on];
        let si = &ops[inn];
        if !so.outputs.contains_key(op_) || !si.inputs.contains_key(ip) {
            issues.push(format!("connection {o}->{i}: unknown port"));
            continue;
        }
        if !so.outputs[op_].is_subclass_of(si.inputs[ip]) {
            issues.push(format!("connection {o}->{i}: type mismatch"));
        }
        if wired.contains(i) {
            issues.push(format!("input {i} connected twice"));
        }
        wired.insert(i.clone());
        edges.get_mut(on).unwrap().insert(inn.to_string());
    }
    for (nid, op) in &ops {
        for port in op.inputs.keys() {
            if !wired.contains(&format!("{nid}.{port}")) {
                issues.push(format!("{nid}: required input {port:?} not connected"));
            }
        }
        if op.kind == "exploit" && !op.inputs.contains_key("approval") {
            issues.push(format!(
                "{nid}: exploit glyph must declare an 'approval' input"
            ));
        }
    }

    fn dfs(
        u: &str,
        edges: &HashMap<String, HashSet<String>>,
        state: &mut HashMap<String, i32>,
    ) -> bool {
        state.insert(u.to_string(), 1);
        if let Some(vs) = edges.get(u) {
            for v in vs {
                let st = state.get(v).copied();
                if st == Some(1) || (st.is_none() && dfs(v, edges, state)) {
                    return true;
                }
            }
        }
        state.insert(u.to_string(), 2);
        false
    }
    let mut state = HashMap::new();
    if ids
        .iter()
        .any(|u| !state.contains_key(u) && dfs(u, &edges, &mut state))
    {
        issues.push("workflow contains a cycle".into());
    }
    issues
}

pub fn build_workspace(
    spec: &WorkflowSpec,
    reg: &GuardedRegistry,
    env: &RunEnv,
    max_concurrency: usize,
) -> Result<VulnWorkspace, PolicyViolation> {
    let issues = validate(spec, reg, env);
    if !issues.is_empty() {
        let _ = env.guard.audit.append(
            "workspace.refused",
            json!({"issues": issues, "spec_sha256": spec.sha256()}),
            Some(&env.guard.operator),
        );
        return Err(PolicyViolation(issues));
    }
    let mut ws = VulnWorkspace::new(max_concurrency);
    ws.spec_sha256 = spec.sha256();
    for n in &spec.nodes {
        let (tb, name) = n.glyph.split_once(':').unwrap();
        let op = match reg.resolve(tb, name).unwrap() {
            Some(Operator::Guarded(op)) => op.clone(),
            _ => unreachable!(),
        };
        let params = n.params.clone();
        let inputs = op.spec.inputs.clone();
        let outputs = op.spec.outputs.clone();
        let func = Box::new(move |vals: &HashMap<String, Value>| op.call(&params, vals));
        ws.nodes.insert(
            n.id.clone(),
            crate::engine::GlyphNode {
                id: n.id.clone(),
                inputs,
                outputs,
                values_in: HashMap::new(),
                values_out: HashMap::new(),
                func,
            },
        );
    }
    for (o, i) in &spec.connections {
        let (on, op_) = o.split_once('.').unwrap();
        let (inn, ip) = i.split_once('.').unwrap();
        ws.connect(on, op_, inn, ip)
            .map_err(PolicyViolation::from_msg)?;
    }
    Ok(ws)
}

impl PolicyViolation {
    fn from_msg(s: String) -> Self {
        PolicyViolation(vec![s])
    }
}

pub fn run_workflow(
    spec: &WorkflowSpec,
    reg: &GuardedRegistry,
    env: &RunEnv,
) -> Result<VulnWorkspace, PolicyViolation> {
    let mut ws = build_workspace(spec, reg, env, 2)?;
    let _ = env.guard.audit.append(
        "workspace.run",
        json!({
            "spec_sha256": ws.spec_sha256,
            "roe_sha256": env.guard.roe.sha256,
            "scope_id": env.guard.roe.scope_id,
        }),
        Some(&env.guard.operator),
    );
    let _guard = run_env(env.clone());
    let ok = ws.run();
    let _ = env.guard.audit.append(
        "workspace.end",
        json!({
            "spec_sha256": ws.spec_sha256,
            "ok": ok,
            "error": ws.error.as_ref().map(|_| "Error"),
        }),
        Some(&env.guard.operator),
    );
    Ok(ws)
}
