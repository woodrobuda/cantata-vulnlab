// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Structural guard + plugin discovery. NET/VULN glyphs exist only as GuardedOperator.
use crate::error::{GuardDenied, NoRunEnv, RegistryGuardError};
use crate::redact::scrub;
use crate::runtime::current_env;
use crate::schema::RecordType;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const GUARDED_TOOLBOXES: &[&str] = &["NET", "VULN"];
pub const SENSITIVE_PARAM_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "private_key",
    "signature",
    "approval",
];

#[derive(Clone)]
pub struct GlyphSpec {
    pub toolbox: String,
    pub oname: String,
    pub inputs: HashMap<String, RecordType>,
    pub outputs: HashMap<String, RecordType>,
    pub kind: String,
    pub params: HashSet<String>,
    pub tool: Option<String>,
    pub profile: Option<String>,
}

impl GlyphSpec {
    pub fn full(&self) -> String {
        format!("{}:{}", self.toolbox, self.oname)
    }
}

pub type GlyphFn = std::sync::Arc<
    dyn Fn(
            &crate::runtime::RunEnv,
            &HashMap<String, Value>,
            &HashMap<String, Value>,
        ) -> Result<HashMap<String, Value>, String>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct GuardedOperator {
    pub spec: GlyphSpec,
    inner: GlyphFn,
    minted: bool,
}

impl GuardedOperator {
    pub fn try_new(_spec: GlyphSpec, _inner: GlyphFn) -> Result<Self, RegistryGuardError> {
        Err(RegistryGuardError::new(
            "GuardedOperator can only be created via glyph(...)",
        ))
    }

    fn mint(spec: GlyphSpec, inner: GlyphFn) -> Self {
        Self {
            spec,
            inner,
            minted: true,
        }
    }

    pub fn call(
        &self,
        params: &HashMap<String, Value>,
        inputs: &HashMap<String, Value>,
    ) -> Result<HashMap<String, Value>, String> {
        if !self.minted {
            return Err("GuardedOperator can only be created via glyph(...)".into());
        }
        let env = current_env().map_err(|e: NoRunEnv| e.0)?;
        let audit = &env.guard.audit;
        let actor = env.guard.operator.clone();
        let mut scrubbed = serde_json::Map::new();
        for (k, v) in params {
            let s: String = scrub(&v.to_string()).chars().take(200).collect();
            scrubbed.insert(k.clone(), Value::String(s));
        }
        let _ = audit.append(
            "glyph.start",
            serde_json::json!({
                "glyph": self.spec.full(),
                "kind": self.spec.kind,
                "params": scrubbed,
                "scope_id": env.guard.roe.scope_id,
            }),
            Some(&actor),
        );
        if (self.spec.kind == "net" || self.spec.kind == "exploit")
            && !env.guard.roe.in_window((env.guard.now)())
        {
            let _ = audit.append(
                "glyph.deny",
                serde_json::json!({"glyph": self.spec.full(), "reason": "outside ROE window"}),
                Some(&actor),
            );
            return Err(GuardDenied::new("outside ROE time window").0);
        }
        if self.spec.kind == "exploit" && !inputs.contains_key("approval") {
            let _ = audit.append(
                "glyph.deny",
                serde_json::json!({"glyph": self.spec.full(), "reason": "no approval input"}),
                Some(&actor),
            );
            return Err(GuardDenied::new("exploit glyph requires an approval input").0);
        }
        match (self.inner)(&env, params, inputs) {
            Ok(out) => {
                let mut keys: Vec<String> = out.keys().cloned().collect();
                keys.sort();
                let _ = audit.append(
                    "glyph.end",
                    serde_json::json!({"glyph": self.spec.full(), "outputs": keys}),
                    Some(&actor),
                );
                Ok(out)
            }
            Err(exc) => {
                let _ = audit.append(
                    "glyph.error",
                    serde_json::json!({"glyph": self.spec.full(), "error": "Error"}),
                    Some(&actor),
                );
                Err(exc)
            }
        }
    }
}

#[derive(Clone)]
pub enum Operator {
    Native {
        #[allow(dead_code)]
        name: String,
    },
    Guarded(Box<GuardedOperator>),
    /// Injected unguarded callable used only to prove audit_registry detection.
    Unguarded,
}

pub struct GuardedRegistry {
    ops: HashMap<(String, String), Operator>,
    guarded_names: HashSet<String>,
}

impl Default for GuardedRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardedRegistry {
    pub fn new() -> Self {
        Self {
            ops: HashMap::new(),
            guarded_names: HashSet::new(),
        }
    }

    pub fn register_native(&mut self, tb: &str, oname: &str) -> Result<(), RegistryGuardError> {
        let tb_u = tb.to_uppercase();
        let name = oname.to_lowercase();
        if GUARDED_TOOLBOXES.iter().any(|t| *t == tb_u) || self.guarded_names.contains(&name) {
            return Err(RegistryGuardError::new(format!(
                "{tb}:{oname} is a guarded glyph: register it with @glyph(...) only"
            )));
        }
        self.ops
            .insert((tb_u, name.clone()), Operator::Native { name });
        Ok(())
    }

    pub fn resolve(&self, tb: &str, oname: &str) -> Result<Option<&Operator>, RegistryGuardError> {
        let tb_u = tb.to_uppercase();
        let name = oname.to_lowercase();
        if GUARDED_TOOLBOXES.iter().any(|t| *t == tb_u) || self.guarded_names.contains(&name) {
            let op = self.ops.get(&(tb_u, name.clone()));
            if let Some(op) = op {
                if !matches!(op, Operator::Guarded(_)) {
                    return Err(RegistryGuardError::new(format!(
                        "{tb}:{oname} resolves to an unguarded operator"
                    )));
                }
            }
            return Ok(op);
        }
        if let Some(op) = self.ops.get(&(tb_u.clone(), name.clone())) {
            return Ok(Some(op));
        }
        Ok(self.ops.get(&("*".into(), name)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn glyph(
        &mut self,
        toolbox: &str,
        oname: &str,
        inputs: HashMap<String, RecordType>,
        outputs: HashMap<String, RecordType>,
        kind: &str,
        params: HashSet<String>,
        tool: Option<String>,
        profile: Option<String>,
        func: GlyphFn,
    ) -> Result<(), RegistryGuardError> {
        if !GUARDED_TOOLBOXES
            .iter()
            .any(|t| *t == toolbox.to_uppercase())
        {
            return Err(RegistryGuardError::new(
                "glyph(...) is for NET/VULN toolboxes",
            ));
        }
        if !["net", "compute", "report", "exploit"].contains(&kind) {
            return Err(RegistryGuardError::new("bad glyph kind"));
        }
        let spec = GlyphSpec {
            toolbox: toolbox.to_uppercase(),
            oname: oname.to_lowercase(),
            inputs,
            outputs,
            kind: kind.into(),
            params,
            tool,
            profile,
        };
        let op = GuardedOperator::mint(spec, func);
        let tb = toolbox.to_uppercase();
        let name = oname.to_lowercase();
        self.ops
            .insert((tb, name.clone()), Operator::Guarded(Box::new(op)));
        self.guarded_names.insert(name);
        Ok(())
    }

    /// Deliberate private-dict injection used by tests to prove introspection.
    pub fn inject_unguarded(&mut self, tb: &str, name: &str) {
        self.ops.insert(
            (tb.to_uppercase(), name.to_lowercase()),
            Operator::Unguarded,
        );
    }

    pub fn ops(&self) -> &HashMap<(String, String), Operator> {
        &self.ops
    }

    pub fn guarded_names(&self) -> &HashSet<String> {
        &self.guarded_names
    }
}

pub fn audit_registry(reg: &GuardedRegistry) -> Vec<String> {
    let mut bad = Vec::new();
    for ((tb, name), op) in reg.ops() {
        if (GUARDED_TOOLBOXES.iter().any(|t| t == tb) || reg.guarded_names().contains(name))
            && !matches!(op, Operator::Guarded(_))
        {
            bad.push(format!("{tb}:{name} is not a GuardedOperator"));
        }
        if tb == "*" && reg.guarded_names().contains(name) {
            bad.push(format!("wildcard shadow for guarded glyph {name}"));
        }
    }
    bad
}

pub type PluginLoad =
    std::sync::Arc<dyn Fn(&mut GuardedRegistry) -> Result<(), RegistryGuardError> + Send + Sync>;

#[derive(Clone)]
pub struct Plugin {
    pub name: String,
    pub dist: String,
    pub load: PluginLoad,
}

pub fn discover_toolboxes(
    reg: &mut GuardedRegistry,
    entry_points: &[Plugin],
    allowed_dists: &[&str],
) -> Result<Vec<String>, RegistryGuardError> {
    let allowed: HashSet<String> = allowed_dists.iter().map(|a| a.to_lowercase()).collect();
    let mut loaded = Vec::new();
    for ep in entry_points {
        if !allowed.contains(&ep.dist.to_lowercase()) {
            continue;
        }
        (ep.load)(reg)?;
        loaded.push(ep.name.clone());
    }
    Ok(loaded)
}
