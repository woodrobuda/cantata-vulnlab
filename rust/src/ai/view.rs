// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Read-only view of stored lab findings, reports, correlations, policy decisions, and audit entries.
use crate::ai::config::{AiConfig, AiError};
use crate::audit::{verify_file, AuditLog};
use crate::netpolicy::NetworkPolicy;
use crate::schema::{Finding, FindingSet, SEVERITY_ORDER};
use crate::scope::builtin_lab_roe;
use crate::store::Store;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub struct LabView {
    pub store_path: PathBuf,
    pub reports_dir: PathBuf,
    pub audit_path: PathBuf,
}

impl LabView {
    pub fn from_config(cfg: &AiConfig) -> Self {
        Self {
            store_path: cfg.store_path.clone(),
            reports_dir: cfg.reports_dir.clone(),
            audit_path: cfg.audit_path.clone(),
        }
    }

    pub fn findings(&self, severity: Option<&str>) -> Result<FindingSet, AiError> {
        if !self.store_path.exists() {
            return Ok(FindingSet::default());
        }
        let store = Store::new(&self.store_path).map_err(|e| AiError::new(e.to_string()))?;
        store
            .findings(severity)
            .map_err(|e| AiError::new(e.to_string()))
    }

    pub fn finding(&self, id: &str) -> Result<Option<Finding>, AiError> {
        let set = self.findings(None)?;
        Ok(set.findings.into_iter().find(|f| f.id == id))
    }

    pub fn correlations(&self) -> Result<Vec<Value>, AiError> {
        let set = self.findings(None)?;
        Ok(set
            .findings
            .into_iter()
            .filter(|f| !f.cve.is_empty() || !f.matched_cpe.is_empty())
            .map(|f| {
                json!({
                    "id": f.id,
                    "host": f.host,
                    "port": f.port,
                    "cve": f.cve,
                    "matched_cpe": f.matched_cpe,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "cvss": f.cvss.base,
                    "source": f.source,
                })
            })
            .collect())
    }

    pub fn reports_list(&self) -> Result<Vec<Value>, AiError> {
        if !self.reports_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let entries = fs::read_dir(&self.reports_dir).map_err(|e| AiError::new(e.to_string()))?;
        for ent in entries {
            let ent = ent.map_err(|e| AiError::new(e.to_string()))?;
            let path = ent.path();
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if name.ends_with(".json") || name.ends_with(".html") {
                out.push(json!({
                    "name": name,
                    "path": path.to_string_lossy(),
                    "kind": if name.ends_with(".html") { "html" } else { "json" },
                }));
            }
        }
        out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(out)
    }

    pub fn report_read(&self, name: &str) -> Result<Value, AiError> {
        if name.contains("..") || name.contains('/') || name.contains('\\') {
            return Err(AiError::new("report name refused"));
        }
        let path = self.reports_dir.join(name);
        if !path.exists() {
            return Err(AiError::new(format!("report {name} not found")));
        }
        let text = fs::read_to_string(&path).map_err(|e| AiError::new(e.to_string()))?;
        if name.ends_with(".json") {
            let v: Value = serde_json::from_str(&text).map_err(|e| AiError::new(e.to_string()))?;
            Ok(json!({"name": name, "kind": "json", "body": v}))
        } else {
            Ok(json!({"name": name, "kind": "html", "body": text}))
        }
    }

    pub fn audit_entries(&self) -> Result<Vec<Value>, AiError> {
        if !self.audit_path.exists() {
            return Ok(Vec::new());
        }
        let log = AuditLog::new(&self.audit_path, "ai-readonly")
            .map_err(|e| AiError::new(e.to_string()))?;
        log.entries().map_err(|e| AiError::new(e.to_string()))
    }

    pub fn audit_verify(&self) -> Result<Value, AiError> {
        if !self.audit_path.exists() {
            return Ok(json!({"ok": true, "entries": 0, "note": "no audit log"}));
        }
        match verify_file(&self.audit_path, None) {
            Ok(n) => Ok(json!({"ok": true, "entries": n})),
            Err(e) => Ok(json!({"ok": false, "error": e.to_string()})),
        }
    }

    pub fn policy_decisions(&self) -> Result<Vec<Value>, AiError> {
        let entries = self.audit_entries()?;
        Ok(entries
            .into_iter()
            .filter(|e| {
                let event = e.get("event").and_then(|v| v.as_str()).unwrap_or("");
                let blob = e.to_string().to_ascii_lowercase();
                event.contains("deny")
                    || event.contains("refus")
                    || event.contains("policy")
                    || event.contains("roe")
                    || event.contains("gate")
                    || blob.contains("refused")
                    || blob.contains("denied")
            })
            .collect())
    }

    pub fn roe_summary(&self) -> Value {
        let roe = builtin_lab_roe();
        let policy = NetworkPolicy::default();
        json!({
            "scope_id": roe.scope_id,
            "signed": roe.signed,
            "networks": roe.networks.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            "hostnames": roe.hostnames,
            "authorization_ref": roe.authorization_ref,
            "sha256": roe.sha256,
            "default_policy_allows_loopback": policy.allows("127.0.0.1"),
            "default_policy_allows_public": policy.allows("8.8.8.8"),
            "note": "Built-in ROE is loopback-only. A signed ROE is still capped by box network policy.",
        })
    }
}

pub fn findings_grouped(findings: &[Finding]) -> Value {
    let mut groups = serde_json::Map::new();
    for sev in SEVERITY_ORDER {
        let items: Vec<Value> = findings
            .iter()
            .filter(|f| f.severity == *sev)
            .map(finding_brief)
            .collect();
        if !items.is_empty() {
            groups.insert((*sev).to_string(), Value::Array(items));
        }
    }
    Value::Object(groups)
}

pub fn finding_brief(f: &Finding) -> Value {
    json!({
        "id": f.id,
        "host": f.host,
        "port": f.port,
        "title": f.title,
        "severity": f.severity,
        "cve": f.cve,
        "matched_cpe": f.matched_cpe,
        "cvss": f.cvss.base,
        "confidence": f.confidence,
        "kev": f.kev,
        "epss": f.epss,
    })
}

pub fn priority_score(f: &Finding) -> i64 {
    let mut score = match f.severity.as_str() {
        "critical" => 500,
        "high" => 400,
        "medium" => 300,
        "low" => 200,
        _ => 100,
    };
    if f.kev {
        score += 80;
    }
    score += (f.cvss.base * 10.0) as i64;
    score += (f.confidence * 20.0) as i64;
    score
}

pub fn sorted_by_priority(findings: &[Finding]) -> Vec<Finding> {
    let mut out = findings.to_vec();
    out.sort_by(|a, b| {
        priority_score(b)
            .cmp(&priority_score(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

#[allow(dead_code)]
fn _path_ok(p: &Path) -> bool {
    p.exists()
}
