// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Four advisory product features. All read stored lab data; none start a scan.
use crate::ai::client::complete_advisory;
use crate::ai::config::{AiConfig, AiError};
use crate::ai::view::{findings_grouped, sorted_by_priority, LabView};
use crate::r#use::AUTHORIZED_USE;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct FeatureOutput {
    pub feature: String,
    pub advisory: bool,
    pub draft: bool,
    pub text: String,
    pub data: Value,
}

impl FeatureOutput {
    pub fn to_json(&self) -> Value {
        json!({
            "feature": self.feature,
            "advisory": self.advisory,
            "draft": self.draft,
            "human_review_required": true,
            "text": self.text,
            "data": self.data,
            "authorized_use": AUTHORIZED_USE,
        })
    }
}

pub fn summarize_findings(cfg: &AiConfig, view: &LabView) -> Result<FeatureOutput, AiError> {
    cfg.require_enabled()?;
    let set = view.findings(None)?;
    let ranked = sorted_by_priority(&set.findings);
    let grouped = findings_grouped(&ranked);
    let mut lines = vec![
        "Findings summary (advisory, stored lab data only).".to_string(),
        format!("Count: {}", ranked.len()),
    ];
    for f in ranked.iter().take(20) {
        let cve = if f.cve.is_empty() {
            "-".into()
        } else {
            f.cve.join(",")
        };
        let cpe = if f.matched_cpe.is_empty() {
            "-"
        } else {
            f.matched_cpe.as_str()
        };
        lines.push(format!(
            "- [{}] {} host={} port={:?} cve={} cpe={} confidence={:.2}",
            f.severity, f.title, f.host, f.port, cve, cpe, f.confidence
        ));
    }
    let local = lines.join("\n");
    let text = complete_advisory(
        cfg,
        &format!(
            "Summarize and prioritize these stored lab findings with CVE/CPE context:\n{local}"
        ),
    )?;
    Ok(FeatureOutput {
        feature: "findings_summary".into(),
        advisory: true,
        draft: false,
        text,
        data: json!({"count": ranked.len(), "grouped": grouped}),
    })
}

pub fn explain_refusal(
    cfg: &AiConfig,
    view: &LabView,
    reason: &str,
) -> Result<FeatureOutput, AiError> {
    cfg.require_enabled()?;
    let rail = classify_rail(reason);
    let decisions = view.policy_decisions().unwrap_or_default();
    let local = format!(
        "Refusal explainer (advisory). Recorded reason: {reason}\n\
Rail: {rail}\n\
The fail-closed control stays in force. This explanation does not weaken network policy, \
ROE, or the signed exploit gate, and it does not authorize a retry that bypasses those rails.\n\
Recent policy/ROE/gate decisions in the audit log: {}",
        decisions.len()
    );
    let text = complete_advisory(cfg, &local)?;
    Ok(FeatureOutput {
        feature: "refusal_explainer".into(),
        advisory: true,
        draft: false,
        text,
        data: json!({
            "reason": reason,
            "rail": rail,
            "rails_unchanged": true,
            "decision_count": decisions.len(),
        }),
    })
}

pub fn narrate_audit(cfg: &AiConfig, view: &LabView) -> Result<FeatureOutput, AiError> {
    cfg.require_enabled()?;
    let verify = view.audit_verify()?;
    let entries = view.audit_entries()?;
    let mut counts = serde_json::Map::new();
    for e in &entries {
        let event = e
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let n = counts.get(&event).and_then(|v| v.as_i64()).unwrap_or(0) + 1;
        counts.insert(event, json!(n));
    }
    let local = format!(
        "Audit-log narration (read-only). Hash-chain verification: {verify}. \
Entries: {}. Event counts: {}. This narration does not rewrite or append to the log.",
        entries.len(),
        Value::Object(counts.clone())
    );
    let text = complete_advisory(cfg, &local)?;
    Ok(FeatureOutput {
        feature: "audit_narration".into(),
        advisory: true,
        draft: false,
        text,
        data: json!({
            "verify": verify,
            "entries": entries.len(),
            "events": counts,
        }),
    })
}

pub fn draft_report_narrative(cfg: &AiConfig, view: &LabView) -> Result<FeatureOutput, AiError> {
    cfg.require_enabled()?;
    let set = view.findings(None)?;
    let ranked = sorted_by_priority(&set.findings);
    let reports = view.reports_list()?;
    let mut body = vec![
        "DRAFT FOR HUMAN REVIEW — not an approved report.".to_string(),
        AUTHORIZED_USE.to_string(),
        format!("Stored findings: {}", ranked.len()),
        format!("Stored reports: {}", reports.len()),
    ];
    for f in ranked.iter().take(15) {
        body.push(format!(
            "* {} ({}) on {} CVE={:?} CPE={}",
            f.title, f.severity, f.host, f.cve, f.matched_cpe
        ));
    }
    body.push("A reviewer must approve this text before it is treated as a report.".into());
    let local = body.join("\n");
    let text = complete_advisory(
        cfg,
        &format!("Draft a report narrative for human review from:\n{local}"),
    )?;
    Ok(FeatureOutput {
        feature: "draft_report".into(),
        advisory: true,
        draft: true,
        text,
        data: json!({
            "draft": true,
            "reviewer_approves_text": true,
            "finding_count": ranked.len(),
            "reports": reports,
        }),
    })
}

fn classify_rail(reason: &str) -> &'static str {
    let r = reason.to_ascii_lowercase();
    if r.contains("gate") || r.contains("token") || r.contains("signature") || r.contains("nonce") {
        "signed_exploit_gate"
    } else if r.contains("roe") || r.contains("scope") || r.contains("rules of engagement") {
        "signed_roe"
    } else if r.contains("policy")
        || r.contains("public")
        || r.contains("hostname")
        || r.contains("dns")
        || r.contains("allow")
        || r.contains("network")
    {
        "network_policy"
    } else {
        "fail_closed_control"
    }
}
