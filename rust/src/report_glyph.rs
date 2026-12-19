// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
use crate::registry::GuardedRegistry;
use crate::report::{build_model, write_report};
use crate::schema::{FindingSet, HostSet, RecordType};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub fn register(reg: &mut GuardedRegistry) -> Result<(), crate::error::RegistryGuardError> {
    let mut inputs = HashMap::new();
    inputs.insert("hosts".into(), RecordType::HostSet);
    inputs.insert("findings".into(), RecordType::FindingSet);
    let mut outputs = HashMap::new();
    outputs.insert("report".into(), RecordType::ReportBundle);
    let mut params = HashSet::new();
    params.insert("title".into());
    params.insert("stem".into());
    reg.glyph(
        "VULN",
        "kreport",
        inputs,
        outputs,
        "report",
        params,
        None,
        None,
        Arc::new(|env, params, inputs| {
            let hosts: HostSet =
                serde_json::from_value(inputs["hosts"].clone()).map_err(|e| e.to_string())?;
            let fs: FindingSet =
                serde_json::from_value(inputs["findings"].clone()).map_err(|e| e.to_string())?;
            let mut run_ids: Vec<String> = hosts.run_ids.clone();
            run_ids.extend(fs.run_ids.clone());
            let runs = env
                .store
                .as_ref()
                .map(|s| s.runs(&run_ids).unwrap_or_default())
                .unwrap_or_default();
            let evidence = env
                .store
                .as_ref()
                .map(|s| s.evidence_for_runs(&run_ids).unwrap_or_default())
                .unwrap_or_default();
            let now = env.now.as_ref().map(|f| f()).unwrap_or_else(Utc::now);
            let title = params
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Cantata VulnLab assessment");
            let stem = params
                .get("stem")
                .and_then(|v| v.as_str())
                .unwrap_or("report");
            let model = build_model(
                &hosts,
                &fs,
                &env.guard.roe,
                &runs,
                &evidence,
                Some(&env.guard.audit),
                now,
                title,
            );
            let bundle = write_report(&model, &env.out_dir, stem)?;
            let _ = env.guard.audit.append(
                "report.written",
                serde_json::json!({
                    "json_sha256": bundle.sha256_json,
                    "html_sha256": bundle.sha256_html,
                    "findings": fs.findings.len(),
                }),
                Some(&env.guard.operator),
            );
            let mut m = HashMap::new();
            m.insert("report".into(), serde_json::to_value(bundle).unwrap());
            Ok(m)
        }),
    )
}
