// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Step 3: optional advisory AI is off by default, read-only, and offline in tests.
#![cfg(feature = "ai")]

use cantata_vulnlab::ai::ai_notice;
use cantata_vulnlab::ai::client::{outbound_attempts, reset_network_counters};
use cantata_vulnlab::ai::config::{require_loopback_bind, require_loopback_endpoint, AiConfig};
use cantata_vulnlab::ai::features::{
    draft_report_narrative, explain_refusal, narrate_audit, summarize_findings,
};
use cantata_vulnlab::ai::mcp::{call_tool, handle_mcp_request, list_read_tools};
use cantata_vulnlab::ai::safety::{assert_read_only_boundary, static_scan_ai_sources};
use cantata_vulnlab::ai::view::LabView;
use cantata_vulnlab::ai::web::{chat_html, handle_http};
use cantata_vulnlab::audit::AuditLog;
use cantata_vulnlab::cli;
use cantata_vulnlab::schema::{Finding, FindingSet};
use cantata_vulnlab::store::Store;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn enabled_mock(dir: &std::path::Path) -> AiConfig {
    let mut map = HashMap::new();
    map.insert("REPO_AI_ENABLED".into(), "1".into());
    map.insert("REPO_AI_MOCK".into(), "1".into());
    map.insert(
        "REPO_AI_STORE".into(),
        dir.join("findings.db").to_string_lossy().into(),
    );
    map.insert(
        "REPO_AI_REPORTS".into(),
        dir.join("reports").to_string_lossy().into(),
    );
    map.insert(
        "REPO_AI_AUDIT".into(),
        dir.join("audit.jsonl").to_string_lossy().into(),
    );
    AiConfig::from_map(&map)
}

fn seed(dir: &std::path::Path) {
    let store = Store::new(dir.join("findings.db")).unwrap();
    let mut high = Finding::new("f-high", "127.0.0.1", "lab widget overflow");
    high.severity = "high".into();
    high.cve = vec!["CVE-2099-0001".into()];
    high.matched_cpe = "cpe:2.3:a:lab:widget:1.0:*:*:*:*:*:*:*".into();
    high.cvss.base = 8.1;
    high.confidence = 0.9;
    high.kev = true;
    let mut low = Finding::new("f-low", "127.0.0.1", "banner note");
    low.severity = "low".into();
    low.matched_cpe = "cpe:2.3:a:lab:widget:1.0:*:*:*:*:*:*:*".into();
    store
        .save_findings(&FindingSet {
            findings: vec![high, low],
            run_ids: vec!["run-1".into()],
        })
        .unwrap();

    fs::create_dir_all(dir.join("reports")).unwrap();
    fs::write(
        dir.join("reports").join("lab.json"),
        r#"{"title":"lab","findings":[{"id":"f-high"}]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("reports").join("lab.html"),
        "<html><body>lab report</body></html>",
    )
    .unwrap();

    let audit = AuditLog::new(dir.join("audit.jsonl"), "lab").unwrap();
    audit
        .append(
            "policy_deny",
            json!({"reason": "network policy refused 8.8.8.8"}),
            None,
        )
        .unwrap();
    audit
        .append(
            "gate_deny",
            json!({"reason": "signed gate refused: no public key"}),
            None,
        )
        .unwrap();
}

#[test]
fn ai_disabled_by_default() {
    let cfg = AiConfig::from_map(&HashMap::new());
    assert!(!cfg.runtime_enabled());
    assert!(cfg.require_enabled().is_err());
    let dir = tempfile::tempdir().unwrap();
    let view = LabView::from_config(&cfg);
    assert!(summarize_findings(&cfg, &view).is_err());
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let resp = handle_mcp_request(&cfg, &view, &req);
    assert!(resp.get("error").is_some());
    let _ = dir;
}

#[test]
fn repo_ai_disabled_always_wins() {
    let mut map = HashMap::new();
    map.insert("REPO_AI_ENABLED".into(), "1".into());
    map.insert("REPO_AI_DISABLED".into(), "1".into());
    map.insert("REPO_AI_MOCK".into(), "1".into());
    let cfg = AiConfig::from_map(&map);
    assert!(!cfg.runtime_enabled());
    let err = cfg.require_enabled().unwrap_err();
    assert!(err.to_string().contains("REPO_AI_DISABLED"));
}

#[test]
fn four_features_offline_mock() {
    reset_network_counters();
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let cfg = enabled_mock(dir.path());
    let view = LabView::from_config(&cfg);

    let summary = summarize_findings(&cfg, &view).unwrap();
    assert_eq!(summary.feature, "findings_summary");
    assert!(summary.text.contains("MOCK"));
    assert_eq!(summary.data["count"], 2);
    assert!(summary.data["grouped"]["high"].is_array());

    let refusal = explain_refusal(&cfg, &view, "network policy refused public 8.8.8.8").unwrap();
    assert_eq!(refusal.data["rail"], "network_policy");
    assert_eq!(refusal.data["rails_unchanged"], true);
    assert!(refusal.text.contains("MOCK"));

    let gate = explain_refusal(&cfg, &view, "signed gate refused: missing token").unwrap();
    assert_eq!(gate.data["rail"], "signed_exploit_gate");

    let roe = explain_refusal(&cfg, &view, "ROE scope refused host").unwrap();
    assert_eq!(roe.data["rail"], "signed_roe");

    let narr = narrate_audit(&cfg, &view).unwrap();
    assert_eq!(narr.data["verify"]["ok"], true);
    assert!(narr.data["entries"].as_i64().unwrap() >= 2);

    let draft = draft_report_narrative(&cfg, &view).unwrap();
    assert!(draft.draft);
    assert_eq!(draft.data["reviewer_approves_text"], true);
    assert!(draft.text.contains("MOCK"));

    assert_eq!(outbound_attempts(), 0);
}

#[test]
fn mcp_read_tools_and_forbidden_actions() {
    reset_network_counters();
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let cfg = enabled_mock(dir.path());
    let view = LabView::from_config(&cfg);

    let listed = handle_mcp_request(
        &cfg,
        &view,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for required in [
        "findings_list",
        "reports_read",
        "correlations_list",
        "policy_decisions_list",
        "audit_entries_list",
    ] {
        assert!(names.contains(&required), "missing {required}");
    }
    for bad in ["start_scan", "msf", "gate_bypass", "guarded_run"] {
        assert!(!names.contains(&bad));
        assert!(call_tool(&cfg, &view, bad, &json!({})).is_err());
    }

    let findings = call_tool(&cfg, &view, "findings_list", &json!({})).unwrap();
    assert_eq!(findings["findings"].as_array().unwrap().len(), 2);
    let one = call_tool(&cfg, &view, "findings_get", &json!({"id":"f-high"})).unwrap();
    assert_eq!(one["finding"]["id"], "f-high");
    let reports = call_tool(&cfg, &view, "reports_list", &json!({})).unwrap();
    assert!(reports["reports"].as_array().unwrap().len() >= 2);
    let report = call_tool(&cfg, &view, "reports_read", &json!({"name":"lab.json"})).unwrap();
    assert_eq!(report["kind"], "json");
    let corr = call_tool(&cfg, &view, "correlations_list", &json!({})).unwrap();
    assert!(!corr["correlations"].as_array().unwrap().is_empty());
    let decisions = call_tool(&cfg, &view, "policy_decisions_list", &json!({})).unwrap();
    assert!(!decisions["decisions"].as_array().unwrap().is_empty());
    let audit = call_tool(&cfg, &view, "audit_entries_list", &json!({})).unwrap();
    assert!(audit["entries"].as_array().unwrap().len() >= 2);
    assert_eq!(outbound_attempts(), 0);
}

#[test]
fn static_and_runtime_safety_boundary() {
    static_scan_ai_sources().unwrap();
    assert_read_only_boundary().unwrap();
    for t in list_read_tools() {
        let n = t.name.to_ascii_lowercase();
        assert!(!n.contains("scan"));
        assert!(!n.contains("msf"));
        assert!(!n.contains("exploit"));
        assert!(!n.contains("subprocess"));
    }
    assert!(require_loopback_endpoint("http://8.8.8.8:80").is_err());
    assert!(require_loopback_endpoint("https://127.0.0.1:443").is_err());
    assert!(require_loopback_endpoint("http://example.com:80").is_err());
    assert!(require_loopback_endpoint("http://127.0.0.1:11434").is_ok());
    assert!(require_loopback_bind("0.0.0.0:8787").is_err());
    assert!(require_loopback_bind("127.0.0.1:8787").is_ok());
}

#[test]
fn web_ui_shows_authorized_use_notice() {
    let html = chat_html();
    assert!(html.contains("AUTHORIZED AND RESPONSIBLE USE ONLY"));
    assert!(html.contains("Lab-only"));
    assert!(html.contains("REPO_AI_ENABLED=1"));
    assert!(html.contains("REPO_AI_DISABLED=1"));
    let notice = ai_notice();
    assert!(notice.contains("cannot start a scan"));

    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let cfg = enabled_mock(dir.path());
    let view = LabView::from_config(&cfg);
    let (status, _, body) = handle_http(&cfg, &view, "GET", "/", "");
    assert_eq!(status, 200);
    assert!(body.contains("AUTHORIZED AND RESPONSIBLE USE ONLY"));
    let (st, _, feat) = handle_http(
        &cfg,
        &view,
        "POST",
        "/api/feature",
        r#"{"feature":"findings_summary"}"#,
    );
    assert_eq!(st, 200);
    assert!(feat.contains("findings_summary"));
}

#[test]
fn cli_status_off_by_default_and_disabled_wins() {
    let _g = ENV_LOCK.lock().unwrap();
    std::env::remove_var("REPO_AI_ENABLED");
    std::env::remove_var("REPO_AI_DISABLED");
    std::env::remove_var("REPO_AI_MOCK");
    assert_eq!(cli::main(&["ai".into(), "status".into()]), 0);
    assert_eq!(cli::main(&["ai".into(), "summarize-findings".into()]), 3);

    std::env::set_var("REPO_AI_ENABLED", "1");
    std::env::set_var("REPO_AI_DISABLED", "1");
    std::env::set_var("REPO_AI_MOCK", "1");
    assert_eq!(cli::main(&["ai".into(), "summarize-findings".into()]), 3);
    std::env::remove_var("REPO_AI_ENABLED");
    std::env::remove_var("REPO_AI_DISABLED");
    std::env::remove_var("REPO_AI_MOCK");
}

#[test]
fn live_client_refuses_non_loopback_without_connecting() {
    reset_network_counters();
    let mut map = HashMap::new();
    map.insert("REPO_AI_ENABLED".into(), "1".into());
    map.insert("REPO_AI_BASE_URL".into(), "http://8.8.8.8:9".into());
    let cfg = AiConfig::from_map(&map);
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let mut cfg = cfg;
    cfg.store_path = dir.path().join("findings.db");
    cfg.reports_dir = dir.path().join("reports");
    cfg.audit_path = dir.path().join("audit.jsonl");
    let view = LabView::from_config(&cfg);
    assert!(summarize_findings(&cfg, &view).is_err());
    assert_eq!(outbound_attempts(), 0);
}
