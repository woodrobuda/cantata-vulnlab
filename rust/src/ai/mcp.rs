// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Read-only MCP tools over stored lab data. No scan, subprocess, gate, or write tools.
use crate::ai::ai_notice;
use crate::ai::config::{AiConfig, AiError};
use crate::ai::features::{
    draft_report_narrative, explain_refusal, narrate_audit, summarize_findings,
};
use crate::ai::safety::assert_read_only_tool;
use crate::ai::view::LabView;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct McpTool {
    pub name: &'static str,
    pub description: &'static str,
}

pub fn list_read_tools() -> Vec<McpTool> {
    vec![
        McpTool {
            name: "findings_list",
            description: "List stored lab findings (read-only).",
        },
        McpTool {
            name: "findings_get",
            description: "Get one stored finding by id (read-only).",
        },
        McpTool {
            name: "reports_list",
            description: "List stored JSON/HTML reports (read-only).",
        },
        McpTool {
            name: "reports_read",
            description: "Read a stored JSON or HTML report (read-only).",
        },
        McpTool {
            name: "correlations_list",
            description: "List stored NVD/CPE correlation results (read-only).",
        },
        McpTool {
            name: "policy_decisions_list",
            description: "List recorded policy/ROE/gate decisions from the audit log (read-only).",
        },
        McpTool {
            name: "audit_entries_list",
            description: "List hash-chained audit-log entries (read-only).",
        },
        McpTool {
            name: "audit_verify",
            description: "Verify the hash-chained audit log (read-only).",
        },
        McpTool {
            name: "roe_summary",
            description: "Read the built-in loopback ROE and default network policy summary.",
        },
        McpTool {
            name: "authorized_use_notice",
            description: "Return the authorized-use / lab-only notice.",
        },
        McpTool {
            name: "findings_summary",
            description: "Advisory findings summary for human review.",
        },
        McpTool {
            name: "refusal_explainer",
            description: "Explain a recorded policy/ROE/gate refusal without weakening rails.",
        },
        McpTool {
            name: "audit_narration",
            description: "Narrate a hash-chained audit transcript (read-only).",
        },
        McpTool {
            name: "draft_report",
            description: "Draft a report narrative for human review.",
        },
    ]
}

pub fn handle_mcp_request(cfg: &AiConfig, view: &LabView, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    if let Err(e) = cfg.require_enabled() {
        return rpc_err(id, -32001, &e.to_string());
    }
    match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "cantata-vulnlab-ai", "version": "0.0.1"},
                "capabilities": {"tools": {}},
                "instructions": ai_notice(),
            }),
        ),
        "tools/list" => {
            let tools: Vec<Value> = list_read_tools()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": {"type": "object", "additionalProperties": true}
                    })
                })
                .collect();
            rpc_ok(id, json!({"tools": tools}))
        }
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match call_tool(cfg, view, name, &args) {
                Ok(v) => rpc_ok(
                    id,
                    json!({"content": [{"type": "text", "text": v.to_string()}], "structuredContent": v}),
                ),
                Err(e) => rpc_err(id, -32002, &e.to_string()),
            }
        }
        "notifications/initialized" | "ping" => rpc_ok(id, json!({})),
        _ => rpc_err(id, -32601, "method not found"),
    }
}

pub fn call_tool(
    cfg: &AiConfig,
    view: &LabView,
    name: &str,
    args: &Value,
) -> Result<Value, AiError> {
    cfg.require_enabled()?;
    assert_read_only_tool(name)?;
    match name {
        "findings_list" => {
            let sev = args.get("severity").and_then(|s| s.as_str());
            let set = view.findings(sev)?;
            Ok(json!({"findings": set.findings}))
        }
        "findings_get" => {
            let id = args
                .get("id")
                .and_then(|s| s.as_str())
                .ok_or_else(|| AiError::new("id required"))?;
            Ok(json!({"finding": view.finding(id)?}))
        }
        "reports_list" => Ok(json!({"reports": view.reports_list()?})),
        "reports_read" => {
            let name = args
                .get("name")
                .and_then(|s| s.as_str())
                .ok_or_else(|| AiError::new("name required"))?;
            view.report_read(name)
        }
        "correlations_list" => Ok(json!({"correlations": view.correlations()?})),
        "policy_decisions_list" => Ok(json!({"decisions": view.policy_decisions()?})),
        "audit_entries_list" => Ok(json!({"entries": view.audit_entries()?})),
        "audit_verify" => view.audit_verify(),
        "roe_summary" => Ok(view.roe_summary()),
        "authorized_use_notice" => Ok(json!({"notice": ai_notice()})),
        "findings_summary" => Ok(summarize_findings(cfg, view)?.to_json()),
        "refusal_explainer" => {
            let reason = args
                .get("reason")
                .and_then(|s| s.as_str())
                .unwrap_or("unspecified refusal");
            Ok(explain_refusal(cfg, view, reason)?.to_json())
        }
        "audit_narration" => Ok(narrate_audit(cfg, view)?.to_json()),
        "draft_report" => Ok(draft_report_narrative(cfg, view)?.to_json()),
        other => Err(AiError::new(format!("unknown or forbidden tool {other}"))),
    }
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Stdio MCP loop: one JSON-RPC object per line. Read-only.
pub fn serve_stdio(cfg: &AiConfig, view: &LabView) -> Result<(), AiError> {
    cfg.require_enabled()?;
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| AiError::new(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = serde_json::from_str(&line).unwrap_or(json!({"method": ""}));
        let resp = handle_mcp_request(cfg, view, &req);
        writeln!(stdout, "{resp}").map_err(|e| AiError::new(e.to_string()))?;
        stdout.flush().map_err(|e| AiError::new(e.to_string()))?;
    }
    Ok(())
}
