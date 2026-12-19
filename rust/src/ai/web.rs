// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Optional local web chat UI. Loopback bind only. Shows the authorized-use notice.
use crate::ai::ai_notice;
use crate::ai::config::{require_loopback_bind, AiConfig, AiError};
use crate::ai::features::{
    draft_report_narrative, explain_refusal, narrate_audit, summarize_findings,
};
use crate::ai::mcp::{call_tool, list_read_tools};
use crate::ai::view::LabView;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

pub fn chat_html() -> String {
    let notice = html_escape(&ai_notice());
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>cantata-vulnlab advisory chat</title>
<style>
body {{ font-family: sans-serif; margin: 1.5rem; max-width: 52rem; }}
.notice {{ background: #3b1d1d; color: #fff; padding: 1rem; border-radius: 6px; }}
button {{ margin: 0.25rem; }}
textarea {{ width: 100%; height: 6rem; }}
pre {{ white-space: pre-wrap; background: #f4f4f4; padding: 0.75rem; }}
</style>
</head>
<body>
<div class="notice"><strong>AUTHORIZED AND RESPONSIBLE USE ONLY.</strong> Lab-only. {notice}</div>
<h1>Advisory chat (read-only)</h1>
<p>AI is disabled unless this process was built with <code>--features ai</code> and <code>REPO_AI_ENABLED=1</code>. <code>REPO_AI_DISABLED=1</code> always wins. This UI cannot start a scan, spawn a subprocess, invoke Metasploit, or touch the signed gate.</p>
<p>
<button onclick="runFeature('findings_summary')">Findings summary</button>
<button onclick="runFeature('refusal_explainer')">Refusal explainer</button>
<button onclick="runFeature('audit_narration')">Audit-log narration</button>
<button onclick="runFeature('draft_report')">Draft report narrative</button>
</p>
<textarea id="q" placeholder="Ask about stored findings, a refusal, or the audit log"></textarea>
<p><button onclick="sendChat()">Send</button></p>
<pre id="out"></pre>
<script>
async function runFeature(name) {{
  const r = await fetch('/api/feature', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{feature:name, reason:'network policy refused public target'}})}});
  document.getElementById('out').textContent = await r.text();
}}
async function sendChat() {{
  const q = document.getElementById('q').value;
  const r = await fetch('/api/chat', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{message:q}})}});
  document.getElementById('out').textContent = await r.text();
}}
</script>
</body>
</html>"#
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn handle_http(
    cfg: &AiConfig,
    view: &LabView,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, String, String) {
    if method == "GET" && (path == "/" || path == "/index.html") {
        return (200, "text/html; charset=utf-8".into(), chat_html());
    }
    if method == "GET" && path == "/api/notice" {
        return (
            200,
            "application/json".into(),
            json!({"notice": ai_notice()}).to_string(),
        );
    }
    if method == "GET" && path == "/api/tools" {
        let tools: Vec<&str> = list_read_tools().iter().map(|t| t.name).collect();
        return (
            200,
            "application/json".into(),
            json!({"tools": tools}).to_string(),
        );
    }
    if let Err(e) = cfg.require_enabled() {
        return (
            403,
            "application/json".into(),
            json!({"error": e.to_string()}).to_string(),
        );
    }
    if method == "POST" && path == "/api/feature" {
        let v: Value = serde_json::from_str(body).unwrap_or(json!({}));
        let feature = v.get("feature").and_then(|s| s.as_str()).unwrap_or("");
        let reason = v
            .get("reason")
            .and_then(|s| s.as_str())
            .unwrap_or("unspecified refusal");
        let result = match feature {
            "findings_summary" => summarize_findings(cfg, view).map(|o| o.to_json()),
            "refusal_explainer" => explain_refusal(cfg, view, reason).map(|o| o.to_json()),
            "audit_narration" => narrate_audit(cfg, view).map(|o| o.to_json()),
            "draft_report" => draft_report_narrative(cfg, view).map(|o| o.to_json()),
            other => Err(AiError::new(format!("unknown feature {other}"))),
        };
        return match result {
            Ok(j) => (200, "application/json".into(), j.to_string()),
            Err(e) => (
                400,
                "application/json".into(),
                json!({"error": e.to_string()}).to_string(),
            ),
        };
    }
    if method == "POST" && path == "/api/chat" {
        let v: Value = serde_json::from_str(body).unwrap_or(json!({}));
        let message = v
            .get("message")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let result = if message.contains("refus")
            || message.contains("policy")
            || message.contains("gate")
        {
            explain_refusal(cfg, view, &message).map(|o| o.to_json())
        } else if message.contains("audit") {
            narrate_audit(cfg, view).map(|o| o.to_json())
        } else if message.contains("draft") || message.contains("report") {
            draft_report_narrative(cfg, view).map(|o| o.to_json())
        } else {
            summarize_findings(cfg, view).map(|o| o.to_json())
        };
        return match result {
            Ok(j) => (200, "application/json".into(), j.to_string()),
            Err(e) => (
                400,
                "application/json".into(),
                json!({"error": e.to_string()}).to_string(),
            ),
        };
    }
    if method == "POST" && path == "/api/mcp" {
        let req: Value = serde_json::from_str(body).unwrap_or(json!({}));
        let name = req.get("name").and_then(|s| s.as_str()).unwrap_or("");
        let args = req.get("arguments").cloned().unwrap_or(json!({}));
        return match call_tool(cfg, view, name, &args) {
            Ok(j) => (200, "application/json".into(), j.to_string()),
            Err(e) => (
                400,
                "application/json".into(),
                json!({"error": e.to_string()}).to_string(),
            ),
        };
    }
    (
        404,
        "application/json".into(),
        json!({"error": "not found"}).to_string(),
    )
}

pub fn serve_loopback(cfg: &AiConfig, view: &LabView) -> Result<(), AiError> {
    cfg.require_enabled()?;
    let (host, port) = require_loopback_bind(&cfg.web_bind)?;
    let listener =
        TcpListener::bind((host.as_str(), port)).map_err(|e| AiError::new(e.to_string()))?;
    eprintln!("advisory chat UI on http://{host}:{port} (loopback only)");
    for conn in listener.incoming() {
        let mut stream = conn.map_err(|e| AiError::new(e.to_string()))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        if let Err(e) = handle_connection(cfg, view, &mut stream) {
            eprintln!("chat request error: {e}");
        }
    }
    Ok(())
}

fn handle_connection(
    cfg: &AiConfig,
    view: &LabView,
    stream: &mut TcpStream,
) -> Result<(), AiError> {
    let mut buf = vec![0u8; 65536];
    let n = stream
        .read(&mut buf)
        .map_err(|e| AiError::new(e.to_string()))?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.split("\r\n");
    let start = lines.next().unwrap_or("");
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let (status, ctype, resp_body) = handle_http(cfg, view, method, path, body);
    let reason = if status == 200 {
        "OK"
    } else if status == 403 {
        "Forbidden"
    } else if status == 404 {
        "Not Found"
    } else {
        "Bad Request"
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| AiError::new(e.to_string()))?;
    Ok(())
}

/// Bind once and serve a single request. Used by tests.
pub fn serve_one_for_test(cfg: &AiConfig, view: &LabView, bind: &str) -> Result<u16, AiError> {
    let (host, port) = require_loopback_bind(bind)?;
    let listener =
        TcpListener::bind((host.as_str(), port)).map_err(|e| AiError::new(e.to_string()))?;
    let bound = listener
        .local_addr()
        .map_err(|e| AiError::new(e.to_string()))?
        .port();
    std::thread::spawn({
        let cfg = cfg.clone();
        let view = LabView {
            store_path: view.store_path.clone(),
            reports_dir: view.reports_dir.clone(),
            audit_path: view.audit_path.clone(),
        };
        move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = handle_connection(&cfg, &view, &mut stream);
            }
        }
    });
    Ok(bound)
}
