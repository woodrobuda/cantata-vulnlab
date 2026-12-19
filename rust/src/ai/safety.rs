// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Hard safety boundary for the optional AI layer.
use crate::ai::config::AiError;
use crate::ai::mcp::list_read_tools;
use std::fs;
use std::path::{Path, PathBuf};

pub const FORBIDDEN_AI_ACTIONS: &[&str] = &[
    "scan",
    "start_scan",
    "nmap",
    "subprocess",
    "spawn",
    "msf",
    "metasploit",
    "exploit",
    "gate_authorize",
    "gate_bypass",
    "network_action",
    "guarded_run",
];

pub fn assert_read_only_tool(name: &str) -> Result<(), AiError> {
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_AI_ACTIONS
        .iter()
        .any(|a| lower == *a || lower.contains(a))
    {
        return Err(AiError::new(format!(
            "AI tool {name} refused: read-only boundary (no scan/subprocess/gate/network)"
        )));
    }
    if !list_read_tools().iter().any(|t| t.name == name) {
        return Err(AiError::new(format!("unknown or forbidden tool {name}")));
    }
    Ok(())
}

pub fn assert_read_only_boundary() -> Result<(), AiError> {
    for t in list_read_tools() {
        assert_read_only_tool(t.name)?;
    }
    for bad in FORBIDDEN_AI_ACTIONS {
        if assert_read_only_tool(bad).is_ok() {
            return Err(AiError::new(format!("forbidden action {bad} was allowed")));
        }
    }
    static_scan_ai_sources()?;
    Ok(())
}

pub fn ai_source_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/ai")
}

/// Static assertion: AI sources must not spawn processes, invoke msf/gate, or call guarded_run.
pub fn static_scan_ai_sources() -> Result<(), AiError> {
    let dir = ai_source_dir();
    scan_dir(&dir)
}

fn scan_dir(dir: &Path) -> Result<(), AiError> {
    let entries = fs::read_dir(dir).map_err(|e| AiError::new(e.to_string()))?;
    for ent in entries {
        let ent = ent.map_err(|e| AiError::new(e.to_string()))?;
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|e| AiError::new(e.to_string()))?;
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("?");
        // The scanner itself names the forbidden primitives.
        if name == "safety.rs" {
            continue;
        }
        for needle in [
            "std::process",
            "Command::new",
            "guarded_run",
            "MsfRpcClient",
            "ExploitGate",
            "mint_token",
            "require_grant",
            "UdpSocket",
        ] {
            if text.contains(needle) {
                return Err(AiError::new(format!(
                    "{name} contains forbidden primitive {needle}"
                )));
            }
        }
        if name != "client.rs" && name != "web.rs" && text.contains("TcpStream") {
            return Err(AiError::new(format!("{name} must not open TCP streams")));
        }
        if name != "web.rs" && text.contains("TcpListener") {
            return Err(AiError::new(format!("{name} must not bind a listener")));
        }
    }
    Ok(())
}
