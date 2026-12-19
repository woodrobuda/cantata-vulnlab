// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Optional, advisory, read-only AI layer.
//!
//! Compiled only with `--features ai`. Runtime enablement also requires
//! `REPO_AI_ENABLED=1`. `REPO_AI_DISABLED=1` always wins. The layer never
//! starts a scan, spawns a subprocess, invokes Metasploit, performs a
//! network action against a target, or touches the signed exploit gate.

pub mod client;
pub mod config;
pub mod features;
pub mod mcp;
pub mod safety;
pub mod view;
pub mod web;

pub use config::{ai_runtime_enabled, AiConfig, AiError};
pub use features::{
    draft_report_narrative, explain_refusal, narrate_audit, summarize_findings, FeatureOutput,
};
pub use mcp::{handle_mcp_request, list_read_tools, McpTool};
pub use safety::{assert_read_only_boundary, FORBIDDEN_AI_ACTIONS};
pub use view::LabView;
pub use web::{handle_http, serve_loopback};

use crate::r#use::{AFFILIATION, AUTHORIZED_USE};

/// Combined notice shown by the optional local web chat UI and AI CLI helpers.
pub fn ai_notice() -> String {
    format!(
        "{AUTHORIZED_USE} {AFFILIATION} The optional AI layer is advisory and \
read-only. It cannot start a scan, spawn a subprocess, invoke Metasploit, \
perform a network action, or touch the signed exploit gate. Lab-only. \
Human review is required before any draft text is used."
    )
}
