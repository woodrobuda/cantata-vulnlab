// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! vulnlab CLI (offline helpers only): audit verify, lab-check, key-status. No scanning commands exist yet.
use crate::audit::{verify_file, AuditEntry};
use crate::config::Config;
use crate::lab::assert_lab_isolated;
use crate::nvd::key_file_status;
use crate::r#use::{AFFILIATION, AUTHORIZED_USE};

fn print_notice() {
    eprintln!("{AUTHORIZED_USE}");
    eprintln!("{AFFILIATION}");
}

pub fn main(argv: &[String]) -> i32 {
    print_notice();
    if argv.is_empty() {
        eprintln!("usage: cantata-vulnlab <audit verify|lab-check|key-status>");
        #[cfg(feature = "ai")]
        eprintln!("optional advisory AI: ai <status|summarize-findings|explain-refusal|narrate-audit|draft-report|web> | mcp");
        return 2;
    }
    match argv[0].as_str() {
        "audit" => {
            if argv.len() < 2 || argv[1] != "verify" || argv.len() < 3 {
                eprintln!("usage: cantata-vulnlab audit verify <path> [--anchor seq:hash]");
                return 2;
            }
            let path = &argv[2];
            let mut anchor = None;
            let mut i = 3;
            while i < argv.len() {
                if argv[i] == "--anchor" && i + 1 < argv.len() {
                    let spec = &argv[i + 1];
                    let (seq, _, h) = match spec.split_once(':') {
                        Some((s, rest)) => (s, ":", rest),
                        None => (spec.as_str(), "", ""),
                    };
                    let seq_n: i64 = seq.parse().unwrap_or(0);
                    anchor = Some(AuditEntry {
                        seq: seq_n,
                        hash: h.to_string(),
                    });
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match verify_file(path, anchor.as_ref()) {
                Ok(n) => {
                    println!("audit ok: {n} entries");
                    0
                }
                Err(exc) => {
                    eprintln!("AUDIT FAILED: {exc}");
                    2
                }
            }
        }
        "lab-check" => match assert_lab_isolated() {
            Ok(()) => {
                println!("isolated: no default route");
                0
            }
            Err(exc) => {
                eprintln!("REFUSED: {exc}");
                3
            }
        },
        "key-status" => {
            let cfg = Config::from_env(None).unwrap_or_default();
            println!("{}", key_file_status(&cfg));
            0
        }
        #[cfg(feature = "ai")]
        "ai" => ai_cli(&argv[1..]),
        #[cfg(feature = "ai")]
        "mcp" => mcp_cli(),
        _ => 1,
    }
}

#[cfg(feature = "ai")]
fn ai_cli(argv: &[String]) -> i32 {
    use crate::ai::config::AiConfig;
    use crate::ai::features::{
        draft_report_narrative, explain_refusal, narrate_audit, summarize_findings,
    };
    use crate::ai::view::LabView;
    use crate::ai::web::serve_loopback;

    let cfg = AiConfig::from_env();
    if argv.is_empty() || argv[0] == "status" {
        println!(
            "ai compiled=yes enabled={} disabled={} mock={}",
            cfg.enabled_flag, cfg.disabled_flag, cfg.mock
        );
        if cfg.runtime_enabled() {
            println!("ai runtime: on (advisory, read-only)");
            return 0;
        }
        println!("ai runtime: off (default; REPO_AI_DISABLED=1 always wins)");
        return 0;
    }
    if let Err(e) = cfg.require_enabled() {
        eprintln!("REFUSED: {e}");
        return 3;
    }
    let view = LabView::from_config(&cfg);
    match argv[0].as_str() {
        "summarize-findings" => match summarize_findings(&cfg, &view) {
            Ok(out) => {
                println!("{}", out.text);
                0
            }
            Err(e) => {
                eprintln!("REFUSED: {e}");
                3
            }
        },
        "explain-refusal" => {
            let reason = argv
                .get(1)
                .map(|s| s.as_str())
                .unwrap_or("unspecified refusal");
            match explain_refusal(&cfg, &view, reason) {
                Ok(out) => {
                    println!("{}", out.text);
                    0
                }
                Err(e) => {
                    eprintln!("REFUSED: {e}");
                    3
                }
            }
        }
        "narrate-audit" => match narrate_audit(&cfg, &view) {
            Ok(out) => {
                println!("{}", out.text);
                0
            }
            Err(e) => {
                eprintln!("REFUSED: {e}");
                3
            }
        },
        "draft-report" => match draft_report_narrative(&cfg, &view) {
            Ok(out) => {
                println!("{}", out.text);
                0
            }
            Err(e) => {
                eprintln!("REFUSED: {e}");
                3
            }
        },
        "web" => match serve_loopback(&cfg, &view) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("REFUSED: {e}");
                3
            }
        },
        _ => {
            eprintln!("usage: cantata-vulnlab ai <status|summarize-findings|explain-refusal|narrate-audit|draft-report|web>");
            2
        }
    }
}

#[cfg(feature = "ai")]
fn mcp_cli() -> i32 {
    use crate::ai::config::AiConfig;
    use crate::ai::mcp::serve_stdio;
    use crate::ai::view::LabView;
    let cfg = AiConfig::from_env();
    if let Err(e) = cfg.require_enabled() {
        eprintln!("REFUSED: {e}");
        return 3;
    }
    let view = LabView::from_config(&cfg);
    match serve_stdio(&cfg, &view) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("REFUSED: {e}");
            3
        }
    }
}
