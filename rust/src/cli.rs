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
        _ => 1,
    }
}
