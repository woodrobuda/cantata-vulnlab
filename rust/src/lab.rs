// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Lab-mode isolation check: refuse to run 'lab' mode if this machine has a default route that reaches
//! outside. On this shared box a default route exists, so lab mode is refused by design; the real lab
//! runs on Roy's own machine (disposable VM), never here.
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabNotIsolated(pub String);

impl std::fmt::Display for LabNotIsolated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for LabNotIsolated {}

/// Parse /proc/net/route text; return interfaces carrying a default route (destination 00000000, mask 00000000).
pub fn default_routes(route_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in route_text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
            out.push(f[0].to_string());
        }
    }
    out
}

pub fn read_proc_route() -> Result<String, std::io::Error> {
    fs::read_to_string("/proc/net/route")
}

pub fn read_proc_route6() -> String {
    let p = Path::new("/proc/net/ipv6_route");
    if p.exists() {
        fs::read_to_string(p).unwrap_or_default()
    } else {
        String::new()
    }
}

pub fn assert_lab_isolated() -> Result<(), LabNotIsolated> {
    assert_lab_isolated_with(
        || read_proc_route().map_err(|e| e.to_string()),
        read_proc_route6,
    )
}

pub fn assert_lab_isolated_with<F4, F6>(
    read_routes: F4,
    read_routes6: F6,
) -> Result<(), LabNotIsolated>
where
    F4: FnOnce() -> Result<String, String>,
    F6: FnOnce() -> String,
{
    let v4 = match read_routes() {
        Ok(text) => default_routes(&text),
        Err(exc) => {
            return Err(LabNotIsolated(format!("cannot read routing table: {exc}")));
        }
    };
    let v6: Vec<String> = read_routes6()
        .lines()
        .filter_map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            if parts.len() >= 10
                && parts[0] == "0".repeat(32)
                && parts[1] == "00"
                && parts[parts.len() - 1] != "lo"
            {
                Some(parts[parts.len() - 1].to_string())
            } else {
                None
            }
        })
        .collect();
    if !v4.is_empty() || !v6.is_empty() {
        let mut all: Vec<String> = v4.into_iter().chain(v6).collect();
        all.sort();
        all.dedup();
        return Err(LabNotIsolated(format!(
            "default route present via {all:?}: lab mode refused (egress possible)"
        )));
    }
    Ok(())
}
