// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Rules of engagement (ROE): what may be touched, by which tools, when, how fast.
use crate::config::Config;
use crate::error::{PolicyError, ScopeError};
use crate::gate::{canonical_payload, load_public_key};
use crate::jsoncanon::canonical;
use crate::netpolicy::{parse_ip_literal, parse_net_loose, NetworkPolicy};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier};
use ipnet::IpNet;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ROE_VERSION: i64 = 1;

#[derive(Debug, Clone)]
pub struct VerifiedRoe {
    pub scope_id: String,
    pub networks: Vec<IpNet>,
    pub hostnames: Vec<String>,
    pub tools: BTreeMap<String, Vec<String>>,
    pub not_before: Option<f64>,
    pub not_after: Option<f64>,
    pub max_rate_per_s: f64,
    pub max_hosts: i64,
    pub authorization_ref: String,
    pub sha256: String,
    pub signed: bool,
}

impl VerifiedRoe {
    pub fn in_window(&self, now: f64) -> bool {
        self.not_before.map(|t| now >= t).unwrap_or(true)
            && self.not_after.map(|t| now <= t).unwrap_or(true)
    }

    pub fn tool_allowed(&self, tool: &str, profile: Option<&str>) -> bool {
        let Some(profs) = self.tools.get(tool) else {
            return false;
        };
        profs.iter().any(|p| p == "*")
            || profile.is_none()
            || profs.iter().any(|p| Some(p.as_str()) == profile)
    }
}

fn wall_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn builtin_lab_roe() -> VerifiedRoe {
    let body = json!({
        "v": ROE_VERSION,
        "scope_id": "builtin-loopback-lab",
        "cidrs": ["127.0.0.0/8", "::1/128"],
        "hostnames": ["localhost"],
        "tools": {
            "ping": ["*"],
            "mtr": ["*"],
            "traceroute": ["*"],
            "nmap": ["*"],
            "dumpcap": ["*"],
            "tshark": ["*"]
        },
        "not_before": null,
        "not_after": null,
        "max_rate_per_s": 5.0,
        "max_hosts": 16,
        "authorization_ref": "builtin: loopback only, no authorization needed"
    });
    build_roe(&body, false).expect("builtin ROE")
}

fn required_fields() -> [&'static str; 10] {
    [
        "v",
        "scope_id",
        "cidrs",
        "hostnames",
        "tools",
        "not_before",
        "not_after",
        "max_rate_per_s",
        "max_hosts",
        "authorization_ref",
    ]
}

fn json_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

fn build_roe(body: &Value, signed: bool) -> Result<VerifiedRoe, ScopeError> {
    let obj = body
        .as_object()
        .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
    let req = required_fields();
    if obj.len() != req.len() || req.iter().any(|k| !obj.contains_key(*k)) {
        return Err(ScopeError::new("ROE fields/version invalid"));
    }
    if obj.get("v").and_then(|v| v.as_i64()) != Some(ROE_VERSION) {
        return Err(ScopeError::new("ROE fields/version invalid"));
    }
    let cidrs = obj
        .get("cidrs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
    let mut nets = Vec::new();
    for c in cidrs {
        let s = c
            .as_str()
            .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
        let n = parse_net_loose(s).ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
        nets.push(n);
    }
    let hostnames_v = obj
        .get("hostnames")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
    let mut hostnames = Vec::new();
    for h in hostnames_v {
        let s = h
            .as_str()
            .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
        if !s.eq_ignore_ascii_case("localhost") {
            return Err(ScopeError::new(
                "ROE hostnames other than localhost are not supported (no DNS)",
            ));
        }
        hostnames.push(s.to_ascii_lowercase());
    }
    let rate_v = obj.get("max_rate_per_s").unwrap();
    let rate =
        json_f64(rate_v).ok_or_else(|| ScopeError::new("max_rate_per_s must be positive"))?;
    if rate <= 0.0 {
        return Err(ScopeError::new("max_rate_per_s must be positive"));
    }
    let tools_obj = obj
        .get("tools")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
    let mut tools = BTreeMap::new();
    for (k, v) in tools_obj {
        let profs = v
            .as_array()
            .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?
            .iter()
            .map(|x| x.as_str().unwrap_or("").to_string())
            .collect();
        tools.insert(k.clone(), profs);
    }
    let not_before = match obj.get("not_before").unwrap() {
        Value::Null => None,
        v => json_f64(v),
    };
    let not_after = match obj.get("not_after").unwrap() {
        Value::Null => None,
        v => json_f64(v),
    };
    let max_hosts = obj
        .get("max_hosts")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .ok_or_else(|| ScopeError::new("ROE fields/version invalid"))?;
    Ok(VerifiedRoe {
        scope_id: obj
            .get("scope_id")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default(),
        networks: nets,
        hostnames,
        tools,
        not_before,
        not_after,
        max_rate_per_s: rate,
        max_hosts,
        authorization_ref: obj
            .get("authorization_ref")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        sha256: hex::encode(Sha256::digest(canonical_payload(body))),
        signed,
    })
}

pub fn load_signed_roe(doc: &Value, config: &Config) -> Result<VerifiedRoe, ScopeError> {
    let pubk = load_public_key(config.gate_pubkey_path.as_deref())
        .map_err(|e| ScopeError::new(format!("cannot verify ROE: {e}")))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| ScopeError::new("malformed signed ROE"))?;
    if obj.len() != 2 || !obj.contains_key("payload") || !obj.contains_key("signature") {
        return Err(ScopeError::new("malformed signed ROE"));
    }
    let payload = obj.get("payload").unwrap();
    let sig_b64 = obj
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ScopeError::new("ROE signature invalid"))?;
    let sig_bytes = STANDARD
        .decode(sig_b64)
        .map_err(|_| ScopeError::new("ROE signature invalid"))?;
    let sig =
        Signature::from_slice(&sig_bytes).map_err(|_| ScopeError::new("ROE signature invalid"))?;
    pubk.verify(&canonical(payload), &sig)
        .map_err(|_| ScopeError::new("ROE signature invalid"))?;
    let roe = build_roe(payload, true)?;
    for n in &roe.networks {
        let ok = config
            .policy
            .networks
            .iter()
            .any(|p| n.addr().is_ipv4() == p.addr().is_ipv4() && p.contains(n));
        if !ok {
            return Err(ScopeError::new(format!(
                "ROE network {n} exceeds the box-level network policy ceiling"
            )));
        }
    }
    Ok(roe)
}

pub fn load_signed_roe_path(path: &Path, config: &Config) -> Result<VerifiedRoe, ScopeError> {
    let text = fs::read_to_string(path).map_err(|e| ScopeError::new(e.to_string()))?;
    let doc: Value =
        serde_json::from_str(&text).map_err(|_| ScopeError::new("malformed signed ROE"))?;
    load_signed_roe(&doc, config)
}

fn net_num_addresses(net: &IpNet) -> u128 {
    match net {
        IpNet::V4(n) => {
            let host_bits = 32 - n.prefix_len();
            if host_bits >= 32 {
                1u128 << 32
            } else {
                1u128 << host_bits
            }
        }
        IpNet::V6(n) => {
            let host_bits = 128 - n.prefix_len();
            if host_bits >= 128 {
                u128::MAX
            } else {
                1u128 << host_bits
            }
        }
    }
}

fn ip_in_net(addr: IpAddr, net: &IpNet) -> bool {
    addr.is_ipv4() == net.addr().is_ipv4() && net.contains(&addr)
}

/// Validate one target (host literal, 'localhost' or CIDR). No DNS is ever performed.
pub fn check_target(
    roe: &VerifiedRoe,
    policy: &NetworkPolicy,
    target: &str,
    now: Option<f64>,
) -> Result<Vec<String>, ScopeError> {
    let now = now.unwrap_or_else(wall_now);
    if !roe.in_window(now) {
        return Err(ScopeError::new("outside ROE time window"));
    }
    let t = target.trim();
    if t.is_empty() || t.starts_with('-') || t.chars().any(|c| c.is_whitespace()) {
        return Err(ScopeError::new(format!("invalid target {target:?}")));
    }
    if t.eq_ignore_ascii_case("localhost") {
        if !roe.hostnames.iter().any(|h| h == "localhost") {
            return Err(ScopeError::new("localhost not in ROE"));
        }
        return Ok(vec![t.to_ascii_lowercase()]);
    }
    if t.contains('/') {
        let net = parse_net_loose(t).ok_or_else(|| {
            ScopeError::new(format!(
                "target {target:?} must be 'localhost', an IP literal or a CIDR (no DNS)"
            ))
        })?;
        if net_num_addresses(&net) > roe.max_hosts as u128 {
            return Err(ScopeError::new(format!(
                "CIDR {t} larger than ROE max_hosts {}",
                roe.max_hosts
            )));
        }
        let ok = roe
            .networks
            .iter()
            .any(|n| net.addr().is_ipv4() == n.addr().is_ipv4() && n.contains(&net));
        if !ok {
            return Err(ScopeError::new(format!("{t} not within ROE scope")));
        }
        let pok = policy
            .networks
            .iter()
            .any(|p| net.addr().is_ipv4() == p.addr().is_ipv4() && p.contains(&net));
        if !pok {
            return Err(ScopeError::new(format!(
                "{t} exceeds the box network policy"
            )));
        }
        return Ok(vec![net.to_string()]);
    }
    let stripped = t.trim_matches(|c| c == '[' || c == ']');
    let addr = parse_ip_literal(stripped).ok_or_else(|| {
        ScopeError::new(format!(
            "target {target:?} must be 'localhost', an IP literal or a CIDR (no DNS)"
        ))
    })?;
    if !roe.networks.iter().any(|n| ip_in_net(addr, n)) {
        return Err(ScopeError::new(format!("{t} not within ROE scope")));
    }
    policy
        .check_host(&addr.to_string())
        .map_err(|e: PolicyError| ScopeError::new(e.0))?;
    Ok(vec![addr.to_string()])
}
