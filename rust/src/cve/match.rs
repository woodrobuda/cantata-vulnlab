// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Evaluate NVD CVE API 2.0 `configurations` against a host's CPEs.
use crate::cve::cpe::{compare_versions, parse_cpe, Cpe};
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct MatchResult {
    pub matched: bool,
    pub criteria: Vec<String>,
    pub exact_version: bool,
    pub platform_unconfirmed: bool,
    pub version_unknown: bool,
}

fn wild(x: &str) -> bool {
    x == "*" || x.is_empty()
}

fn json_str<'a>(m: &'a Value, k: &str) -> Option<&'a str> {
    m.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
}

/// (matches, exact_version, version_unknown) for one cpeMatch entry vs one candidate CPE.
pub fn match_cpe(m: &Value, cpe: &Cpe) -> (bool, bool, bool) {
    let Some(criteria) = m.get("criteria").and_then(|v| v.as_str()) else {
        return (false, false, false);
    };
    let Ok(crit) = parse_cpe(criteria) else {
        return (false, false, false);
    };
    if crit.part != cpe.part
        || !(wild(&crit.vendor) || crit.vendor == cpe.vendor)
        || !(wild(&crit.product) || crit.product == cpe.product)
    {
        return (false, false, false);
    }
    let ranges = [
        json_str(m, "versionStartIncluding"),
        json_str(m, "versionStartExcluding"),
        json_str(m, "versionEndIncluding"),
        json_str(m, "versionEndExcluding"),
    ];
    let has_range = ranges.iter().any(|r| r.is_some());
    if !wild(&crit.version) && crit.version != "-" {
        if !cpe.version_known() {
            return (false, false, true);
        }
        if compare_versions(&crit.version, &cpe.version) != 0 {
            return (false, false, false);
        }
        if !wild(&crit.update)
            && crit.update != "-"
            && !wild(&cpe.update)
            && crit.update != cpe.update
        {
            return (false, false, false);
        }
        return (true, true, false);
    }
    if has_range {
        if !cpe.version_known() {
            return (false, false, true);
        }
        let v = &cpe.version;
        if let Some(s) = json_str(m, "versionStartIncluding") {
            if compare_versions(v, s) < 0 {
                return (false, false, false);
            }
        }
        if let Some(s) = json_str(m, "versionStartExcluding") {
            if compare_versions(v, s) <= 0 {
                return (false, false, false);
            }
        }
        if let Some(s) = json_str(m, "versionEndIncluding") {
            if compare_versions(v, s) > 0 {
                return (false, false, false);
            }
        }
        if let Some(s) = json_str(m, "versionEndExcluding") {
            if compare_versions(v, s) >= 0 {
                return (false, false, false);
            }
        }
        return (true, false, false);
    }
    (true, false, !cpe.version_known())
}

pub fn eval_node(node: &Value, cpes: &[Cpe], have_platform: bool, target: &Cpe) -> MatchResult {
    let op = node
        .get("operator")
        .and_then(|v| v.as_str())
        .unwrap_or("OR")
        .to_uppercase();
    let mut parts: Vec<MatchResult> = Vec::new();
    if let Some(matches) = node.get("cpeMatch").and_then(|v| v.as_array()) {
        for m in matches {
            let vulnerable = m
                .get("vulnerable")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if vulnerable {
                let (ok, exact, unk) = match_cpe(m, target);
                let criteria = if ok {
                    m.get("criteria")
                        .and_then(|v| v.as_str())
                        .map(|s| vec![s.to_string()])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                parts.push(MatchResult {
                    matched: ok,
                    criteria,
                    exact_version: exact,
                    platform_unconfirmed: false,
                    version_unknown: unk && ok,
                });
            } else if !have_platform {
                parts.push(MatchResult {
                    matched: true,
                    criteria: Vec::new(),
                    exact_version: false,
                    platform_unconfirmed: true,
                    version_unknown: false,
                });
            } else {
                let ok = cpes.iter().any(|c| match_cpe(m, c).0);
                parts.push(MatchResult {
                    matched: ok,
                    ..MatchResult::default()
                });
            }
        }
    }
    if let Some(children) = node.get("nodes").and_then(|v| v.as_array()) {
        for child in children {
            parts.push(eval_node(child, cpes, have_platform, target));
        }
    }
    let mut res = if parts.is_empty() {
        MatchResult::default()
    } else if op == "AND" {
        MatchResult {
            matched: parts.iter().all(|p| p.matched),
            ..MatchResult::default()
        }
    } else {
        MatchResult {
            matched: parts.iter().any(|p| p.matched),
            ..MatchResult::default()
        }
    };
    if res.matched {
        let used: Vec<&MatchResult> = if op == "OR" {
            parts.iter().filter(|p| p.matched).collect()
        } else {
            parts.iter().collect()
        };
        res.criteria = used.iter().flat_map(|p| p.criteria.clone()).collect();
        res.exact_version = used.iter().any(|p| p.exact_version);
        res.platform_unconfirmed = used.iter().any(|p| p.platform_unconfirmed);
        res.version_unknown = used.iter().any(|p| p.version_unknown);
    }
    if node
        .get("negate")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return MatchResult {
            matched: !res.matched,
            ..MatchResult::default()
        };
    }
    res
}

pub fn eval_configurations(configs: &[Value], cpes: &[Cpe], target: &Cpe) -> MatchResult {
    let have_platform = cpes.iter().any(|c| c.part == "o");
    let mut best = MatchResult::default();
    for cfg in configs {
        let op = cfg
            .get("operator")
            .and_then(|v| v.as_str())
            .unwrap_or("OR")
            .to_uppercase();
        let nodes = cfg
            .get("nodes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let results: Vec<MatchResult> = nodes
            .iter()
            .map(|n| eval_node(n, cpes, have_platform, target))
            .collect();
        if results.is_empty() {
            continue;
        }
        let ok = if op == "AND" {
            results.iter().all(|r| r.matched)
        } else {
            results.iter().any(|r| r.matched)
        };
        if ok {
            let used: Vec<&MatchResult> = results.iter().filter(|r| r.matched).collect();
            let cand = MatchResult {
                matched: true,
                criteria: used.iter().flat_map(|r| r.criteria.clone()).collect(),
                exact_version: used.iter().any(|r| r.exact_version),
                platform_unconfirmed: used.iter().any(|r| r.platform_unconfirmed),
                version_unknown: used.iter().any(|r| r.version_unknown),
            };
            if !best.matched || (cand.exact_version && !best.exact_version) {
                best = cand;
            }
        }
    }
    best
}
