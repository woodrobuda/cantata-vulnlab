// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Pure parsers for recon tool output. All XML is parsed without DTDs/entities (XXE-safe).
//!
//! These functions never touch the network or run processes; they work on text.
use crate::schema::{CaptureSummary, Flow, Hop, Host, HostSet, OsGuess, PortRec, Service};
use regex::Regex;
use roxmltree::{Document, Node};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {}

impl ParseError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

fn xml_unsafe(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY")
}

fn parse_xml(text: &str) -> Result<Document<'_>, ParseError> {
    if xml_unsafe(text) {
        return Err(ParseError::new("unsafe XML refused: DTDForbidden"));
    }
    Document::parse(text).map_err(|e| ParseError::new(format!("malformed XML: {e}")))
}

fn ping_stats_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?(\d+(?:\.\d+)?)% packet loss")
            .unwrap()
    })
}

fn ping_rtt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms").unwrap())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PingStats {
    pub sent: i64,
    pub received: i64,
    pub loss_pct: f64,
    pub alive: bool,
    pub rtt_avg_ms: Option<f64>,
}

pub fn parse_ping(text: &str) -> Result<PingStats, ParseError> {
    let m = ping_stats_re()
        .captures(text)
        .ok_or_else(|| ParseError::new("no ping statistics line"))?;
    let sent: i64 = m[1].parse().unwrap_or(0);
    let recv: i64 = m[2].parse().unwrap_or(0);
    let loss: f64 = m[3].parse().unwrap_or(0.0);
    let rtt = ping_rtt_re().captures(text).and_then(|c| c[2].parse().ok());
    Ok(PingStats {
        sent,
        received: recv,
        loss_pct: loss,
        alive: recv > 0,
        rtt_avg_ms: rtt,
    })
}

fn tr_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(\d+)\s+(.*)$").unwrap())
}

fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F:]{2,39}:[0-9a-fA-F:]*\b").unwrap()
    })
}

fn rtt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([\d.]+)\s*ms").unwrap())
}

pub fn valid_ip(s: &str) -> Option<String> {
    IpAddr::from_str(s).ok().map(|ip| ip.to_string())
}

pub fn parse_traceroute(text: &str) -> Vec<Hop> {
    let mut hops = Vec::new();
    for line in text.lines() {
        let Some(m) = tr_line_re().captures(line) else {
            continue;
        };
        let ttl: i64 = m[1].parse().unwrap_or(0);
        let rest = &m[2];
        let ip = ip_re()
            .find_iter(rest)
            .find_map(|mat| valid_ip(mat.as_str()));
        let rtts: Vec<f64> = rtt_re()
            .captures_iter(rest)
            .filter_map(|c| c[1].parse().ok())
            .collect();
        hops.push(Hop {
            run_id: String::new(),
            ttl,
            ip,
            rtt_ms: if rtts.is_empty() {
                None
            } else {
                Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
            },
            asn: None,
        });
    }
    hops
}

pub fn parse_mtr_json(text: &str) -> Result<Vec<Hop>, ParseError> {
    let d: Value =
        serde_json::from_str(text).map_err(|_| ParseError::new("not mtr --json output"))?;
    let hubs = d
        .get("report")
        .and_then(|r| r.get("hubs"))
        .and_then(|h| h.as_array())
        .ok_or_else(|| ParseError::new("not mtr --json output"))?;
    let mut out = Vec::new();
    for h in hubs {
        let host = h.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let count = h
            .get("count")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0);
        let avg = h.get("Avg").and_then(|v| v.as_f64());
        out.push(Hop {
            run_id: String::new(),
            ttl: count,
            ip: if host != "???" { valid_ip(host) } else { None },
            rtt_ms: avg,
            asn: None,
        });
    }
    Ok(out)
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|c| c.has_tag_name(name))
}

fn children<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Vec<Node<'a, 'input>> {
    node.children().filter(|c| c.has_tag_name(name)).collect()
}

pub fn parse_nmap_xml(text: &str, source: &str) -> Result<HostSet, ParseError> {
    let doc = parse_xml(text)?;
    let root = doc.root_element();
    if root.tag_name().name() != "nmaprun" {
        return Err(ParseError::new("not an nmap XML document"));
    }
    let mut hosts = Vec::new();
    for h in children(root, "host") {
        let status = child(h, "status")
            .and_then(|s| s.attribute("state"))
            .unwrap_or("unknown")
            .to_string();
        let mut addrs = Vec::new();
        let mut mac = None;
        for a in children(h, "address") {
            let t = a.attribute("addrtype").unwrap_or("");
            if t == "ipv4" || t == "ipv6" {
                if let Some(v) = valid_ip(a.attribute("addr").unwrap_or("")) {
                    addrs.push(v);
                }
            } else if t == "mac" {
                mac = a.attribute("addr").map(|s| s.to_string());
            }
        }
        if addrs.is_empty() {
            continue;
        }
        let names = child(h, "hostnames")
            .map(|hn| {
                children(hn, "hostname")
                    .into_iter()
                    .filter_map(|n| n.attribute("name").map(|s| s.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut ports = Vec::new();
        if let Some(ports_el) = child(h, "ports") {
            for p in children(ports_el, "port") {
                let st = child(p, "state");
                let Ok(num) = p.attribute("portid").unwrap_or("").parse::<i64>() else {
                    continue;
                };
                let proto = p.attribute("protocol").unwrap_or("tcp");
                if proto != "tcp" && proto != "udp" && proto != "sctp" {
                    continue;
                }
                let svc = child(p, "service").map(|s| Service {
                    name: s.attribute("name").unwrap_or("").to_string(),
                    product: s.attribute("product").unwrap_or("").to_string(),
                    version: s.attribute("version").unwrap_or("").to_string(),
                    extrainfo: s.attribute("extrainfo").unwrap_or("").to_string(),
                    tunnel: s.attribute("tunnel").unwrap_or("").to_string(),
                    cpe: children(s, "cpe")
                        .into_iter()
                        .filter_map(|c| c.text().map(|t| t.trim().to_string()))
                        .filter(|t| !t.is_empty())
                        .collect(),
                    banner_hash: String::new(),
                });
                ports.push(PortRec {
                    proto: proto.to_string(),
                    number: num,
                    state: st
                        .and_then(|s| s.attribute("state"))
                        .unwrap_or("unknown")
                        .to_string(),
                    reason: st
                        .and_then(|s| s.attribute("reason"))
                        .unwrap_or("")
                        .to_string(),
                    service: svc,
                });
            }
        }
        let mut oses = Vec::new();
        if let Some(os_el) = child(h, "os") {
            for m in children(os_el, "osmatch") {
                let mut cpe = Vec::new();
                for oc in children(m, "osclass") {
                    for c in children(oc, "cpe") {
                        if let Some(t) = c.text() {
                            let t = t.trim();
                            if !t.is_empty() {
                                cpe.push(t.to_string());
                            }
                        }
                    }
                }
                oses.push(OsGuess {
                    name: m.attribute("name").unwrap_or("").to_string(),
                    accuracy: m.attribute("accuracy").unwrap_or("0").parse().unwrap_or(0),
                    cpe,
                });
            }
        }
        let mut host = Host::new(addrs);
        host.hostnames = names;
        host.mac = mac;
        host.os_guess = oses;
        host.status = status;
        host.ports = ports;
        host.sources = vec![source.to_string()];
        hosts.push(host);
    }
    Ok(HostSet {
        hosts,
        hops: Vec::new(),
        run_ids: Vec::new(),
    })
}

pub fn parse_pdml(
    text: &str,
    in_scope: &dyn Fn(&str) -> bool,
) -> Result<(CaptureSummary, HostSet), ParseError> {
    let doc = parse_xml(text)?;
    let root = doc.root_element();
    if root.tag_name().name() != "pdml" {
        return Err(ParseError::new("not PDML"));
    }
    let mut protos: BTreeMap<String, i64> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut dropped: HashSet<String> = HashSet::new();
    let mut flow_order: Vec<(String, String, String, Option<i64>)> = Vec::new();
    let mut flows: HashMap<(String, String, String, Option<i64>), i64> = HashMap::new();
    let mut n = 0i64;
    for pkt in children(root, "packet") {
        n += 1;
        let names: Vec<String> = children(pkt, "proto")
            .into_iter()
            .filter_map(|p| p.attribute("name").map(|s| s.to_string()))
            .filter(|nm| nm != "geninfo" && nm != "frame")
            .collect();
        for nm in &names {
            *protos.entry(nm.clone()).or_insert(0) += 1;
        }
        let mut src = None;
        let mut dst = None;
        let mut dport = None;
        for f in pkt.descendants().filter(|n| n.has_tag_name("field")) {
            let fn_ = f.attribute("name").unwrap_or("");
            if fn_ == "ip.src" || fn_ == "ipv6.src" {
                src = f.attribute("show").map(|s| s.to_string());
            } else if fn_ == "ip.dst" || fn_ == "ipv6.dst" {
                dst = f.attribute("show").map(|s| s.to_string());
            } else if fn_ == "tcp.dstport" || fn_ == "udp.dstport" {
                dport = f.attribute("show").and_then(|s| s.parse().ok());
            }
        }
        for ip in [&src, &dst].into_iter().flatten() {
            if let Some(v) = valid_ip(ip) {
                if in_scope(&v) {
                    seen.insert(v);
                } else {
                    dropped.insert(v);
                }
            }
        }
        if let (Some(src), Some(dst)) = (src.as_deref(), dst.as_deref()) {
            if valid_ip(src).is_some() && valid_ip(dst).is_some() && in_scope(src) && in_scope(dst)
            {
                let skip = ["eth", "ip", "ipv6", "tcp", "udp", "sll"];
                let top = names
                    .iter()
                    .rev()
                    .find(|x| !skip.contains(&x.as_str()))
                    .cloned()
                    .unwrap_or_else(|| {
                        if names.iter().any(|x| x == "tcp") {
                            "tcp".into()
                        } else if names.iter().any(|x| x == "udp") {
                            "udp".into()
                        } else {
                            "ip".into()
                        }
                    });
                let key = (src.to_string(), dst.to_string(), top, dport);
                if !flows.contains_key(&key) {
                    flow_order.push(key.clone());
                }
                *flows.entry(key).or_insert(0) += 1;
            }
        }
    }
    let mut flow_list: Vec<Flow> = flow_order
        .into_iter()
        .map(|k| Flow {
            src: k.0.clone(),
            dst: k.1.clone(),
            proto: k.2.clone(),
            dport: k.3,
            packets: flows[&k],
        })
        .collect();
    flow_list.sort_by_key(|f| std::cmp::Reverse(f.packets));
    let mut hosts_sorted: Vec<String> = seen.into_iter().collect();
    hosts_sorted.sort();
    let summary = CaptureSummary {
        packets: n,
        protocols: protos,
        hosts: hosts_sorted.clone(),
        flows: flow_list,
        out_of_scope_hosts_dropped: dropped.len() as i64,
    };
    let hs = HostSet {
        hosts: hosts_sorted
            .into_iter()
            .map(|ip| {
                let mut h = Host::new(vec![ip]);
                h.sources = vec!["capture".into()];
                h
            })
            .collect(),
        hops: Vec::new(),
        run_ids: Vec::new(),
    };
    Ok((summary, hs))
}
