// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Recon glyphs. Every network action goes through guarded_run; parsing is offline and XXE-safe.
use crate::guarded::guarded_run;
use crate::recon::parsers::{
    parse_mtr_json, parse_nmap_xml, parse_pdml, parse_ping, parse_traceroute,
};
use crate::registry::GuardedRegistry;
use crate::runtime::RunEnv;
use crate::schema::{Host, HostSet, RecordType, TargetSet};
use crate::scope::check_target;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

pub fn nmap_profiles() -> HashMap<&'static str, Vec<String>> {
    let mut m = HashMap::new();
    m.insert("discovery", vec!["-sn".into(), "-n".into()]);
    m.insert("top100", vec!["-sT".into(), "-n".into(), "-F".into()]);
    m.insert(
        "services",
        vec![
            "-sT".into(),
            "-sV".into(),
            "-n".into(),
            "--top-ports".into(),
            "100".into(),
        ],
    );
    m.insert(
        "safe-scripts",
        vec![
            "-sT".into(),
            "-sV".into(),
            "-n".into(),
            "--top-ports".into(),
            "100".into(),
            "--script".into(),
            "safe".into(),
        ],
    );
    m
}

fn in_scope(env: &RunEnv, ip: &str) -> bool {
    check_target(
        &env.guard.roe,
        &env.guard.config.policy,
        ip,
        Some((env.guard.now)()),
    )
    .is_ok()
}

fn record(env: &RunEnv, res: &crate::guarded::RunResult, media: &str) {
    if let Some(store) = &env.store {
        let _ = store.save_run(&res.run);
    }
    if let Some(evstore) = &env.evidence {
        if let Ok(ev) = evstore.put(res.stdout.as_bytes(), media, &res.run.id) {
            if let Some(store) = &env.store {
                let _ = store.save_evidence(&ev);
            }
        }
    }
}

fn stamp(mut hs: HostSet, run_id: &str) -> HostSet {
    if !hs.run_ids.iter().any(|x| x == run_id) {
        hs.run_ids.push(run_id.to_string());
        hs.run_ids.sort();
    }
    hs
}

fn params_i64(params: &HashMap<String, Value>, key: &str, default: i64) -> i64 {
    params
        .get(key)
        .and_then(|v| v.as_i64().or_else(|| v.as_u64().map(|n| n as i64)))
        .or_else(|| {
            params
                .get(key)
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(default)
}

fn params_str(params: &HashMap<String, Value>, key: &str, default: &str) -> String {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

pub fn register(reg: &mut GuardedRegistry) -> Result<(), crate::error::RegistryGuardError> {
    let mut kscope_out = HashMap::new();
    kscope_out.insert("targets".into(), RecordType::TargetSet);
    let mut kscope_params = HashSet::new();
    kscope_params.insert("targets".into());
    reg.glyph(
        "VULN",
        "kscope",
        HashMap::new(),
        kscope_out,
        "compute",
        kscope_params,
        None,
        None,
        Arc::new(|env, params, _inputs| {
            let targets = match params.get("targets") {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect(),
                _ => Vec::new(),
            };
            if targets.is_empty() {
                return Err("kscope needs at least one target".into());
            }
            let mut out = Vec::new();
            for x in targets {
                match check_target(
                    &env.guard.roe,
                    &env.guard.config.policy,
                    &x,
                    Some((env.guard.now)()),
                ) {
                    Ok(mut hs) => out.append(&mut hs),
                    Err(exc) => return Err(format!("target refused: {exc}")),
                }
            }
            let ts = TargetSet {
                targets: out,
                scope_id: env.guard.roe.scope_id.clone(),
            };
            let mut m = HashMap::new();
            m.insert("targets".into(), serde_json::to_value(ts).unwrap());
            Ok(m)
        }),
    )?;

    let mut ping_in = HashMap::new();
    ping_in.insert("targets".into(), RecordType::TargetSet);
    let mut ping_out = HashMap::new();
    ping_out.insert("hosts".into(), RecordType::HostSet);
    let mut ping_params = HashSet::new();
    ping_params.insert("count".into());
    reg.glyph(
        "NET",
        "kping",
        ping_in,
        ping_out,
        "net",
        ping_params,
        Some("ping".into()),
        None,
        Arc::new(|env, params, inputs| {
            let count = params_i64(params, "count", 2).to_string();
            let ts: TargetSet =
                serde_json::from_value(inputs["targets"].clone()).map_err(|e| e.to_string())?;
            let mut hosts = Vec::new();
            let mut runs = Vec::new();
            for t in ts.targets {
                if t.contains('/') {
                    return Err("kping takes single hosts, not CIDRs (use knmap discovery)".into());
                }
                let res = guarded_run(
                    &env.guard,
                    "ping",
                    &["-c".into(), count.clone(), "-n".into()],
                    std::slice::from_ref(&t),
                    None,
                    60.0,
                )
                .map_err(|e| e.0)?;
                record(env, &res, "text/plain");
                runs.push(res.run.id.clone());
                let alive = parse_ping(&res.stdout).map(|p| p.alive).unwrap_or(false);
                let addr = if t == "localhost" {
                    "127.0.0.1".into()
                } else {
                    t
                };
                let mut h = Host::new(vec![addr]);
                h.status = if alive { "up".into() } else { "down".into() };
                h.sources = vec!["ping".into()];
                hosts.push(h);
            }
            runs.sort();
            let hs = HostSet {
                hosts,
                hops: Vec::new(),
                run_ids: runs,
            };
            let mut m = HashMap::new();
            m.insert("hosts".into(), serde_json::to_value(hs).unwrap());
            Ok(m)
        }),
    )?;

    let mut tr_in = HashMap::new();
    tr_in.insert("targets".into(), RecordType::TargetSet);
    let mut tr_out = HashMap::new();
    tr_out.insert("hosts".into(), RecordType::HostSet);
    let mut tr_params = HashSet::new();
    tr_params.insert("method".into());
    tr_params.insert("max_hops".into());
    reg.glyph(
        "NET",
        "ktraceroute",
        tr_in,
        tr_out,
        "net",
        tr_params,
        Some("traceroute".into()),
        None,
        Arc::new(|env, params, inputs| {
            let method = params_str(params, "method", "traceroute");
            let max_hops = params_i64(params, "max_hops", 15).to_string();
            let ts: TargetSet =
                serde_json::from_value(inputs["targets"].clone()).map_err(|e| e.to_string())?;
            let mut hops = Vec::new();
            let mut runs = Vec::new();
            for t in ts.targets {
                if t.contains('/') {
                    return Err("traceroute takes single hosts".into());
                }
                let (res, parsed) = if method == "mtr" {
                    let res = guarded_run(
                        &env.guard,
                        "mtr",
                        &[
                            "--json".into(),
                            "-n".into(),
                            "-c".into(),
                            "1".into(),
                            "-m".into(),
                            max_hops.clone(),
                        ],
                        std::slice::from_ref(&t),
                        None,
                        60.0,
                    )
                    .map_err(|e| e.0)?;
                    let parsed = parse_mtr_json(&res.stdout).map_err(|e| e.0)?;
                    (res, parsed)
                } else if method == "traceroute" {
                    let res = guarded_run(
                        &env.guard,
                        "traceroute",
                        &[
                            "-n".into(),
                            "-m".into(),
                            max_hops.clone(),
                            "-q".into(),
                            "1".into(),
                        ],
                        std::slice::from_ref(&t),
                        None,
                        60.0,
                    )
                    .map_err(|e| e.0)?;
                    (res.clone(), parse_traceroute(&res.stdout))
                } else {
                    return Err("method must be mtr or traceroute".into());
                };
                record(
                    env,
                    &res,
                    if method == "mtr" {
                        "application/json"
                    } else {
                        "text/plain"
                    },
                );
                for mut h in parsed {
                    h.run_id = res.run.id.clone();
                    hops.push(h);
                }
                runs.push(res.run.id.clone());
            }
            runs.sort();
            let hs = HostSet {
                hosts: Vec::new(),
                hops,
                run_ids: runs,
            };
            let mut m = HashMap::new();
            m.insert("hosts".into(), serde_json::to_value(hs).unwrap());
            Ok(m)
        }),
    )?;

    let mut nmap_in = HashMap::new();
    nmap_in.insert("targets".into(), RecordType::TargetSet);
    let mut nmap_out = HashMap::new();
    nmap_out.insert("hosts".into(), RecordType::HostSet);
    let mut nmap_params = HashSet::new();
    nmap_params.insert("profile".into());
    reg.glyph(
        "NET",
        "knmap",
        nmap_in,
        nmap_out,
        "net",
        nmap_params,
        Some("nmap".into()),
        None,
        Arc::new(|env, params, inputs| {
            let profile = params_str(params, "profile", "discovery");
            let profiles = nmap_profiles();
            let Some(args) = profiles.get(profile.as_str()) else {
                return Err(format!("unknown nmap profile {profile:?}"));
            };
            let ts: TargetSet =
                serde_json::from_value(inputs["targets"].clone()).map_err(|e| e.to_string())?;
            let mut merged = HostSet::default();
            for t in ts.targets {
                let mut argv = args.clone();
                argv.push("-oX".into());
                argv.push("-".into());
                let res = guarded_run(
                    &env.guard,
                    "nmap",
                    &argv,
                    &[t],
                    Some(profile.as_str()),
                    300.0,
                )
                .map_err(|e| e.0)?;
                record(env, &res, "application/xml");
                let mut hs = parse_nmap_xml(&res.stdout, "nmap").map_err(|e| e.0)?;
                hs.hosts
                    .retain(|h| h.addrs.iter().all(|a| in_scope(env, a)));
                merged = merged.merge(&stamp(hs, &res.run.id));
            }
            let mut m = HashMap::new();
            m.insert("hosts".into(), serde_json::to_value(merged).unwrap());
            Ok(m)
        }),
    )?;

    let mut cap_in = HashMap::new();
    cap_in.insert("targets".into(), RecordType::TargetSet);
    let mut cap_out = HashMap::new();
    cap_out.insert("hosts".into(), RecordType::HostSet);
    let mut cap_params = HashSet::new();
    cap_params.insert("seconds".into());
    cap_params.insert("interface".into());
    reg.glyph(
        "NET",
        "kcapture",
        cap_in,
        cap_out,
        "net",
        cap_params,
        Some("dumpcap".into()),
        None,
        Arc::new(|env, params, inputs| {
            let secs = params_i64(params, "seconds", 10);
            let iface = params_str(params, "interface", "lo");
            let ts: TargetSet =
                serde_json::from_value(inputs["targets"].clone()).map_err(|e| e.to_string())?;
            let pcap = Path::new(&env.guard.evidence_dir)
                .join(format!("capture-{}.pcap", Uuid::new_v4().simple()));
            let res = guarded_run(
                &env.guard,
                "dumpcap",
                &[
                    "-i".into(),
                    iface,
                    "-a".into(),
                    format!("duration:{secs}"),
                    "-w".into(),
                    pcap.to_string_lossy().into_owned(),
                    "-q".into(),
                ],
                &ts.targets,
                None,
                (secs + 30) as f64,
            )
            .map_err(|e| e.0)?;
            record(env, &res, "text/plain");
            if let Some(evstore) = &env.evidence {
                if pcap.exists() {
                    if let Ok(bytes) = std::fs::read(&pcap) {
                        if let Ok(ev) =
                            evstore.put(&bytes, "application/vnd.tcpdump.pcap", &res.run.id)
                        {
                            if let Some(store) = &env.store {
                                let _ = store.save_evidence(&ev);
                            }
                        }
                    }
                }
            }
            let dec = guarded_run(
                &env.guard,
                "tshark",
                &[
                    "-r".into(),
                    pcap.to_string_lossy().into_owned(),
                    "-T".into(),
                    "pdml".into(),
                    "-n".into(),
                ],
                &[],
                None,
                120.0,
            )
            .map_err(|e| e.0)?;
            let (summary, hs) =
                parse_pdml(&dec.stdout, &|ip| in_scope(env, ip)).map_err(|e| e.0)?;
            if let Some(evstore) = &env.evidence {
                let _ = evstore.put(
                    serde_json::to_string(&summary).unwrap().as_bytes(),
                    "application/json",
                    &res.run.id,
                );
            }
            let hs = stamp(hs, &res.run.id);
            let mut m = HashMap::new();
            m.insert("hosts".into(), serde_json::to_value(hs).unwrap());
            Ok(m)
        }),
    )?;

    let mut merge_in = HashMap::new();
    merge_in.insert("a".into(), RecordType::HostSet);
    merge_in.insert("b".into(), RecordType::HostSet);
    let mut merge_out = HashMap::new();
    merge_out.insert("hosts".into(), RecordType::HostSet);
    reg.glyph(
        "VULN",
        "kmerge",
        merge_in,
        merge_out,
        "compute",
        HashSet::new(),
        None,
        None,
        Arc::new(|_env, _params, inputs| {
            let a: HostSet =
                serde_json::from_value(inputs["a"].clone()).map_err(|e| e.to_string())?;
            let b: HostSet =
                serde_json::from_value(inputs["b"].clone()).map_err(|e| e.to_string())?;
            let mut m = HashMap::new();
            m.insert("hosts".into(), serde_json::to_value(a.merge(&b)).unwrap());
            Ok(m)
        }),
    )?;
    let _ = json!(null);
    Ok(())
}
