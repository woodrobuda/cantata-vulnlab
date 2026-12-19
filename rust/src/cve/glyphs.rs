// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
use crate::cve::correlate::correlate;
use crate::registry::GuardedRegistry;
use crate::schema::{FindingSet, HostSet, RecordType};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub fn register(reg: &mut GuardedRegistry) -> Result<(), crate::error::RegistryGuardError> {
    let mut inputs = HashMap::new();
    inputs.insert("hosts".into(), RecordType::HostSet);
    let mut outputs = HashMap::new();
    outputs.insert("findings".into(), RecordType::FindingSet);
    reg.glyph(
        "VULN",
        "kcve",
        inputs,
        outputs,
        "compute",
        HashSet::new(),
        None,
        None,
        Arc::new(|env, _params, inputs| {
            let Some(nvd) = &env.nvd else {
                return Err(
                    "kcve needs an NvdService (mock/recorded fixtures offline; live NVD needs Roy's OK)"
                        .into(),
                );
            };
            let hosts: HostSet =
                serde_json::from_value(inputs["hosts"].clone()).map_err(|e| e.to_string())?;
            let mut guard = nvd.lock().unwrap();
            let fs = correlate(&hosts, &mut *guard, &env.kev, &env.epss)?;
            if let Some(store) = &env.store {
                let _ = store.save_findings(&fs);
            }
            let mut m = HashMap::new();
            m.insert("findings".into(), serde_json::to_value(&fs).unwrap());
            Ok(m)
        }),
    )?;
    let _ = FindingSet::default();
    Ok(())
}
