// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Run environment shared by glyphs in one workspace run.
use crate::error::NoRunEnv;
use crate::guarded::GuardContext;
use crate::nvd::NvdLookup;
use crate::store::{EvidenceStore, Store};
use chrono::{DateTime, Utc};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub type NowFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
pub type NvdHandle = Arc<Mutex<dyn NvdLookup + Send>>;

#[derive(Clone)]
pub struct RunEnv {
    pub guard: Arc<GuardContext>,
    pub store: Option<Arc<Store>>,
    pub evidence: Option<Arc<EvidenceStore>>,
    pub nvd: Option<NvdHandle>,
    pub kev: HashSet<String>,
    pub epss: HashMap<String, f64>,
    pub out_dir: PathBuf,
    pub now: Option<NowFn>,
}

impl RunEnv {
    pub fn new(guard: GuardContext) -> Self {
        Self {
            guard: Arc::new(guard),
            store: None,
            evidence: None,
            nvd: None,
            kev: HashSet::new(),
            epss: HashMap::new(),
            out_dir: PathBuf::from("state/reports"),
            now: None,
        }
    }
}

thread_local! {
    static ENV: RefCell<Option<RunEnv>> = const { RefCell::new(None) };
}

pub fn current_env() -> Result<RunEnv, NoRunEnv> {
    ENV.with(|e| {
        e.borrow().clone().ok_or_else(|| {
            NoRunEnv("no run environment: NET/VULN glyphs can only run inside run_env()".into())
        })
    })
}

pub struct RunEnvGuard {
    prev: Option<RunEnv>,
}

impl Drop for RunEnvGuard {
    fn drop(&mut self) {
        ENV.with(|e| {
            *e.borrow_mut() = self.prev.take();
        });
    }
}

pub fn run_env(env: RunEnv) -> RunEnvGuard {
    let prev = ENV.with(|e| e.borrow_mut().replace(env));
    RunEnvGuard { prev }
}
