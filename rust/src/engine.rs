// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Minimal typed workspace used by the Step 1 validator / run_workflow path.
use crate::schema::RecordType;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceState {
    Idle,
    Running,
    Complete,
    Error,
}

pub type GlyphFn =
    Box<dyn Fn(&HashMap<String, Value>) -> Result<HashMap<String, Value>, String> + Send>;

pub struct GlyphNode {
    pub id: String,
    pub inputs: HashMap<String, RecordType>,
    pub outputs: HashMap<String, RecordType>,
    pub values_in: HashMap<String, Value>,
    pub values_out: HashMap<String, Value>,
    pub func: GlyphFn,
}

pub struct VulnWorkspace {
    pub nodes: HashMap<String, GlyphNode>,
    pub connections: Vec<(String, String, String, String)>, // out_node, out_port, in_node, in_port
    pub error: Option<String>,
    pub state: WorkspaceState,
    pub spec_sha256: String,
    pub max_concurrency: usize,
}

impl VulnWorkspace {
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            nodes: HashMap::new(),
            connections: Vec::new(),
            error: None,
            state: WorkspaceState::Idle,
            spec_sha256: String::new(),
            max_concurrency,
        }
    }

    pub fn connect(
        &mut self,
        out_node: &str,
        out_port: &str,
        in_node: &str,
        in_port: &str,
    ) -> Result<(), String> {
        let ot = self
            .nodes
            .get(out_node)
            .and_then(|n| n.outputs.get(out_port))
            .copied();
        let it = self
            .nodes
            .get(in_node)
            .and_then(|n| n.inputs.get(in_port))
            .copied();
        match (ot, it) {
            (Some(ot), Some(it)) if ot.is_subclass_of(it) => {
                self.connections.push((
                    out_node.into(),
                    out_port.into(),
                    in_node.into(),
                    in_port.into(),
                ));
                Ok(())
            }
            (Some(ot), Some(it)) => Err(format!(
                "cannot connect {out_node}.{out_port} ({}) to {in_node}.{in_port} ({})",
                ot.name(),
                it.name()
            )),
            _ => Err("unknown port".into()),
        }
    }

    pub fn run(&mut self) -> bool {
        self.error = None;
        self.state = WorkspaceState::Running;
        let mut incoming: HashMap<String, usize> =
            self.nodes.keys().map(|k| (k.clone(), 0)).collect();
        for (_, _, inn, _) in &self.connections {
            *incoming.get_mut(inn).unwrap() += 1;
        }
        let mut ready: VecDeque<String> = incoming
            .iter()
            .filter(|(_, c)| **c == 0)
            .map(|(k, _)| k.clone())
            .collect();
        let mut done = 0usize;
        while let Some(id) = ready.pop_front() {
            // gather inputs
            let mut vals = HashMap::new();
            for (on, op, inn, ip) in &self.connections {
                if inn == &id {
                    if let Some(v) = self
                        .nodes
                        .get(on)
                        .and_then(|n| n.values_out.get(op))
                        .cloned()
                    {
                        vals.insert(ip.clone(), v);
                    }
                }
            }
            let result = {
                let node = self.nodes.get(&id).unwrap();
                (node.func)(&vals)
            };
            match result {
                Ok(out) => {
                    if let Some(node) = self.nodes.get_mut(&id) {
                        node.values_in = vals;
                        node.values_out = out;
                    }
                }
                Err(e) => {
                    self.error = Some(e);
                    self.state = WorkspaceState::Error;
                    return false;
                }
            }
            done += 1;
            for (on, _, inn, _) in &self.connections {
                if on == &id {
                    if let Some(c) = incoming.get_mut(inn) {
                        *c -= 1;
                        if *c == 0 {
                            ready.push_back(inn.clone());
                        }
                    }
                }
            }
        }
        if done != self.nodes.len() {
            self.error = Some("workspace stalled".into());
            self.state = WorkspaceState::Error;
            return false;
        }
        self.state = WorkspaceState::Complete;
        true
    }
}
