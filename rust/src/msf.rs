// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! msfrpcd client STUB: RPC call shapes only. No real transport, no network code.
//!
//! Disabled unless VULNLAB_LAB_URL points at localhost. Every module execution
//! additionally needs a gate Grant matching the exact request. Metasploit is NOT installed here.
use crate::config::Config;
use crate::gate::{require_grant, Grant};
use crate::redact::{install_log_redaction, Secret};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsfDisabled(pub String);

impl std::fmt::Display for MsfDisabled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for MsfDisabled {}

/// transport(rpc_call) -> Any ; rpc_call = [method, *params] as in msfrpcd's msgpack API
pub type Transport = Arc<dyn Fn(&[Value]) -> Result<Value, MsfDisabled> + Send + Sync>;

fn no_transport(_call: &[Value]) -> Result<Value, MsfDisabled> {
    Err(MsfDisabled(
        "no msfrpcd transport: waiting for Roy's disposable lab VM".into(),
    ))
}

pub struct MsfRpcClient {
    config: Config,
    user: Option<String>,
    password: Option<Secret>,
    transport: Transport,
    token: Option<Secret>,
}

impl MsfRpcClient {
    pub fn new(
        config: Config,
        username: Option<String>,
        password: Option<Secret>,
        transport: Option<Transport>,
    ) -> Self {
        install_log_redaction();
        Self {
            config,
            user: username,
            password,
            transport: transport.unwrap_or_else(|| Arc::new(no_transport)),
            token: None,
        }
    }

    fn ensure_enabled(&self) -> Result<(), MsfDisabled> {
        if !self.config.lab_url_is_localhost() {
            return Err(MsfDisabled(
                "msfrpcd client disabled: VULNLAB_LAB_URL must point at localhost".into(),
            ));
        }
        Ok(())
    }

    pub fn shape_login(user: &str, password: &Secret) -> Vec<Value> {
        vec![json!("auth.login"), json!(user), json!(password.reveal())]
    }

    pub fn shape_search(kind: &str) -> Result<Vec<Value>, String> {
        if !["exploits", "auxiliary", "post", "payloads"].contains(&kind) {
            return Err("unknown module kind".into());
        }
        Ok(vec![json!(format!("module.{kind}"))])
    }

    pub fn shape_execute(token: &str, mtype: &str, name: &str, opts: &Value) -> Vec<Value> {
        vec![
            json!("module.execute"),
            json!(token),
            json!(mtype),
            json!(name),
            opts.clone(),
        ]
    }

    pub fn shape_sessions(token: &str) -> Vec<Value> {
        vec![json!("session.list"), json!(token)]
    }

    pub fn module_type(name: &str) -> String {
        name.split('/').next().unwrap_or(name).to_string()
    }

    pub fn login(&mut self) -> Result<(), MsfDisabled> {
        self.ensure_enabled()?;
        let (Some(user), Some(password)) = (&self.user, &self.password) else {
            return Err(MsfDisabled("msfrpcd credentials not configured".into()));
        };
        let res = (self.transport)(&Self::shape_login(user, password))?;
        let tok = res.get("token").and_then(|v| v.as_str()).unwrap_or("");
        if tok.is_empty() {
            return Err(MsfDisabled("login failed".into()));
        }
        self.token = Some(Secret::new(tok));
        Ok(())
    }

    pub fn list_sessions(&self) -> Result<Value, MsfDisabled> {
        self.ensure_enabled()?;
        let Some(tok) = &self.token else {
            return Err(MsfDisabled("not logged in".into()));
        };
        (self.transport)(&Self::shape_sessions(tok.reveal()))
    }

    pub fn execute(
        &self,
        module: &str,
        opts: &HashMap<String, Value>,
        grant: Option<&Grant>,
    ) -> Result<Value, String> {
        self.ensure_enabled().map_err(|e| e.0)?;
        let mtype = Self::module_type(module);
        let rhosts = Self::rhosts(opts);
        for h in &rhosts {
            self.config.policy.check_host(h).map_err(|e| e.0)?;
        }
        if rhosts.is_empty() {
            return Err(MsfDisabled("RHOSTS required".into()).0);
        }
        let args = serde_json::to_value(opts).unwrap_or(Value::Null);
        require_grant(grant, module, &args, &rhosts).map_err(|e| e.0)?;
        let Some(tok) = &self.token else {
            return Err(MsfDisabled("not logged in".into()).0);
        };
        (self.transport)(&Self::shape_execute(tok.reveal(), &mtype, module, &args)).map_err(|e| e.0)
    }

    pub fn rhosts(opts: &HashMap<String, Value>) -> Vec<String> {
        let r = opts
            .get("RHOSTS")
            .or_else(|| opts.get("RHOST"))
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string().trim_matches('"').to_string(),
            })
            .unwrap_or_default();
        r.replace(',', " ")
            .split_whitespace()
            .map(|s| s.to_string())
            .collect()
    }
}
