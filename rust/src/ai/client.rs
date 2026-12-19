// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! OpenAI-compatible advisory client. Tests and CI use the mock path.
//! Live calls, when opted in, are loopback HTTP only and never target a scan host.
use crate::ai::config::{require_loopback_endpoint, AiConfig, AiError};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static OUTBOUND_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static LOOPBACK_CONNECTS: AtomicUsize = AtomicUsize::new(0);

pub fn outbound_attempts() -> usize {
    OUTBOUND_ATTEMPTS.load(Ordering::SeqCst)
}

pub fn loopback_connects() -> usize {
    LOOPBACK_CONNECTS.load(Ordering::SeqCst)
}

pub fn reset_network_counters() {
    OUTBOUND_ATTEMPTS.store(0, Ordering::SeqCst);
    LOOPBACK_CONNECTS.store(0, Ordering::SeqCst);
}

pub const SYSTEM_PROMPT: &str = "You are an advisory assistant for cantata-vulnlab, a lab-only \
authorized-use assessment toolbox. Summarize stored findings, explain fail-closed refusals, \
narrate audit logs, or draft report text for human review. Never recommend starting a scan, \
spawning a subprocess, invoking Metasploit, performing a network action, weakening network \
policy or ROE, or bypassing the signed exploit gate. Do not provide exploit steps.";

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

pub trait AdvisoryClient {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, AiError>;
}

pub struct MockClient {
    pub prefix: String,
}

impl Default for MockClient {
    fn default() -> Self {
        Self {
            prefix: "MOCK".into(),
        }
    }
}

impl AdvisoryClient for MockClient {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, AiError> {
        let user = messages
            .iter()
            .rev()
            .find(|m| m.role == "user")
            .map(|m| m.content.as_str())
            .unwrap_or("");
        Ok(format!("{}: {}", self.prefix, truncate(user, 1200)))
    }
}

pub struct LoopbackClient {
    pub base_url: String,
    pub api_key: Option<String>,
    pub model: String,
}

impl AdvisoryClient for LoopbackClient {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, AiError> {
        let (host, port, path) = require_loopback_endpoint(&self.base_url)?;
        let mut url_path = path;
        if url_path == "/" {
            url_path = "/v1/chat/completions".into();
        } else if !url_path.ends_with("/chat/completions") {
            url_path = format!("{}/v1/chat/completions", url_path.trim_end_matches('/'));
        }
        let payload = json!({
            "model": self.model,
            "messages": messages.iter().map(|m| json!({"role": m.role, "content": m.content})).collect::<Vec<_>>(),
            "temperature": 0
        });
        let body = serde_json::to_string(&payload).map_err(|e| AiError::new(e.to_string()))?;
        let raw = http_post_loopback(&host, port, &url_path, &body, self.api_key.as_deref())?;
        let v: Value = serde_json::from_str(&raw).map_err(|e| AiError::new(e.to_string()))?;
        v.pointer("/choices/0/message/content")
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| AiError::new("OpenAI-compatible response missing message content"))
    }
}

/// Deterministic local advisory text used when no mock/live client is selected.
pub struct LocalClient;

impl AdvisoryClient for LocalClient {
    fn complete(&self, messages: &[ChatMessage]) -> Result<String, AiError> {
        let user = messages
            .iter()
            .rev()
            .find(|m| m.role == "user")
            .map(|m| m.content.as_str())
            .unwrap_or("");
        Ok(truncate(user, 4000))
    }
}

pub fn client_for(cfg: &AiConfig) -> Result<Box<dyn AdvisoryClient>, AiError> {
    cfg.require_enabled()?;
    if cfg.mock {
        return Ok(Box::new(MockClient::default()));
    }
    if let Some(url) = cfg.base_url.as_deref() {
        require_loopback_endpoint(url)?;
        return Ok(Box::new(LoopbackClient {
            base_url: url.to_string(),
            api_key: cfg.api_key.clone(),
            model: cfg.model.clone(),
        }));
    }
    Ok(Box::new(LocalClient))
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

fn http_post_loopback(
    host: &str,
    port: u16,
    path: &str,
    body: &str,
    api_key: Option<&str>,
) -> Result<String, AiError> {
    if !crate::ai::config::host_is_loopback(host) {
        OUTBOUND_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
        return Err(AiError::new("non-loopback AI connect refused"));
    }
    LOOPBACK_CONNECTS.fetch_add(1, Ordering::SeqCst);
    let addr = format!("{host}:{port}");
    let mut last_err = AiError::new("loopback AI endpoint unreachable");
    let addrs = addr
        .to_socket_addrs()
        .map_err(|e| AiError::new(e.to_string()))?;
    let mut stream = None;
    for sa in addrs {
        if !sa.ip().is_loopback() {
            OUTBOUND_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
            return Err(AiError::new("resolved AI address is not loopback"));
        }
        match TcpStream::connect_timeout(&sa, Duration::from_secs(2)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = AiError::new(e.to_string()),
        }
    }
    let mut stream = stream.ok_or(last_err)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| AiError::new(e.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| AiError::new(e.to_string()))?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(k) = api_key {
        req.push_str(&format!("Authorization: Bearer {k}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| AiError::new(e.to_string()))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| AiError::new(e.to_string()))?;
    let text = String::from_utf8_lossy(&buf);
    let (_head, rest) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| AiError::new("malformed HTTP response from AI endpoint"))?;
    Ok(rest.to_string())
}

pub fn complete_advisory(cfg: &AiConfig, user_prompt: &str) -> Result<String, AiError> {
    let client = client_for(cfg)?;
    client.complete(&[
        ChatMessage {
            role: "system".into(),
            content: SYSTEM_PROMPT.into(),
        },
        ChatMessage {
            role: "user".into(),
            content: user_prompt.into(),
        },
    ])
}
