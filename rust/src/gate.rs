// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Signed exploit gate (fail closed). Offline fixtures only; no Metasploit transport.
use crate::config::Config;
use crate::error::GateError;
use crate::jsoncanon::canonical;
use crate::redact::{install_log_redaction, scrub};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_LIFETIME_S: f64 = 3600.0;
pub const CLOCK_SKEW_S: f64 = 30.0;
pub const TOKEN_VERSION: i64 = 1;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

pub fn wall_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    })
}

pub fn canonical_payload(payload: &Value) -> Vec<u8> {
    canonical(payload)
}

pub fn request_binding(module: &str, args: &Value, rhosts: &[String], scope_id: &str) -> Value {
    let mut hosts = rhosts.to_vec();
    hosts.sort();
    json!({
        "module": module,
        "args": args,
        "rhosts": hosts,
        "scope_id": scope_id,
    })
}

/// Proof that the gate passed for exactly this module/args/rhosts. Not constructible directly.
#[derive(Debug, Clone)]
pub struct Grant {
    pub module: String,
    pub args_sha256: String,
    pub rhosts: Vec<String>,
    pub scope_id: String,
    pub nonce_sha256: String,
    minted: bool,
}

impl Grant {
    /// Public constructor always fails closed (Python `__post_init__` parity).
    pub fn try_new(
        _module: impl Into<String>,
        _args_sha256: impl Into<String>,
        _rhosts: Vec<String>,
        _scope_id: impl Into<String>,
        _nonce_sha256: impl Into<String>,
    ) -> Result<Self, GateError> {
        Err(GateError::new(
            "Grant can only be issued by ExploitGate.authorize",
        ))
    }

    fn mint(
        module: String,
        args_sha256: String,
        rhosts: Vec<String>,
        scope_id: String,
        nonce_sha256: String,
    ) -> Self {
        Self {
            module,
            args_sha256,
            rhosts,
            scope_id,
            nonce_sha256,
            minted: true,
        }
    }

    pub fn matches(&self, module: &str, args: &Value, rhosts: &[String]) -> bool {
        if !self.minted {
            return false;
        }
        let mut hosts = rhosts.to_vec();
        hosts.sort();
        module == self.module
            && hex::encode(Sha256::digest(canonical(args))) == self.args_sha256
            && hosts == self.rhosts
    }
}

pub fn load_public_key(path: Option<&Path>) -> Result<VerifyingKey, GateError> {
    let Some(path) = path else {
        return Err(GateError::new(
            "no signing public key configured (VULNLAB_GATE_PUBKEY): exploit paths are closed",
        ));
    };
    let data = fs::read(path).map_err(|_| GateError::new("public key unusable: OSError"))?;
    let pem = std::str::from_utf8(&data)
        .map_err(|_| GateError::new("public key unusable: ValueError"))?;
    VerifyingKey::from_public_key_pem(pem).map_err(|_| {
        // Could be malformed or wrong type. Distinguish RSA vs garbage poorly; fail closed.
        if pem.contains("BEGIN PUBLIC KEY") {
            GateError::new("public key is not Ed25519")
        } else {
            GateError::new("public key unusable: ValueError")
        }
    })
}

pub struct ExploitGate {
    config: Config,
    now: Clock,
}

impl ExploitGate {
    pub fn new(config: Config) -> Self {
        install_log_redaction();
        Self {
            config,
            now: wall_clock(),
        }
    }

    pub fn with_clock(config: Config, now: Clock) -> Self {
        install_log_redaction();
        Self { config, now }
    }

    fn nonce_dir(&self) -> Result<PathBuf, GateError> {
        let d = self.config.state_dir.join("gate-nonces");
        fs::create_dir_all(&d).map_err(|e| GateError::new(format!("gate error: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        }
        Ok(d)
    }

    pub fn authorize(
        &self,
        token: Option<&Value>,
        module: &str,
        args: &Value,
        rhosts: &[String],
        scope_id: &str,
    ) -> Result<Grant, GateError> {
        match self.authorize_inner(token, module, args, rhosts, scope_id) {
            Ok(g) => Ok(g),
            Err(e) => {
                eprintln!(
                    "{}",
                    scrub(&format!("exploit gate refused: {e} (module={module})"))
                );
                Err(e)
            }
        }
    }

    pub fn authorize_json(
        &self,
        token_json: Option<&str>,
        module: &str,
        args: &Value,
        rhosts: &[String],
        scope_id: &str,
    ) -> Result<Grant, GateError> {
        match token_json {
            None => self.authorize(None, module, args, rhosts, scope_id),
            Some(s) => match serde_json::from_str::<Value>(s) {
                Ok(v) => self.authorize(Some(&v), module, args, rhosts, scope_id),
                Err(_) => {
                    let e = GateError::new("gate error: JSONDecodeError");
                    eprintln!("{}", scrub("exploit gate error: JSONDecodeError"));
                    Err(e)
                }
            },
        }
    }

    fn authorize_inner(
        &self,
        token: Option<&Value>,
        module: &str,
        args: &Value,
        rhosts: &[String],
        scope_id: &str,
    ) -> Result<Grant, GateError> {
        let pubk = load_public_key(self.config.gate_pubkey_path.as_deref())?;
        let Some(token) = token else {
            return Err(GateError::new("no approval token supplied"));
        };
        let obj = token
            .as_object()
            .ok_or_else(|| GateError::new("malformed token"))?;
        if obj.len() != 2 || !obj.contains_key("payload") || !obj.contains_key("signature") {
            return Err(GateError::new("malformed token"));
        }
        let payload = obj
            .get("payload")
            .ok_or_else(|| GateError::new("malformed payload"))?;
        if !payload.is_object() {
            return Err(GateError::new("malformed payload"));
        }
        let sig_b64 = obj
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GateError::new("bad signature"))?;
        let sig_bytes = STANDARD
            .decode(sig_b64)
            .map_err(|_| GateError::new("bad signature"))?;
        let sig = Signature::from_slice(&sig_bytes).map_err(|_| GateError::new("bad signature"))?;
        pubk.verify(&canonical(payload), &sig)
            .map_err(|_| GateError::new("bad signature"))?;

        let p = payload.as_object().unwrap();
        let required = [
            "v",
            "module",
            "args",
            "rhosts",
            "scope_id",
            "nonce",
            "issued_at",
            "expires_at",
        ];
        if p.len() != required.len() || required.iter().any(|k| !p.contains_key(*k)) {
            return Err(GateError::new("unexpected payload fields or version"));
        }
        if p.get("v").and_then(|v| v.as_i64()) != Some(TOKEN_VERSION) {
            return Err(GateError::new("unexpected payload fields or version"));
        }
        let iat =
            json_number(p.get("issued_at")).ok_or_else(|| GateError::new("bad timestamps"))?;
        let exp =
            json_number(p.get("expires_at")).ok_or_else(|| GateError::new("bad timestamps"))?;
        let now = (self.now)();
        if exp - iat > MAX_LIFETIME_S || exp <= iat {
            return Err(GateError::new(
                "token lifetime invalid or longer than 60 minutes",
            ));
        }
        if now > exp {
            return Err(GateError::new("token expired"));
        }
        if iat > now + CLOCK_SKEW_S {
            return Err(GateError::new("token issued in the future"));
        }
        let nonce = p
            .get("nonce")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GateError::new("nonce missing or too short"))?;
        if nonce.len() < 16 {
            return Err(GateError::new("nonce missing or too short"));
        }

        let tok_module = p.get("module").and_then(|v| v.as_str()).unwrap_or("");
        let tok_args = p.get("args").cloned().unwrap_or(Value::Null);
        let tok_rhosts: Vec<String> = p
            .get("rhosts")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let tok_scope = p.get("scope_id").and_then(|v| v.as_str()).unwrap_or("");
        let want = request_binding(module, args, rhosts, scope_id);
        let got = request_binding(tok_module, &tok_args, &tok_rhosts, tok_scope);
        if canonical(&want) != canonical(&got) {
            return Err(GateError::new(
                "token does not match requested module/args/rhosts/scope",
            ));
        }
        if rhosts.is_empty() {
            return Err(GateError::new("no targets"));
        }
        for h in rhosts {
            if let Err(exc) = self.config.policy.check_host(h) {
                return Err(GateError::new(format!(
                    "target refused by network policy: {exc}"
                )));
            }
        }

        let nonce_hash = hex::encode(Sha256::digest(nonce.as_bytes()));
        let path = self.nonce_dir()?.join(&nonce_hash);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(GateError::new("token already used (replay)"));
            }
            Err(e) => return Err(GateError::new(format!("gate error: {e}"))),
        }

        let mut sorted = rhosts.to_vec();
        sorted.sort();
        Ok(Grant::mint(
            module.to_string(),
            hex::encode(Sha256::digest(canonical(args))),
            sorted,
            scope_id.to_string(),
            nonce_hash,
        ))
    }
}

fn json_number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

pub fn require_grant(
    grant: Option<&Grant>,
    module: &str,
    args: &Value,
    rhosts: &[String],
) -> Result<(), GateError> {
    match grant {
        Some(g) if g.matches(module, args, rhosts) => Ok(()),
        _ => Err(GateError::new(
            "exploit helper requires a valid gate grant for this exact request",
        )),
    }
}

/// Test helper: mint a signed token with a dalek signing key.
#[allow(clippy::too_many_arguments)]
pub fn mint_token(
    signing: &ed25519_dalek::SigningKey,
    module: &str,
    args: Value,
    rhosts: &[String],
    scope_id: &str,
    nonce: &str,
    iat: f64,
    exp: f64,
) -> Value {
    use ed25519_dalek::Signer;
    let mut hosts = rhosts.to_vec();
    hosts.sort();
    let payload = json!({
        "v": 1,
        "module": module,
        "args": args,
        "rhosts": hosts,
        "scope_id": scope_id,
        "nonce": nonce,
        "issued_at": iat,
        "expires_at": exp,
    });
    let sig = signing.sign(&canonical(&payload));
    json!({
        "payload": payload,
        "signature": STANDARD.encode(sig.to_bytes()),
    })
}

pub fn verifying_key_pem(key: &VerifyingKey) -> String {
    use ed25519_dalek::pkcs8::EncodePublicKey;
    key.to_public_key_pem(Default::default()).expect("pem")
}
