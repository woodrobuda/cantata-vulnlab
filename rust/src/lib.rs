// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! cantata-vulnlab Step 1: core defensive/governance foundation.
//!
//! AUTHORIZED AND RESPONSIBLE USE ONLY. Lab-only by default (localhost).
//! Fail-closed scope, network policy, signed ROE, and Ed25519 exploit-gate
//! verification. Offline fixtures only; no live network client and no Metasploit.

pub mod audit;
pub mod config;
pub mod engine;
pub mod error;
pub mod gate;
pub mod guarded;
pub mod jsoncanon;
pub mod netpolicy;
pub mod ratelimit;
pub mod redact;
pub mod registry;
pub mod runtime;
pub mod schema;
pub mod scope;
pub mod store;
pub mod validate;

pub use error::*;
