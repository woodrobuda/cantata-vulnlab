// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct PolicyError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct ScopeError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct GateError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct AuditError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct StoreError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct RateLimited(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct GuardDenied(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct ToolMissing(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct RegistryGuardError(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct NoRunEnv(pub String);

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{}", .0.join("; "))]
pub struct PolicyViolation(pub Vec<String>);

impl PolicyError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl ScopeError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl GateError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl AuditError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl StoreError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl RateLimited {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl GuardDenied {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl RegistryGuardError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
impl NoRunEnv {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
