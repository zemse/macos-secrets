//! Authorization policy (RESEARCH §5): which verified callers may read which
//! secret, plus an optional per-secret approval-mode override. **Default-deny**:
//! an unknown caller or an unlisted secret is refused.

use crate::{caller::CallerIdentity, secret::ApprovalMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Per-secret authorization rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Rule {
    /// `code_id`s allowed to read this secret.
    pub allowed_code_ids: Vec<String>,
    /// If set, overrides the record's own approval mode.
    pub approval_override: Option<ApprovalMode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    rules: HashMap<String, Rule>,
    /// Callers trusted for every secret (e.g. our own first-party CLI).
    trusted_code_ids: Vec<String>,
}

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a `code_id` as first-party (allowed for all secrets).
    pub fn trust(&mut self, code_id: impl Into<String>) {
        let id = code_id.into();
        if !self.trusted_code_ids.contains(&id) {
            self.trusted_code_ids.push(id);
        }
    }

    /// Grant `code_id` access to `secret`.
    pub fn allow(&mut self, secret: impl Into<String>, code_id: impl Into<String>) {
        let rule = self.rules.entry(secret.into()).or_default();
        let id = code_id.into();
        if !rule.allowed_code_ids.contains(&id) {
            rule.allowed_code_ids.push(id);
        }
    }

    /// Revoke `code_id`'s access to `secret`.
    pub fn revoke(&mut self, secret: &str, code_id: &str) {
        if let Some(rule) = self.rules.get_mut(secret) {
            rule.allowed_code_ids.retain(|c| c != code_id);
        }
    }

    pub fn set_approval_override(&mut self, secret: impl Into<String>, mode: ApprovalMode) {
        self.rules
            .entry(secret.into())
            .or_default()
            .approval_override = Some(mode);
    }

    /// Authorization decision (default-deny).
    pub fn is_allowed(&self, secret: &str, caller: &CallerIdentity) -> bool {
        let Some(code_id) = caller.code_id.as_ref() else {
            return false; // unverifiable caller is never authorized
        };
        if self.trusted_code_ids.contains(code_id) {
            return true;
        }
        self.rules
            .get(secret)
            .is_some_and(|r| r.allowed_code_ids.contains(code_id))
    }

    /// Whether `caller` is a trusted first-party identity (may manage secrets).
    pub fn is_trusted(&self, caller: &CallerIdentity) -> bool {
        caller
            .code_id
            .as_ref()
            .is_some_and(|c| self.trusted_code_ids.contains(c))
    }

    /// Effective approval mode: a policy override wins over the record's mode.
    pub fn approval_mode_for(&self, secret: &str, record_mode: ApprovalMode) -> ApprovalMode {
        self.rules
            .get(secret)
            .and_then(|r| r.approval_override)
            .unwrap_or(record_mode)
    }
}
