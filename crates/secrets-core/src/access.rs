//! `AccessEngine` — the daemon-side gate that enforces, in order (RESEARCH §5,
//! §5.1), on every privileged read:
//!
//! 1. **authorization** — caller must be allowed by [`Policy`] (default-deny);
//! 2. **approval mode** — `never` (silent), `cached(d)` (one prompt, reused for
//!    `d` seconds via the injected [`Clock`]), or `always` (prompt every time);
//! 3. **decrypt** — only then does the [`Vault`] unwrap + decrypt.
//!
//! Every attempt (allowed or denied) is appended to an in-memory audit log.
//! Transport (the Unix socket) wraps this in Phase 2; the engine itself is pure
//! and fully testable with the testkit fakes + `FakeClock`.

use crate::{
    Clock, Error, Result,
    approval::ApprovalProvider,
    backend::SecretBackend,
    caller::CallerIdentity,
    policy::Policy,
    secret::{ApprovalMode, SecretName},
};
use std::{collections::HashMap, sync::Mutex};
use zeroize::Zeroizing;

/// One recorded access attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub op: &'static str,
    pub secret: String,
    pub caller: String,
    pub allowed: bool,
    pub at_unix: u64,
}

pub struct AccessEngine {
    backend: Box<dyn SecretBackend>,
    approval: Box<dyn ApprovalProvider>,
    policy: Policy,
    clock: Box<dyn Clock>,
    /// (code_id, secret) → last-approved unix time, for `Cached` mode.
    approved_at: Mutex<HashMap<(String, String), u64>>,
    audit: Mutex<Vec<AuditEntry>>,
}

impl AccessEngine {
    pub fn new(
        backend: impl SecretBackend + 'static,
        approval: Box<dyn ApprovalProvider>,
        policy: Policy,
        clock: Box<dyn Clock>,
    ) -> Self {
        Self {
            backend: Box::new(backend),
            approval,
            policy,
            clock,
            approved_at: Mutex::new(HashMap::new()),
            audit: Mutex::new(Vec::new()),
        }
    }

    pub fn policy_mut(&mut self) -> &mut Policy {
        &mut self.policy
    }

    /// Authorize + approve + decrypt the secret named `name` for `caller`.
    pub fn get(&self, name: &str, caller: &CallerIdentity) -> Result<Zeroizing<Vec<u8>>> {
        if !self.policy.is_allowed(name, caller) {
            self.record("get", name, caller, false);
            return Err(Error::CallerRejected(format!(
                "{} is not authorized to read `{name}`",
                caller.display_name
            )));
        }

        let mode = self
            .policy
            .approval_mode_for(name, self.backend.approval_mode(name)?);

        if let Err(e) = self.enforce_approval(name, caller, mode) {
            self.record("get", name, caller, false);
            return Err(e);
        }

        let value = self.backend.get(name)?;
        self.record("get", name, caller, true);
        Ok(value)
    }

    /// Store a secret. Management op — requires a trusted (first-party) caller.
    pub fn set(
        &self,
        name: &str,
        value: &[u8],
        mode: ApprovalMode,
        caller: &CallerIdentity,
    ) -> Result<()> {
        self.require_trusted(caller, "set", name)?;
        self.backend.set(name, value, mode)?;
        self.record("set", name, caller, true);
        Ok(())
    }

    /// Change a secret's allow setting (approval mode). Management op — requires a
    /// trusted caller. Does not decrypt the value.
    pub fn set_approval(
        &self,
        name: &str,
        mode: ApprovalMode,
        caller: &CallerIdentity,
    ) -> Result<()> {
        self.require_trusted(caller, "set-approval", name)?;
        self.backend.set_approval_mode(name, mode)?;
        self.record("set-approval", name, caller, true);
        Ok(())
    }

    /// Read a secret's current allow setting. Management op — requires a trusted
    /// caller. Does not decrypt the value or trigger a presence prompt.
    pub fn approval_mode_of(&self, name: &str, caller: &CallerIdentity) -> Result<ApprovalMode> {
        self.require_trusted(caller, "approval-of", name)?;
        self.backend.approval_mode(name)
    }

    /// List secret names. Management op — requires a trusted caller.
    pub fn list(&self, caller: &CallerIdentity) -> Result<Vec<SecretName>> {
        self.require_trusted(caller, "list", "*")?;
        self.record("list", "*", caller, true);
        self.backend.list()
    }

    /// Delete a secret. Management op — requires a trusted caller.
    pub fn delete(&self, name: &str, caller: &CallerIdentity) -> Result<()> {
        self.require_trusted(caller, "delete", name)?;
        self.backend.delete(name)?;
        self.record("delete", name, caller, true);
        Ok(())
    }

    /// Whether `caller` is a trusted first-party identity (may manage secrets and
    /// profiles). Exposed so the daemon can gate non-secret management ops.
    pub fn is_trusted(&self, caller: &CallerIdentity) -> bool {
        self.policy.is_trusted(caller)
    }

    fn require_trusted(&self, caller: &CallerIdentity, op: &'static str, name: &str) -> Result<()> {
        if self.policy.is_trusted(caller) {
            Ok(())
        } else {
            self.record(op, name, caller, false);
            Err(Error::CallerRejected(format!(
                "{} is not a trusted caller for `{op}`",
                caller.display_name
            )))
        }
    }

    fn enforce_approval(
        &self,
        name: &str,
        caller: &CallerIdentity,
        mode: ApprovalMode,
    ) -> Result<()> {
        match mode {
            ApprovalMode::Never => Ok(()),
            ApprovalMode::Always => self.approval.require_approval(&reason(caller, name)),
            ApprovalMode::Cached { seconds } => {
                let key = (caller.code_id.clone().unwrap_or_default(), name.to_string());
                let now = self.clock.now_unix();
                {
                    let cache = self.approved_at.lock().unwrap();
                    if let Some(&last) = cache.get(&key) {
                        if now.saturating_sub(last) < seconds {
                            return Ok(()); // still within the reuse window
                        }
                    }
                }
                self.approval.require_approval(&reason(caller, name))?;
                self.approved_at.lock().unwrap().insert(key, now);
                Ok(())
            }
        }
    }

    fn record(&self, op: &'static str, secret: &str, caller: &CallerIdentity, allowed: bool) {
        self.audit.lock().unwrap().push(AuditEntry {
            op,
            secret: secret.to_string(),
            caller: caller.display_name.clone(),
            allowed,
            at_unix: self.clock.now_unix(),
        });
    }

    /// Snapshot of the audit log (for the daemon's audit viewer / tests).
    pub fn audit_log(&self) -> Vec<AuditEntry> {
        self.audit.lock().unwrap().clone()
    }
}

/// Presence-prompt reason. On macOS this is shown after an OS-supplied
/// "<app> is trying to " prefix, so it must read as a verb phrase completing
/// that sentence (it reads fine standalone on a TTY prompt too).
fn reason(caller: &CallerIdentity, secret: &str) -> String {
    format!(
        "use secret \"{secret}\" on behalf of \"{}\"",
        caller.display_name
    )
}
