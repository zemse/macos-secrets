//! Access-engine behaviour: authorization (default-deny) + approval modes
//! (never / cached / always) driven by a fake clock + scripted approver.

use secrets_core::{AccessEngine, ApprovalMode, Policy, Vault};
use secrets_testkit::{
    FakeClock, ScriptedApprovalProvider, SeededRng, TestCustodian, anonymous_caller, caller,
};
use std::sync::Arc;

const APP: &str = "code:com.example.app";

/// Build an engine over an in-memory vault, with `app` granted access to `secret`.
fn engine_with(
    approval: ScriptedApprovalProvider,
    clock: Arc<FakeClock>,
    secret: &str,
    mode: ApprovalMode,
) -> AccessEngine {
    let rng = SeededRng::arc(1);
    let vault = Vault::new(
        Box::new(secrets_testkit::InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    vault.set(secret, b"s3cr3t", mode).unwrap();

    let mut policy = Policy::new();
    policy.allow(secret, APP);

    // AccessEngine wants Box<dyn Clock>; wrap the shared FakeClock.
    struct SharedClock(Arc<FakeClock>);
    impl secrets_core::Clock for SharedClock {
        fn now_unix(&self) -> u64 {
            self.0.now_unix()
        }
    }
    AccessEngine::new(
        vault,
        Box::new(approval),
        policy,
        Box::new(SharedClock(clock)),
    )
}

#[test]
fn unauthorized_caller_is_denied_before_any_prompt() {
    let clock = Arc::new(FakeClock::new(1000));
    let eng = engine_with(
        ScriptedApprovalProvider::always_approve(),
        clock,
        "db",
        ApprovalMode::Always,
    );
    // A caller with a different code id.
    let err = eng.get("db", &caller("evil", "code:com.evil")).unwrap_err();
    assert!(matches!(err, secrets_core::Error::CallerRejected(_)));
    // Audit recorded a denial.
    let log = eng.audit_log();
    assert_eq!(log.len(), 1);
    assert!(!log[0].allowed);
}

#[test]
fn anonymous_caller_is_denied() {
    let clock = Arc::new(FakeClock::new(0));
    let eng = engine_with(
        ScriptedApprovalProvider::always_approve(),
        clock,
        "db",
        ApprovalMode::Never,
    );
    assert!(eng.get("db", &anonymous_caller("mystery")).is_err());
}

#[test]
fn never_mode_does_not_prompt() {
    let clock = Arc::new(FakeClock::new(0));
    // Provider that would DENY if ever called — proves it is not called.
    let eng = engine_with(
        ScriptedApprovalProvider::always_deny(),
        clock,
        "db",
        ApprovalMode::Never,
    );
    // No handle to the provider after move; assert the read still succeeds.
    assert_eq!(&eng.get("db", &caller("app", APP)).unwrap()[..], b"s3cr3t");
}

#[test]
fn always_mode_prompts_every_time() {
    let rng = SeededRng::arc(1);
    let vault = Vault::new(
        Box::new(secrets_testkit::InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    vault.set("db", b"s3cr3t", ApprovalMode::Always).unwrap();
    let mut policy = Policy::new();
    policy.allow("db", APP);

    let approval = Arc::new(ScriptedApprovalProvider::always_approve());
    struct Shared(Arc<ScriptedApprovalProvider>);
    impl secrets_core::ApprovalProvider for Shared {
        fn id(&self) -> &'static str {
            "shared"
        }
        fn require_approval(&self, r: &str) -> secrets_core::Result<()> {
            self.0.require_approval(r)
        }
    }
    let eng = AccessEngine::new(
        vault,
        Box::new(Shared(approval.clone())),
        policy,
        Box::new(secrets_core::SystemClock),
    );

    let app = caller("app", APP);
    for _ in 0..3 {
        eng.get("db", &app).unwrap();
    }
    assert_eq!(approval.call_count(), 3, "always → one prompt per read");
}

#[test]
fn cached_mode_reuses_then_reprompts_after_expiry() {
    let clock = Arc::new(FakeClock::new(1000));
    let rng = SeededRng::arc(1);
    let vault = Vault::new(
        Box::new(secrets_testkit::InMemoryStore::new()),
        vec![Box::new(TestCustodian::new(rng.clone()))],
        rng,
    )
    .unwrap();
    vault
        .set("db", b"s3cr3t", ApprovalMode::Cached { seconds: 60 })
        .unwrap();
    let mut policy = Policy::new();
    policy.allow("db", APP);

    let approval = Arc::new(ScriptedApprovalProvider::always_approve());
    struct Shared(Arc<ScriptedApprovalProvider>);
    impl secrets_core::ApprovalProvider for Shared {
        fn id(&self) -> &'static str {
            "shared"
        }
        fn require_approval(&self, r: &str) -> secrets_core::Result<()> {
            self.0.require_approval(r)
        }
    }
    struct SharedClock(Arc<FakeClock>);
    impl secrets_core::Clock for SharedClock {
        fn now_unix(&self) -> u64 {
            self.0.now_unix()
        }
    }
    let eng = AccessEngine::new(
        vault,
        Box::new(Shared(approval.clone())),
        policy,
        Box::new(SharedClock(clock.clone())),
    );

    let app = caller("app", APP);
    eng.get("db", &app).unwrap(); // prompt #1
    eng.get("db", &app).unwrap(); // within window → reuse
    clock.advance(30);
    eng.get("db", &app).unwrap(); // still within 60s → reuse
    assert_eq!(approval.call_count(), 1);

    clock.advance(31); // now 61s since first approval → expired
    eng.get("db", &app).unwrap(); // prompt #2
    assert_eq!(approval.call_count(), 2);
}

#[test]
fn denied_approval_blocks_read_and_is_audited() {
    let clock = Arc::new(FakeClock::new(0));
    let eng = engine_with(
        ScriptedApprovalProvider::always_deny(),
        clock,
        "db",
        ApprovalMode::Always,
    );
    let app = caller("app", APP);
    assert!(matches!(
        eng.get("db", &app),
        Err(secrets_core::Error::ApprovalDenied)
    ));
    let log = eng.audit_log();
    assert_eq!(log.len(), 1);
    assert!(!log[0].allowed, "denied approval is audited as not-allowed");
}
