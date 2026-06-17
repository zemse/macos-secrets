//! `secretsd` — the broker daemon (Phase 2). Owns the encrypted store and vends
//! secrets over a Unix socket, verifying each caller and enforcing approval
//! modes. Phase 0: prints status.

fn main() {
    println!(
        "secretsd {} (platform: {}, protocol: {}) — daemon lands in Phase 2",
        env!("CARGO_PKG_VERSION"),
        secrets_platform::platform_name(),
        secrets_proto::PROTOCOL_VERSION,
    );
}
