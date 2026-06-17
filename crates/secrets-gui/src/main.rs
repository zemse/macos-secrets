//! `secrets-gui` — AppKit GUI in Rust via objc2 (Phase 6, RESEARCH §10.1).
//! macOS-only; on other targets it compiles to a stub so the workspace still
//! builds everywhere (the cross-platform invariant).

#[cfg(target_os = "macos")]
fn main() {
    println!(
        "secrets-gui {} — AppKit GUI lands in Phase 6",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("secrets-gui is macOS-only");
    std::process::exit(1);
}
