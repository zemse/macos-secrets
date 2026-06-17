//! `secrets-gui` AppKit shell (Phase 6). macOS-only; compile-checked but its
//! runtime needs a GUI session (out of CI scope). The full window/delegate UI
//! over the daemon IPC builds on the pure `secrets_gui` view-model.

#[cfg(target_os = "macos")]
fn main() {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::MainThreadMarker;

    let mtm = MainThreadMarker::new().expect("secrets-gui must run on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);

    eprintln!(
        "secrets-gui: AppKit shell up (Phase 6 — full UI pending). material={:?}",
        secrets_gui::glass_choice(26)
    );
    // A complete app builds the window + delegate here and calls `app.run()`.
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("secrets-gui is macOS-only; use the `secrets` CLI or TUI here");
    std::process::exit(1);
}
