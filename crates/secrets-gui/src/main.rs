//! `secrets-gui` — AppKit window over the daemon IPC (Phase 6). macOS-only.
//!
//! A real, runnable window: connects to `secretsd`, lists secret names in a
//! pop-up, and a **Reveal** button fetches the selected value (which triggers the
//! daemon's Touch ID approval) and shows it; **Copy** puts it on the pasteboard.
//! The background uses [`secrets_gui::glass_choice`] to decide Liquid Glass vs the
//! `NSVisualEffectView` fallback (we instantiate the always-available
//! `NSVisualEffectView`; the Liquid-Glass class is gated behind macOS 26).

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("secrets-gui is macOS-only; use the `secrets` CLI or TUI here");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
fn main() {
    macos::run();
}

#[cfg(target_os = "macos")]
mod macos {
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{DefinedClass, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSButton, NSColor,
        NSPasteboard, NSPasteboardTypeString, NSPopUpButton, NSTextField,
        NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectView, NSWindow,
        NSWindowStyleMask,
    };
    use objc2_foundation::{MainThreadMarker, NSPoint, NSRect, NSSize, NSString};
    use secrets_proto::{Client, Request, Response, default_socket_path, parse_allow};

    /// Allow-mode choices shown in the GUI dropdown (last is `custom`).
    const ALLOW_CHOICES: &[&str] = &[
        "ask", "never", "1m", "5m", "30m", "1hr", "4hr", "8hr", "custom",
    ];

    /// Map a dropdown choice (+ the custom field) to a `parse_allow` spec string.
    fn allow_spec(choice: &str, custom: &str) -> String {
        match choice {
            "1hr" => "1h".into(),
            "4hr" => "4h".into(),
            "8hr" => "8h".into(),
            "custom" => custom.trim().to_string(),
            other => other.to_string(), // ask / never / 1m / 5m / 30m
        }
    }

    /// One blocking request/response to the daemon, after verifying it's our
    /// genuine signed daemon (mutual auth — don't reveal/manage against an impostor).
    fn daemon(req: Request) -> Result<Response, String> {
        let mut c = Client::connect(default_socket_path()).map_err(|e| format!("connect: {e}"))?;
        let verifier =
            secrets_platform::default_caller_verifier().map_err(|e| format!("verifier: {e}"))?;
        verifier
            .verify(c.as_fd())
            .map_err(|e| format!("untrusted daemon: {e}"))?;
        c.request(&req).map_err(|e| format!("ipc: {e}"))
    }

    struct Ivars {
        popup: Retained<NSPopUpButton>,
        value: Retained<NSTextField>,
        status: Retained<NSTextField>,
        allow: Retained<NSPopUpButton>,
        custom: Retained<NSTextField>,
    }

    define_class!(
        #[unsafe(super(objc2::runtime::NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "SecretsController"]
        #[ivars = Ivars]
        struct Controller;

        impl Controller {
            #[unsafe(method(refresh:))]
            fn refresh(&self, _sender: Option<&AnyObject>) {
                self.do_refresh();
            }

            #[unsafe(method(reveal:))]
            fn reveal(&self, _sender: Option<&AnyObject>) {
                self.do_reveal();
            }

            #[unsafe(method(copyValue:))]
            fn copy_value(&self, _sender: Option<&AnyObject>) {
                self.do_copy();
            }

            #[unsafe(method(applyAllow:))]
            fn apply_allow(&self, _sender: Option<&AnyObject>) {
                self.do_apply_allow();
            }
        }
    );

    impl Controller {
        /// Reload the secret-name list from the daemon into the pop-up.
        fn do_refresh(&self) {
            let iv = self.ivars();
            match daemon(Request::List) {
                Ok(Response::Names(names)) => {
                    iv.popup.removeAllItems();
                    for n in &names {
                        iv.popup.addItemWithTitle(&NSString::from_str(n));
                    }
                    self.set_status(&format!("{} secrets", names.len()));
                }
                Ok(Response::Error(e)) => self.set_status(&format!("daemon: {e}")),
                Ok(_) => self.set_status("unexpected daemon reply"),
                Err(e) => self.set_status(&e),
            }
        }

        /// Fetch the selected secret (prompts Touch ID via the daemon) and show it.
        fn do_reveal(&self) {
            let iv = self.ivars();
            let Some(title) = iv.popup.titleOfSelectedItem() else {
                self.set_status("no secret selected");
                return;
            };
            let name = title.to_string();
            match daemon(Request::Get { name }) {
                Ok(Response::Value(v)) => {
                    let s = String::from_utf8_lossy(&v).into_owned();
                    iv.value.setStringValue(&NSString::from_str(&s));
                    self.set_status("revealed");
                }
                Ok(Response::Error(e)) => self.set_status(&format!("denied: {e}")),
                Ok(_) => self.set_status("unexpected daemon reply"),
                Err(e) => self.set_status(&e),
            }
        }

        /// Copy the currently revealed value to the pasteboard.
        fn do_copy(&self) {
            let value = self.ivars().value.stringValue();
            unsafe {
                let pb = NSPasteboard::generalPasteboard();
                pb.clearContents();
                pb.setString_forType(&value, NSPasteboardTypeString);
            }
            self.set_status("copied to clipboard");
        }

        /// Apply the chosen allow mode to the selected secret (no value change).
        fn do_apply_allow(&self) {
            let iv = self.ivars();
            let Some(name) = iv.popup.titleOfSelectedItem() else {
                self.set_status("no secret selected");
                return;
            };
            let choice = iv
                .allow
                .titleOfSelectedItem()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "ask".into());
            let custom = iv.custom.stringValue().to_string();
            let spec = allow_spec(&choice, &custom);
            let approval = match parse_allow(&spec) {
                Ok(a) => a,
                Err(e) => {
                    self.set_status(&e);
                    return;
                }
            };
            match daemon(Request::SetApproval {
                name: name.to_string(),
                approval,
            }) {
                Ok(Response::Ok) => self.set_status(&format!("allow set: {} → {spec}", name)),
                Ok(Response::Error(e)) => self.set_status(&format!("error: {e}")),
                Ok(_) => self.set_status("unexpected daemon reply"),
                Err(e) => self.set_status(&e),
            }
        }

        fn set_status(&self, msg: &str) {
            self.ivars().status.setStringValue(&NSString::from_str(msg));
        }
    }

    fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
        NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
    }

    pub fn run() {
        let mtm = MainThreadMarker::new().expect("secrets-gui must run on the main thread");
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Regular);

        // Background material — glass_choice decides the *intent*; NSVisualEffectView
        // is the always-available implementation (Liquid Glass is macOS 26+).
        let _ = secrets_gui::glass_choice(26);
        let content = rect(0.0, 0.0, 520.0, 420.0);
        let effect = NSVisualEffectView::initWithFrame(NSVisualEffectView::alloc(mtm), content);
        effect.setMaterial(NSVisualEffectMaterial::Sidebar);
        effect.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);

        let title = make_label(mtm, "secrets", rect(20.0, 372.0, 480.0, 28.0), 20.0);
        let status = make_label(mtm, "connecting…", rect(20.0, 346.0, 480.0, 20.0), 11.0);

        let popup = NSPopUpButton::initWithFrame_pullsDown(
            NSPopUpButton::alloc(mtm),
            rect(20.0, 300.0, 300.0, 28.0),
            false,
        );

        let value = make_label(mtm, "", rect(20.0, 150.0, 480.0, 130.0), 13.0);
        value.setSelectable(true);
        value.setBezeled(true);
        value.setDrawsBackground(true);

        // Allow-mode row: label + dropdown (+ custom duration field).
        let allow_label = make_label(mtm, "allow:", rect(20.0, 102.0, 50.0, 20.0), 12.0);
        let allow = NSPopUpButton::initWithFrame_pullsDown(
            NSPopUpButton::alloc(mtm),
            rect(70.0, 100.0, 110.0, 28.0),
            false,
        );
        for choice in ALLOW_CHOICES {
            allow.addItemWithTitle(&NSString::from_str(choice));
        }
        let custom = NSTextField::new(mtm);
        custom.setFrame(rect(190.0, 100.0, 90.0, 24.0));
        custom.setPlaceholderString(Some(&NSString::from_str("e.g. 90m")));

        // Build the controller (owns refs it must mutate), then wire the buttons.
        let controller = {
            let this = Controller::alloc(mtm).set_ivars(Ivars {
                popup: popup.clone(),
                value: value.clone(),
                status: status.clone(),
                allow: allow.clone(),
                custom: custom.clone(),
            });
            let c: Retained<Controller> = unsafe { msg_send![super(this), init] };
            c
        };
        let target: &AnyObject = &controller;

        let apply = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Set allow"),
                Some(target),
                Some(sel!(applyAllow:)),
                mtm,
            )
        };
        apply.setFrame(rect(290.0, 98.0, 110.0, 32.0));

        let reveal = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Reveal"),
                Some(target),
                Some(sel!(reveal:)),
                mtm,
            )
        };
        reveal.setFrame(rect(330.0, 298.0, 80.0, 32.0));

        let copy = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Copy"),
                Some(target),
                Some(sel!(copyValue:)),
                mtm,
            )
        };
        copy.setFrame(rect(420.0, 298.0, 80.0, 32.0));

        let refresh = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Refresh"),
                Some(target),
                Some(sel!(refresh:)),
                mtm,
            )
        };
        refresh.setFrame(rect(20.0, 20.0, 100.0, 32.0));

        // Assemble the window.
        let style = NSWindowStyleMask::Titled
            | NSWindowStyleMask::Closable
            | NSWindowStyleMask::Miniaturizable
            | NSWindowStyleMask::Resizable;
        let window = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                content,
                style,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        window.setTitle(&NSString::from_str("secrets"));
        window.setContentView(Some(&effect));
        effect.addSubview(&title);
        effect.addSubview(&status);
        effect.addSubview(&popup);
        effect.addSubview(&value);
        effect.addSubview(&reveal);
        effect.addSubview(&copy);
        effect.addSubview(&refresh);
        effect.addSubview(&allow_label);
        effect.addSubview(&allow);
        effect.addSubview(&custom);
        effect.addSubview(&apply);
        window.center();
        window.makeKeyAndOrderFront(None);

        // Initial population, then run.
        controller.do_refresh();
        app.activate();
        app.run();
    }

    /// A non-editable label with the given point size.
    fn make_label(
        mtm: MainThreadMarker,
        text: &str,
        frame: NSRect,
        size: f64,
    ) -> Retained<NSTextField> {
        let label = NSTextField::labelWithString(&NSString::from_str(text), mtm);
        label.setFrame(frame);
        label.setFont(Some(&objc2_app_kit::NSFont::systemFontOfSize(size)));
        label.setTextColor(Some(&NSColor::labelColor()));
        label
    }
}
