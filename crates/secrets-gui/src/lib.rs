//! `secrets-gui` — AppKit GUI (Phase 6, RESEARCH §10.1). The view-model and
//! helpers here are **pure Rust** (no `objc2`), so they're unit-tested on both
//! OSes; the AppKit view layer (`main.rs`) is macOS-only and compile-checked
//! (its runtime needs a GUI session, out of CI scope).

/// Which translucency material to use for accent surfaces.
#[derive(Debug, PartialEq, Eq)]
pub enum GlassChoice {
    /// `NSGlassEffectView` (Liquid Glass) — macOS 26+.
    LiquidGlass,
    /// `NSVisualEffectView` — required fallback below 26 (no compiler
    /// availability checks in Rust; using glass there would crash).
    VisualEffectFallback,
}

/// Pick the material for the running OS. **Must** be runtime-guarded — see
/// RESEARCH §10.1.
pub fn glass_choice(macos_major: u32) -> GlassChoice {
    if macos_major >= 26 {
        GlassChoice::LiquidGlass
    } else {
        GlassChoice::VisualEffectFallback
    }
}

/// Pure view-model for the secrets list (the AppKit layer renders this; keeping
/// it separate makes the GUI logic testable headlessly).
#[derive(Default)]
pub struct GuiViewModel {
    pub names: Vec<String>,
    pub selected: usize,
    revealed: Option<(String, String)>,
}

impl GuiViewModel {
    pub fn new(names: Vec<String>) -> Self {
        Self {
            names,
            ..Default::default()
        }
    }

    pub fn select(&mut self, index: usize) {
        if index < self.names.len() {
            self.selected = index;
        }
        self.revealed = None; // moving selection re-hides any revealed value
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.names.get(self.selected).map(String::as_str)
    }

    pub fn reveal(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.revealed = Some((name.into(), value.into()));
    }

    /// The revealed value, only if it belongs to the current selection.
    pub fn revealed_value(&self) -> Option<&str> {
        match (&self.revealed, self.selected_name()) {
            (Some((name, value)), Some(sel)) if name == sel => Some(value.as_str()),
            _ => None,
        }
    }
}
