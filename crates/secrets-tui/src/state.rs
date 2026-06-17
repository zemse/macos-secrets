//! Pure TUI state — no rendering, no IO — so transitions and the
//! never-leak-a-secret invariant are unit-testable headlessly.

/// View-model for the secrets list screen.
#[derive(Default)]
pub struct TuiState {
    pub names: Vec<String>,
    pub selected: usize,
    pub status: String,
    /// A revealed `(name, value)` pair, cleared whenever the selection moves.
    revealed: Option<(String, String)>,
}

impl TuiState {
    pub fn new(names: Vec<String>) -> Self {
        Self {
            names,
            ..Default::default()
        }
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.names.get(self.selected).map(String::as_str)
    }

    pub fn select_next(&mut self) {
        if !self.names.is_empty() {
            self.selected = (self.selected + 1) % self.names.len();
        }
        self.hide();
    }

    pub fn select_prev(&mut self) {
        if !self.names.is_empty() {
            self.selected = (self.selected + self.names.len() - 1) % self.names.len();
        }
        self.hide();
    }

    pub fn reveal(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.revealed = Some((name.into(), value.into()));
    }

    pub fn hide(&mut self) {
        self.revealed = None;
    }

    /// The revealed value, **only** if it belongs to the current selection.
    /// The view must use this — never the raw secret — so a value is shown only
    /// when explicitly revealed for the selected entry.
    pub fn revealed_value(&self) -> Option<&str> {
        match (&self.revealed, self.selected_name()) {
            (Some((name, value)), Some(sel)) if name == sel => Some(value.as_str()),
            _ => None,
        }
    }
}
