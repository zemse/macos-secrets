//! Pure TUI state machine — no rendering, no IO. Key events go in via
//! [`TuiState::on_key`] and come out as [`Action`]s the runner ([`crate::run`])
//! executes against the daemon; results flow back through the `*_loaded` /
//! `after_*` callbacks. Keeping IO out here makes every transition (and the
//! never-leak-a-secret invariant) unit-testable headlessly.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use secrets_proto::{ApprovalMode, allow_label, parse_allow};
use std::collections::HashMap;

/// Allow-mode presets offered in the picker (plus a free-form `custom…` entry).
pub const ALLOW_CHOICES: &[&str] = &[
    "ask",
    "never",
    "1m",
    "5m",
    "30m",
    "1h",
    "4h",
    "8h",
    "custom…",
];

/// Which top-level screen is showing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Secrets,
    Profiles,
}

/// Within the Profiles screen, which column has focus.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProfilePane {
    List,
    Members,
}

/// An IO request the runner must perform against the daemon.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    /// Re-list secret names.
    ListSecrets,
    /// Reveal (decrypt — triggers Touch ID) the named secret.
    Reveal(String),
    /// Store a secret (create or overwrite).
    Set {
        name: String,
        value: String,
        allow: ApprovalMode,
    },
    /// Change only a secret's allow setting.
    SetAllow { name: String, allow: ApprovalMode },
    /// Delete a secret.
    Delete(String),
    /// Fetch a secret's current allow setting (for display).
    FetchAllow(String),
    /// Copy a value to the clipboard (OSC 52).
    Copy(String),
    /// Re-list profile names.
    ListProfiles,
    /// Load the members of a profile.
    ShowProfile(String),
    /// Create/replace a profile with exactly these secrets.
    SetProfile { name: String, secrets: Vec<String> },
    /// Delete a profile.
    DeleteProfile(String),
}

/// What a text-input overlay is collecting.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Prompt {
    NewName,
    NewValue { name: String },
    EditValue { name: String },
    CustomAllow { target: AllowTarget },
    Filter,
    NewProfile,
    AddMember { profile: String },
}

/// Where a chosen allow mode should land.
#[derive(Clone, PartialEq, Eq, Debug)]
enum AllowTarget {
    /// Final step of the add-secret flow — `Set` the new secret with this mode.
    NewSecret { name: String, value: String },
    /// Re-set the allow mode of an existing secret.
    Existing(String),
}

/// A pending destructive action awaiting y/n confirmation.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Pending {
    DeleteSecret(String),
    DeleteProfile(String),
    RemoveMember { profile: String, secret: String },
}

/// The active modal overlay, if any.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Overlay {
    None,
    Help,
    Input {
        prompt: Prompt,
        buf: String,
        masked: bool,
    },
    AllowPicker {
        target: AllowTarget,
        sel: usize,
    },
    Confirm {
        msg: String,
        action: Pending,
    },
}

/// Whether the runner should keep looping or exit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    Continue,
    Quit,
}

/// Full view-model for the TUI.
pub struct TuiState {
    pub screen: Screen,
    pub status: String,

    // --- secrets screen ---
    names: Vec<String>,
    filter: String,
    pub selected: usize, // index into the *visible* (filtered) list
    revealed: Option<(String, String)>,
    allow_cache: HashMap<String, ApprovalMode>,

    // --- profiles screen ---
    profiles: Vec<String>,
    pub profile_sel: usize,
    pub profile_pane: ProfilePane,
    loaded_profile: Option<String>,
    members: Vec<String>,
    pub member_sel: usize,

    overlay: Overlay,
}

impl Default for TuiState {
    fn default() -> Self {
        Self {
            screen: Screen::Secrets,
            status: String::new(),
            names: Vec::new(),
            filter: String::new(),
            selected: 0,
            revealed: None,
            allow_cache: HashMap::new(),
            profiles: Vec::new(),
            profile_sel: 0,
            profile_pane: ProfilePane::List,
            loaded_profile: None,
            members: Vec::new(),
            member_sel: 0,
            overlay: Overlay::None,
        }
    }
}

impl TuiState {
    pub fn new(names: Vec<String>) -> Self {
        Self {
            names,
            ..Default::default()
        }
    }

    // ---- queries used by the view ----

    /// Names matching the current filter, in order.
    pub fn visible(&self) -> Vec<&String> {
        let f = self.filter.to_lowercase();
        self.names
            .iter()
            .filter(|n| f.is_empty() || n.to_lowercase().contains(&f))
            .collect()
    }

    pub fn selected_name(&self) -> Option<String> {
        self.visible().get(self.selected).map(|s| s.to_string())
    }

    /// The revealed value, only if it belongs to the current selection — the
    /// view must use this, never a raw stored secret.
    pub fn revealed_value(&self) -> Option<&str> {
        match (&self.revealed, self.selected_name()) {
            (Some((n, v)), Some(sel)) if *n == sel => Some(v.as_str()),
            _ => None,
        }
    }

    /// A short allow-mode label for the selected secret, if known.
    pub fn selected_allow(&self) -> Option<String> {
        self.selected_name()
            .and_then(|n| self.allow_cache.get(&n))
            .map(allow_label)
    }

    pub fn filter(&self) -> &str {
        &self.filter
    }

    pub fn profiles(&self) -> &[String] {
        &self.profiles
    }

    pub fn members(&self) -> &[String] {
        &self.members
    }

    pub fn selected_profile(&self) -> Option<&String> {
        self.profiles.get(self.profile_sel)
    }

    /// `Some((title, body, masked))` for a text-input overlay.
    pub fn input_overlay(&self) -> Option<(String, &str, bool)> {
        if let Overlay::Input {
            prompt,
            buf,
            masked,
        } = &self.overlay
        {
            Some((prompt_title(prompt), buf.as_str(), *masked))
        } else {
            None
        }
    }

    /// `Some((choices, selected))` for the allow-mode picker overlay.
    pub fn allow_overlay(&self) -> Option<(&'static [&'static str], usize)> {
        if let Overlay::AllowPicker { sel, .. } = &self.overlay {
            Some((ALLOW_CHOICES, *sel))
        } else {
            None
        }
    }

    /// The confirmation message for a yes/no overlay.
    pub fn confirm_overlay(&self) -> Option<&str> {
        if let Overlay::Confirm { msg, .. } = &self.overlay {
            Some(msg)
        } else {
            None
        }
    }

    pub fn help_open(&self) -> bool {
        matches!(self.overlay, Overlay::Help)
    }

    // ---- result callbacks (runner → state) ----

    pub fn secrets_loaded(&mut self, names: Vec<String>) {
        self.names = names;
        self.allow_cache.clear();
        self.revealed = None;
        self.clamp_selection();
    }

    pub fn profiles_loaded(&mut self, names: Vec<String>) {
        self.profiles = names;
        if self.profile_sel >= self.profiles.len() {
            self.profile_sel = self.profiles.len().saturating_sub(1);
        }
        self.loaded_profile = None;
        self.members.clear();
        self.member_sel = 0;
    }

    pub fn profile_loaded(&mut self, name: String, members: Vec<String>) {
        self.loaded_profile = Some(name);
        self.members = members;
        if self.member_sel >= self.members.len() {
            self.member_sel = self.members.len().saturating_sub(1);
        }
    }

    pub fn revealed(&mut self, name: String, value: String) {
        self.revealed = Some((name, value));
        self.status = "revealed (press y to copy)".into();
    }

    pub fn allow_loaded(&mut self, name: String, mode: ApprovalMode) {
        self.allow_cache.insert(name, mode);
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status = msg.into();
    }

    // ---- key handling ----

    /// Handle one key. Returns the actions to perform and whether to keep running.
    pub fn on_key(&mut self, key: KeyEvent) -> (Vec<Action>, Flow) {
        // Overlays consume keys first.
        match &self.overlay {
            Overlay::Help => {
                self.overlay = Overlay::None;
                return (vec![], Flow::Continue);
            }
            Overlay::Input { .. } => return (self.input_key(key), Flow::Continue),
            Overlay::AllowPicker { .. } => return (self.allow_key(key), Flow::Continue),
            Overlay::Confirm { .. } => return (self.confirm_key(key), Flow::Continue),
            Overlay::None => {}
        }

        // Global keys.
        match key.code {
            KeyCode::Char('q') => return (vec![], Flow::Quit),
            KeyCode::Char('?') => {
                self.overlay = Overlay::Help;
                return (vec![], Flow::Continue);
            }
            KeyCode::Tab => {
                self.screen = match self.screen {
                    Screen::Secrets => Screen::Profiles,
                    Screen::Profiles => Screen::Secrets,
                };
                let extra = if self.screen == Screen::Profiles {
                    vec![Action::ListProfiles]
                } else {
                    vec![]
                };
                return (extra, Flow::Continue);
            }
            _ => {}
        }

        match self.screen {
            Screen::Secrets => self.secrets_key(key),
            Screen::Profiles => self.profiles_key(key),
        }
    }

    fn secrets_key(&mut self, key: KeyEvent) -> (Vec<Action>, Flow) {
        let n = self.visible().len();
        // Navigation keys move the selection, then prefetch the allow badge.
        match key.code {
            KeyCode::Esc => return (vec![], Flow::Quit),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1, n),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1, n),
            KeyCode::Char('g') => {
                self.selected = 0;
                self.revealed = None;
            }
            KeyCode::Char('G') => {
                self.selected = n.saturating_sub(1);
                self.revealed = None;
            }
            // Action keys return directly (no prefetch).
            KeyCode::Char('r') | KeyCode::Enter => {
                return match self.selected_name() {
                    Some(name) => (vec![Action::Reveal(name)], Flow::Continue),
                    None => (vec![], Flow::Continue),
                };
            }
            KeyCode::Char('y') => {
                if let Some(v) = self.revealed_value() {
                    return (vec![Action::Copy(v.to_string())], Flow::Continue);
                }
                self.status = "nothing revealed to copy (press r first)".into();
                return (vec![], Flow::Continue);
            }
            KeyCode::Char('a') | KeyCode::Char('n') => {
                self.overlay = Overlay::Input {
                    prompt: Prompt::NewName,
                    buf: String::new(),
                    masked: false,
                };
                return (vec![], Flow::Continue);
            }
            KeyCode::Char('e') => {
                if let Some(name) = self.selected_name() {
                    self.overlay = Overlay::Input {
                        prompt: Prompt::EditValue { name },
                        buf: String::new(),
                        masked: true,
                    };
                }
                return (vec![], Flow::Continue);
            }
            KeyCode::Char('m') => {
                if let Some(name) = self.selected_name() {
                    self.overlay = Overlay::AllowPicker {
                        target: AllowTarget::Existing(name),
                        sel: 0,
                    };
                }
                return (vec![], Flow::Continue);
            }
            KeyCode::Char('d') => {
                if let Some(name) = self.selected_name() {
                    self.overlay = Overlay::Confirm {
                        msg: format!("delete secret `{name}`?  (y/n)"),
                        action: Pending::DeleteSecret(name),
                    };
                }
                return (vec![], Flow::Continue);
            }
            KeyCode::Char('/') => {
                self.overlay = Overlay::Input {
                    prompt: Prompt::Filter,
                    buf: self.filter.clone(),
                    masked: false,
                };
                return (vec![], Flow::Continue);
            }
            _ => return (vec![], Flow::Continue),
        }
        // Reached only after a navigation key — prefetch the new selection's mode.
        let extra = match self.selected_name() {
            Some(name) if !self.allow_cache.contains_key(&name) => vec![Action::FetchAllow(name)],
            _ => vec![],
        };
        (extra, Flow::Continue)
    }

    fn profiles_key(&mut self, key: KeyEvent) -> (Vec<Action>, Flow) {
        match key.code {
            KeyCode::Esc => {
                self.screen = Screen::Secrets;
                return (vec![], Flow::Continue);
            }
            KeyCode::Left | KeyCode::Char('h') => self.profile_pane = ProfilePane::List,
            KeyCode::Right | KeyCode::Char('l') if self.selected_profile().is_some() => {
                self.profile_pane = ProfilePane::Members;
            }
            KeyCode::Down | KeyCode::Char('j') => match self.profile_pane {
                ProfilePane::List => {
                    if !self.profiles.is_empty() {
                        self.profile_sel = (self.profile_sel + 1).min(self.profiles.len() - 1);
                    }
                    return (self.load_selected_profile(), Flow::Continue);
                }
                ProfilePane::Members => {
                    if !self.members.is_empty() {
                        self.member_sel = (self.member_sel + 1).min(self.members.len() - 1);
                    }
                }
            },
            KeyCode::Up | KeyCode::Char('k') => match self.profile_pane {
                ProfilePane::List => {
                    self.profile_sel = self.profile_sel.saturating_sub(1);
                    return (self.load_selected_profile(), Flow::Continue);
                }
                ProfilePane::Members => self.member_sel = self.member_sel.saturating_sub(1),
            },
            KeyCode::Enter => return (self.load_selected_profile(), Flow::Continue),
            KeyCode::Char('n') => {
                self.overlay = Overlay::Input {
                    prompt: Prompt::NewProfile,
                    buf: String::new(),
                    masked: false,
                };
            }
            KeyCode::Char('a') => {
                if let Some(p) = self.selected_profile().cloned() {
                    self.overlay = Overlay::Input {
                        prompt: Prompt::AddMember { profile: p },
                        buf: String::new(),
                        masked: false,
                    };
                }
            }
            KeyCode::Char('d') => match self.profile_pane {
                ProfilePane::List => {
                    if let Some(p) = self.selected_profile().cloned() {
                        self.overlay = Overlay::Confirm {
                            msg: format!("delete profile `{p}`?  (y/n)"),
                            action: Pending::DeleteProfile(p),
                        };
                    }
                }
                ProfilePane::Members => {
                    if let (Some(p), Some(s)) = (
                        self.loaded_profile.clone(),
                        self.members.get(self.member_sel).cloned(),
                    ) {
                        self.overlay = Overlay::Confirm {
                            msg: format!("remove `{s}` from `{p}`?  (y/n)"),
                            action: Pending::RemoveMember {
                                profile: p,
                                secret: s,
                            },
                        };
                    }
                }
            },
            _ => {}
        }
        (vec![], Flow::Continue)
    }

    fn input_key(&mut self, key: KeyEvent) -> Vec<Action> {
        let Overlay::Input { prompt, buf, .. } = &mut self.overlay else {
            return vec![];
        };
        match key.code {
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                vec![]
            }
            KeyCode::Backspace => {
                buf.pop();
                // Live-update the filter as you type.
                if matches!(prompt, Prompt::Filter) {
                    self.filter = buf.clone();
                    self.selected = 0;
                }
                vec![]
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                buf.push(c);
                if matches!(prompt, Prompt::Filter) {
                    self.filter = buf.clone();
                    self.selected = 0;
                }
                vec![]
            }
            KeyCode::Enter => self.submit_input(),
            _ => vec![],
        }
    }

    fn submit_input(&mut self) -> Vec<Action> {
        let Overlay::Input { prompt, buf, .. } =
            std::mem::replace(&mut self.overlay, Overlay::None)
        else {
            return vec![];
        };
        let val = buf.trim().to_string();
        match prompt {
            Prompt::Filter => {
                self.filter = buf;
                self.selected = 0;
                vec![]
            }
            Prompt::NewName => {
                if val.is_empty() {
                    self.status = "name cannot be empty".into();
                    return vec![];
                }
                // Advance to value entry (masked).
                self.overlay = Overlay::Input {
                    prompt: Prompt::NewValue { name: val },
                    buf: String::new(),
                    masked: true,
                };
                vec![]
            }
            Prompt::NewValue { name } => {
                // Advance to the allow picker; Set happens once a mode is chosen.
                self.overlay = Overlay::AllowPicker {
                    target: AllowTarget::NewSecret { name, value: buf },
                    sel: 0,
                };
                vec![]
            }
            Prompt::EditValue { name } => {
                // Set overwrites the whole record, so preserve the current allow
                // mode (cached) rather than silently resetting it.
                let allow = self.allow_cache.get(&name).copied().unwrap_or_default();
                vec![Action::Set {
                    name,
                    value: buf,
                    allow,
                }]
            }
            Prompt::CustomAllow { target } => match parse_allow(&val) {
                Ok(allow) => self.commit_allow(target, allow),
                Err(e) => {
                    self.status = e;
                    vec![]
                }
            },
            Prompt::NewProfile => {
                if val.is_empty() {
                    self.status = "profile name cannot be empty".into();
                    return vec![];
                }
                vec![Action::SetProfile {
                    name: val,
                    secrets: vec![],
                }]
            }
            Prompt::AddMember { profile } => {
                if val.is_empty() {
                    return vec![];
                }
                let mut secrets = self.members.clone();
                if !secrets.contains(&val) {
                    secrets.push(val);
                }
                vec![Action::SetProfile {
                    name: profile,
                    secrets,
                }]
            }
        }
    }

    fn allow_key(&mut self, key: KeyEvent) -> Vec<Action> {
        let Overlay::AllowPicker { sel, .. } = &mut self.overlay else {
            return vec![];
        };
        match key.code {
            KeyCode::Esc => {
                self.overlay = Overlay::None;
                vec![]
            }
            KeyCode::Down | KeyCode::Char('j') => {
                *sel = (*sel + 1).min(ALLOW_CHOICES.len() - 1);
                vec![]
            }
            KeyCode::Up | KeyCode::Char('k') => {
                *sel = sel.saturating_sub(1);
                vec![]
            }
            KeyCode::Enter => {
                let Overlay::AllowPicker { target, sel } =
                    std::mem::replace(&mut self.overlay, Overlay::None)
                else {
                    return vec![];
                };
                let choice = ALLOW_CHOICES[sel];
                if choice == "custom…" {
                    self.overlay = Overlay::Input {
                        prompt: Prompt::CustomAllow { target },
                        buf: String::new(),
                        masked: false,
                    };
                    return vec![];
                }
                match parse_allow(choice) {
                    Ok(allow) => self.commit_allow(target, allow),
                    Err(e) => {
                        self.status = e;
                        vec![]
                    }
                }
            }
            _ => vec![],
        }
    }

    fn commit_allow(&mut self, target: AllowTarget, allow: ApprovalMode) -> Vec<Action> {
        match target {
            AllowTarget::NewSecret { name, value } => vec![Action::Set { name, value, allow }],
            AllowTarget::Existing(name) => vec![Action::SetAllow { name, allow }],
        }
    }

    fn confirm_key(&mut self, key: KeyEvent) -> Vec<Action> {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                let Overlay::Confirm { action, .. } =
                    std::mem::replace(&mut self.overlay, Overlay::None)
                else {
                    return vec![];
                };
                match action {
                    Pending::DeleteSecret(name) => vec![Action::Delete(name)],
                    Pending::DeleteProfile(name) => vec![Action::DeleteProfile(name)],
                    Pending::RemoveMember { profile, secret } => {
                        let secrets: Vec<String> = self
                            .members
                            .iter()
                            .filter(|m| **m != secret)
                            .cloned()
                            .collect();
                        vec![Action::SetProfile {
                            name: profile,
                            secrets,
                        }]
                    }
                }
            }
            _ => {
                self.overlay = Overlay::None;
                vec![]
            }
        }
    }

    // ---- helpers ----

    fn move_sel(&mut self, delta: isize, n: usize) {
        if n == 0 {
            return;
        }
        let cur = self.selected as isize;
        self.selected = (cur + delta).rem_euclid(n as isize) as usize;
        self.revealed = None;
    }

    fn clamp_selection(&mut self) {
        let n = self.visible().len();
        if self.selected >= n {
            self.selected = n.saturating_sub(1);
        }
    }

    fn load_selected_profile(&mut self) -> Vec<Action> {
        match self.selected_profile().cloned() {
            Some(p) => vec![Action::ShowProfile(p)],
            None => vec![],
        }
    }
}

fn prompt_title(p: &Prompt) -> String {
    match p {
        Prompt::NewName => "new secret — name (e.g. db/url)".into(),
        Prompt::NewValue { name } => format!("new secret `{name}` — value"),
        Prompt::EditValue { name } => format!("edit `{name}` — new value"),
        Prompt::CustomAllow { .. } => "custom allow (e.g. 90m, 2h, never)".into(),
        Prompt::Filter => "filter".into(),
        Prompt::NewProfile => "new profile — name".into(),
        Prompt::AddMember { profile } => format!("add secret to `{profile}`"),
    }
}
