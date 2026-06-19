//! Headless TUI tests via `TestBackend` (rendering) and simulated key events
//! (the pure state machine). Covers the never-leak-a-secret invariant and the
//! add/delete/allow/profile flows that the runner turns into daemon requests.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend};
use secrets_proto::ApprovalMode;
use secrets_tui::{Action, Flow, TuiState, render};

fn buffer_text(state: &TuiState) -> String {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
    terminal.draw(|f| render(f, state)).unwrap();
    terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect()
}

fn key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
}

fn press(state: &mut TuiState, c: char) -> (Vec<Action>, Flow) {
    state.on_key(key(c))
}

fn type_str(state: &mut TuiState, s: &str) {
    for c in s.chars() {
        state.on_key(key(c));
    }
}

#[test]
fn lists_secret_names() {
    let state = TuiState::new(vec!["db/url".into(), "api/key".into()]);
    let text = buffer_text(&state);
    assert!(text.contains("db/url"));
    assert!(text.contains("api/key"));
}

#[test]
fn value_hidden_until_revealed() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    assert!(
        !buffer_text(&state).contains("postgres"),
        "value must not render before reveal"
    );
    state.revealed("db/url".into(), "postgres://secret".into());
    assert!(
        buffer_text(&state).contains("postgres"),
        "revealed value should render"
    );
}

#[test]
fn moving_selection_re_hides_value() {
    let mut state = TuiState::new(vec!["a".into(), "b".into()]);
    state.revealed("a".into(), "SECRETVAL".into());
    press(&mut state, 'j'); // move down → must hide
    assert!(!buffer_text(&state).contains("SECRETVAL"));
}

#[test]
fn reveal_key_emits_get() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    let (actions, _) = press(&mut state, 'r');
    assert!(actions.contains(&Action::Reveal("db/url".into())));
}

#[test]
fn q_quits() {
    let mut state = TuiState::new(vec![]);
    assert_eq!(press(&mut state, 'q').1, Flow::Quit);
}

#[test]
fn add_flow_collects_name_value_allow_then_sets() {
    let mut state = TuiState::new(vec![]);
    press(&mut state, 'a'); // open new-name input
    type_str(&mut state, "db/url");
    state.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // → value
    type_str(&mut state, "postgres://x");
    state.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)); // → allow picker
    // First choice is "ask"; Enter selects it and emits Set.
    let (actions, _) = state.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        actions,
        vec![Action::Set {
            name: "db/url".into(),
            value: "postgres://x".into(),
            allow: ApprovalMode::Always,
        }]
    );
}

#[test]
fn value_never_renders_during_entry() {
    let mut state = TuiState::new(vec![]);
    press(&mut state, 'a');
    type_str(&mut state, "db/url");
    state.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    type_str(&mut state, "supersecret");
    assert!(
        !buffer_text(&state).contains("supersecret"),
        "value entry must be masked"
    );
}

#[test]
fn delete_requires_confirmation() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    let (actions, _) = press(&mut state, 'd');
    assert!(actions.is_empty(), "delete should not fire until confirmed");
    assert!(buffer_text(&state).contains("delete secret"));
    let (actions, _) = press(&mut state, 'y');
    assert_eq!(actions, vec![Action::Delete("db/url".into())]);
}

#[test]
fn delete_cancelled_with_n() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    press(&mut state, 'd');
    let (actions, _) = press(&mut state, 'n');
    assert!(actions.is_empty());
}

#[test]
fn filter_narrows_the_list() {
    let mut state = TuiState::new(vec!["db/url".into(), "api/key".into()]);
    press(&mut state, '/');
    type_str(&mut state, "api");
    let text = buffer_text(&state);
    assert!(text.contains("api/key"));
    assert!(!text.contains("db/url"));
}

#[test]
fn allow_change_emits_set_approval() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    press(&mut state, 'm'); // allow picker
    state.on_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)); // → "never"
    let (actions, _) = state.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        actions,
        vec![Action::SetAllow {
            name: "db/url".into(),
            allow: ApprovalMode::Never
        }]
    );
}

#[test]
fn tab_switches_to_profiles_and_lists() {
    let mut state = TuiState::new(vec![]);
    let (actions, _) = state.on_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert!(actions.contains(&Action::ListProfiles));
    assert!(buffer_text(&state).contains("profiles"));
}

#[test]
fn allow_badge_renders_when_known() {
    let mut state = TuiState::new(vec!["db/url".into()]);
    state.allow_loaded("db/url".into(), ApprovalMode::Cached { seconds: 300 });
    assert!(buffer_text(&state).contains("5m"));
}
