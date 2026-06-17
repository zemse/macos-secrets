//! Headless TUI rendering tests via `TestBackend`, including the security
//! invariant that a secret value never renders unless explicitly revealed.

use ratatui::{Terminal, backend::TestBackend};
use secrets_tui::{TuiState, render};

fn buffer_text(state: &TuiState) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 20)).unwrap();
    terminal.draw(|f| render(f, state)).unwrap();
    terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect()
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
    state.reveal("db/url", "postgres://secret");
    assert!(
        buffer_text(&state).contains("postgres"),
        "revealed value should render"
    );
}

#[test]
fn moving_selection_re_hides_value() {
    let mut state = TuiState::new(vec!["a".into(), "b".into()]);
    state.reveal("a", "SECRETVAL");
    state.select_next(); // moves selection → must hide
    assert!(!buffer_text(&state).contains("SECRETVAL"));
}
