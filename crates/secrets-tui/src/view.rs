//! Rendering — a pure function of [`TuiState`], so it can be exercised against a
//! `TestBackend` with no terminal.

use crate::state::TuiState;
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    widgets::{Block, List, ListItem, ListState, Paragraph},
};

pub fn render(frame: &mut Frame, state: &TuiState) {
    let cols = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(frame.area());

    let items: Vec<ListItem> = state
        .names
        .iter()
        .map(|n| ListItem::new(n.clone()))
        .collect();
    let mut list_state = ListState::default();
    if !state.names.is_empty() {
        list_state.select(Some(state.selected));
    }
    let list = List::new(items)
        .block(Block::bordered().title("secrets"))
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, cols[0], &mut list_state);

    let detail = match (state.selected_name(), state.revealed_value()) {
        (Some(name), Some(value)) => format!("{name}\n\n{value}"),
        (Some(name), None) => format!("{name}\n\n(press r to reveal)"),
        (None, _) => "no secrets".to_string(),
    };
    frame.render_widget(
        Paragraph::new(detail).block(Block::bordered().title("detail")),
        cols[1],
    );
}
