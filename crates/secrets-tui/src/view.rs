//! Rendering — a pure function of [`TuiState`], so it can be exercised against a
//! `TestBackend` with no terminal. No secret is drawn unless
//! [`TuiState::revealed_value`] returns it for the current selection.

use crate::state::{ProfilePane, Screen, TuiState};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

const ACCENT: Color = Color::Cyan;

pub fn render(frame: &mut Frame, state: &TuiState) {
    let area = frame.area();
    let rows = Layout::vertical([
        Constraint::Length(1), // header / tabs
        Constraint::Min(1),    // body
        Constraint::Length(1), // status
        Constraint::Length(1), // key hints
    ])
    .split(area);

    header(frame, rows[0], state);
    match state.screen {
        Screen::Secrets => secrets_screen(frame, rows[1], state),
        Screen::Profiles => profiles_screen(frame, rows[1], state),
    }
    status_bar(frame, rows[2], state);
    hints(frame, rows[3], state);

    // Overlays paint last, on top of everything.
    if state.help_open() {
        help_overlay(frame, area);
    } else if let Some((title, buf, masked)) = state.input_overlay() {
        input_overlay(frame, area, &title, buf, masked);
    } else if let Some((choices, sel)) = state.allow_overlay() {
        allow_overlay(frame, area, choices, sel);
    } else if let Some(msg) = state.confirm_overlay() {
        confirm_overlay(frame, area, msg);
    }
}

fn header(frame: &mut Frame, area: Rect, state: &TuiState) {
    let tab = |label: &'static str, active: bool| {
        if active {
            Span::styled(
                format!(" {label} "),
                Style::new().fg(Color::Black).bg(ACCENT).bold(),
            )
        } else {
            Span::styled(format!(" {label} "), Style::new().fg(Color::DarkGray))
        }
    };
    let line = Line::from(vec![
        Span::styled(" secrets ", Style::new().fg(ACCENT).bold()),
        Span::raw("  "),
        tab("Secrets", state.screen == Screen::Secrets),
        Span::raw(" "),
        tab("Profiles", state.screen == Screen::Profiles),
        Span::styled(
            "   (Tab to switch · ? help)",
            Style::new().fg(Color::DarkGray),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn secrets_screen(frame: &mut Frame, area: Rect, state: &TuiState) {
    let cols =
        Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).split(area);

    let visible = state.visible();
    let title = if state.filter().is_empty() {
        format!(" secrets ({}) ", visible.len())
    } else {
        format!(" secrets ({}) /{} ", visible.len(), state.filter())
    };
    let items: Vec<ListItem> = visible
        .iter()
        .map(|n| ListItem::new((*n).clone()))
        .collect();
    let mut ls = ListState::default();
    if !visible.is_empty() {
        ls.select(Some(state.selected.min(visible.len() - 1)));
    }
    let list = List::new(items)
        .block(panel(&title))
        .highlight_style(Style::new().fg(Color::Black).bg(ACCENT).bold())
        .highlight_symbol("▌ ");
    frame.render_stateful_widget(list, cols[0], &mut ls);

    // Detail pane.
    let mut lines = Vec::new();
    match state.selected_name() {
        Some(name) => {
            lines.push(Line::from(Span::styled(name, Style::new().bold())));
            let allow = state.selected_allow().unwrap_or_else(|| "…".into());
            lines.push(Line::from(vec![
                Span::styled("allow: ", Style::new().fg(Color::DarkGray)),
                Span::styled(allow, Style::new().fg(Color::Yellow)),
            ]));
            lines.push(Line::raw(""));
            match state.revealed_value() {
                Some(v) => lines.push(Line::from(Span::styled(
                    v.to_string(),
                    Style::new().fg(Color::Green),
                ))),
                None => lines.push(Line::from(Span::styled(
                    "•••••••••  (press r to reveal — Touch ID)",
                    Style::new().fg(Color::DarkGray),
                ))),
            }
        }
        None => lines.push(Line::from(Span::styled(
            if state.filter().is_empty() {
                "no secrets yet — press 'a' to add one"
            } else {
                "no matches"
            },
            Style::new().fg(Color::DarkGray),
        ))),
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel(" detail "))
            .wrap(Wrap { trim: false }),
        cols[1],
    );
}

fn profiles_screen(frame: &mut Frame, area: Rect, state: &TuiState) {
    let cols =
        Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).split(area);

    let plist: Vec<ListItem> = state
        .profiles()
        .iter()
        .map(|p| ListItem::new(p.clone()))
        .collect();
    let mut pls = ListState::default();
    if !state.profiles().is_empty() {
        pls.select(Some(state.profile_sel.min(state.profiles().len() - 1)));
    }
    let pactive = state.profile_pane == ProfilePane::List;
    let plw = List::new(plist)
        .block(focus_panel(
            &format!(" profiles ({}) ", state.profiles().len()),
            pactive,
        ))
        .highlight_style(sel_style(pactive))
        .highlight_symbol("▌ ");
    frame.render_stateful_widget(plw, cols[0], &mut pls);

    let mtitle = match state.selected_profile() {
        Some(p) => format!(" members of `{p}` "),
        None => " members ".into(),
    };
    let mitems: Vec<ListItem> = if state.selected_profile().is_some() {
        if state.members().is_empty() {
            vec![ListItem::new(Span::styled(
                "(empty — press 'a' to add a secret)",
                Style::new().fg(Color::DarkGray),
            ))]
        } else {
            state
                .members()
                .iter()
                .map(|m| ListItem::new(m.clone()))
                .collect()
        }
    } else {
        vec![ListItem::new(Span::styled(
            "select a profile →",
            Style::new().fg(Color::DarkGray),
        ))]
    };
    let mactive = state.profile_pane == ProfilePane::Members;
    let mut mls = ListState::default();
    if mactive && !state.members().is_empty() {
        mls.select(Some(
            state
                .member_sel
                .min(state.members().len().saturating_sub(1)),
        ));
    }
    let mlw = List::new(mitems)
        .block(focus_panel(&mtitle, mactive))
        .highlight_style(sel_style(mactive))
        .highlight_symbol("▌ ");
    frame.render_stateful_widget(mlw, cols[1], &mut mls);
}

fn status_bar(frame: &mut Frame, area: Rect, state: &TuiState) {
    let msg = if state.status.is_empty() {
        Span::styled("ready", Style::new().fg(Color::DarkGray))
    } else {
        Span::styled(state.status.clone(), Style::new().fg(ACCENT))
    };
    frame.render_widget(Paragraph::new(Line::from(msg)), area);
}

fn hints(frame: &mut Frame, area: Rect, state: &TuiState) {
    let keys: &[(&str, &str)] = match state.screen {
        Screen::Secrets => &[
            ("↑↓", "move"),
            ("r", "reveal"),
            ("y", "copy"),
            ("a", "add"),
            ("e", "edit"),
            ("m", "allow"),
            ("d", "del"),
            ("/", "filter"),
            ("q", "quit"),
        ],
        Screen::Profiles => &[
            ("↑↓", "move"),
            ("→", "members"),
            ("n", "new"),
            ("a", "add secret"),
            ("d", "del"),
            ("Esc", "back"),
        ],
    };
    let mut spans = Vec::new();
    for (k, label) in keys {
        spans.push(Span::styled(
            format!(" {k} "),
            Style::new().fg(Color::Black).bg(Color::Gray),
        ));
        spans.push(Span::styled(
            format!(" {label}  "),
            Style::new().fg(Color::Gray),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

// ---- overlays ----

fn input_overlay(frame: &mut Frame, area: Rect, title: &str, buf: &str, masked: bool) {
    let shown = if masked {
        "•".repeat(buf.chars().count())
    } else {
        buf.to_string()
    };
    let body = Line::from(vec![
        Span::raw(shown),
        Span::styled("▏", Style::new().fg(ACCENT)), // cursor
    ]);
    let para = Paragraph::new(vec![
        Line::raw(""),
        body,
        Line::raw(""),
        Line::from(Span::styled(
            "Enter to confirm · Esc to cancel",
            Style::new().fg(Color::DarkGray),
        )),
    ])
    .block(modal(title));
    let r = centered(area, 60, 6);
    frame.render_widget(Clear, r);
    frame.render_widget(para, r);
}

fn allow_overlay(frame: &mut Frame, area: Rect, choices: &[&str], sel: usize) {
    let items: Vec<ListItem> = choices.iter().map(|c| ListItem::new(*c)).collect();
    let mut ls = ListState::default();
    ls.select(Some(sel));
    let list = List::new(items)
        .block(modal(" allow mode "))
        .highlight_style(Style::new().fg(Color::Black).bg(ACCENT).bold())
        .highlight_symbol("▌ ");
    let r = centered(area, 36, (choices.len() + 2) as u16);
    frame.render_widget(Clear, r);
    frame.render_stateful_widget(list, r, &mut ls);
}

fn confirm_overlay(frame: &mut Frame, area: Rect, msg: &str) {
    let para = Paragraph::new(vec![
        Line::raw(""),
        Line::from(Span::styled(
            msg.to_string(),
            Style::new().fg(Color::Red).bold(),
        )),
    ])
    .alignment(Alignment::Center)
    .block(modal(" confirm "));
    let r = centered(area, 50, 5);
    frame.render_widget(Clear, r);
    frame.render_widget(para, r);
}

fn help_overlay(frame: &mut Frame, area: Rect) {
    let rows = [
        ("Secrets", ""),
        ("  ↑/↓ j/k", "move selection"),
        ("  g / G", "jump to top / bottom"),
        ("  r / Enter", "reveal value (Touch ID)"),
        ("  y", "copy revealed value to clipboard"),
        ("  a / n", "add a new secret"),
        ("  e", "edit selected secret's value"),
        ("  m", "change allow mode (ask/never/duration)"),
        ("  d", "delete selected secret"),
        ("  /", "filter the list"),
        ("Profiles (Tab)", ""),
        ("  →/Enter", "view members of a profile"),
        ("  n", "new profile"),
        ("  a", "add a secret to the profile"),
        ("  d", "delete profile / remove member"),
        ("General", ""),
        ("  Tab", "switch Secrets ⇄ Profiles"),
        ("  ? ", "toggle this help"),
        ("  q", "quit"),
    ];
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                Line::from(Span::styled(
                    (*k).to_string(),
                    Style::new().fg(ACCENT).bold(),
                ))
            } else {
                Line::from(vec![
                    Span::styled(format!("{k:<14}"), Style::new().fg(Color::Yellow)),
                    Span::raw((*v).to_string()),
                ])
            }
        })
        .collect();
    let para = Paragraph::new(lines).block(modal(" help — any key to close "));
    let r = centered(area, 60, (rows.len() + 2) as u16);
    frame.render_widget(Clear, r);
    frame.render_widget(para, r);
}

// ---- small helpers ----

fn panel(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::DarkGray))
        .title(Span::styled(
            title.to_string(),
            Style::new().fg(Color::Gray),
        ))
}

fn focus_panel(title: &str, active: bool) -> Block<'static> {
    let color = if active { ACCENT } else { Color::DarkGray };
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(color))
        .title(Span::styled(title.to_string(), Style::new().fg(color)))
}

fn modal(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(ACCENT))
        .title(Span::styled(
            title.to_string(),
            Style::new().fg(ACCENT).bold(),
        ))
}

fn sel_style(active: bool) -> Style {
    if active {
        Style::new().fg(Color::Black).bg(ACCENT).bold()
    } else {
        Style::new().add_modifier(Modifier::REVERSED)
    }
}

/// A centered rect `w`×`h` (clamped to the area) for an overlay.
fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let [r] = Layout::horizontal([Constraint::Length(w.min(area.width))])
        .flex(Flex::Center)
        .areas(area);
    let [r] = Layout::vertical([Constraint::Length(h.min(area.height))])
        .flex(Flex::Center)
        .areas(r);
    r
}
