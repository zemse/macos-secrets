//! `secrets-tui` — ratatui terminal UI over the daemon IPC (Phase 5). The
//! primary GUI surface on Linux. State and rendering are pure (see [`state`] /
//! [`render`]) so they're testable with a `TestBackend`; only [`run`] touches a
//! real terminal + socket.

mod state;
mod view;

pub use state::TuiState;
pub use view::render;

use crossterm::event::{self, Event, KeyCode};
use secrets_core::{Error, Result};
use secrets_proto::{Client, Request, Response, default_socket_path};

/// Connect to the daemon, load secret names, and run the interactive UI.
pub fn run() -> Result<()> {
    let mut client = Client::connect(default_socket_path())
        .map_err(|e| Error::Backend(format!("cannot reach secretsd: {e}")))?;

    let names = match client
        .request(&Request::List)
        .map_err(|e| Error::Backend(e.to_string()))?
    {
        Response::Names(n) => n,
        Response::Error(e) => return Err(Error::Backend(e)),
        other => return Err(Error::Backend(format!("unexpected response: {other:?}"))),
    };

    let mut state = TuiState::new(names);
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut client, &mut state);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    client: &mut Client,
    state: &mut TuiState,
) -> Result<()> {
    loop {
        terminal
            .draw(|f| render(f, state))
            .map_err(|e| Error::Backend(e.to_string()))?;

        let Event::Key(key) = event::read().map_err(|e| Error::Backend(e.to_string()))? else {
            continue;
        };
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Down | KeyCode::Char('j') => state.select_next(),
            KeyCode::Up | KeyCode::Char('k') => state.select_prev(),
            KeyCode::Char('r') => {
                if let Some(name) = state.selected_name().map(str::to_string) {
                    if let Ok(Response::Value(v)) =
                        client.request(&Request::Get { name: name.clone() })
                    {
                        if let Ok(s) = String::from_utf8(v) {
                            state.reveal(name, s);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
