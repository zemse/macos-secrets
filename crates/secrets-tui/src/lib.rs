//! `secrets-tui` — a full-featured ratatui terminal UI over the daemon IPC. The
//! primary GUI surface on Linux, and a fast keyboard front-end on macOS.
//!
//! State and rendering are pure (see [`state`] / [`view`]) so they're testable
//! with a `TestBackend` and simulated key events; only [`run`] touches a real
//! terminal + socket. The runner drains an [`Action`] queue against the daemon,
//! so adding a feature is: new key → new `Action` → new arm in [`perform`].

mod state;
mod view;

pub use state::{Action, Flow, TuiState};
pub use view::render;

use crossterm::event::{self, Event, KeyEventKind};
use secrets_core::{Error, Result};
use secrets_proto::{Client, Request, Response, default_socket_path};
use std::collections::VecDeque;

/// Connect (verifying the daemon), load secrets, and run the interactive UI.
pub fn run() -> Result<()> {
    let mut client = connect()?;
    let names = list(&mut client, Request::List)?;
    let mut state = TuiState::new(names);

    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut client, &mut state);
    ratatui::restore();
    result
}

/// Connect to the daemon and verify it's our genuine signed binary (mutual auth —
/// don't reveal/manage against a socket-squatting impostor).
fn connect() -> Result<Client> {
    let path = default_socket_path();
    let client = Client::connect(&path)
        .map_err(|e| Error::Backend(format!("cannot reach secretsd at {}: {e}", path.display())))?;

    let skip =
        cfg!(debug_assertions) && std::env::var_os("SECRETS_INSECURE_SKIP_DAEMON_VERIFY").is_some();
    if !skip {
        let verifier = secrets_platform::default_caller_verifier()
            .map_err(|e| Error::Backend(format!("cannot build daemon verifier: {e}")))?;
        verifier
            .verify(client.as_fd())
            .map_err(|e| Error::Backend(format!("refusing to trust the daemon: {e}")))?;
    }
    Ok(client)
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    client: &mut Client,
    state: &mut TuiState,
) -> Result<()> {
    let mut queue: VecDeque<Action> = VecDeque::new();
    // Prime the allow-mode badge for the initial selection.
    if let Some(name) = state.selected_name() {
        queue.push_back(Action::FetchAllow(name));
    }

    loop {
        // Drain any pending work before drawing so the screen reflects results.
        while let Some(action) = queue.pop_front() {
            for follow_up in perform(client, state, action) {
                queue.push_back(follow_up);
            }
        }

        terminal
            .draw(|f| render(f, state))
            .map_err(|e| Error::Backend(e.to_string()))?;

        let Event::Key(key) = event::read().map_err(|e| Error::Backend(e.to_string()))? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue; // ignore key-release/repeat on terminals that report them
        }

        let (actions, flow) = state.on_key(key);
        queue.extend(actions);
        if flow == Flow::Quit {
            // Flush queued work (e.g. a final mutation) before exiting.
            while let Some(action) = queue.pop_front() {
                for follow_up in perform(client, state, action) {
                    queue.push_back(follow_up);
                }
            }
            return Ok(());
        }
    }
}

/// Execute one [`Action`] against the daemon, update `state`, and return any
/// follow-up actions (e.g. reload the list after a mutation).
fn perform(client: &mut Client, state: &mut TuiState, action: Action) -> Vec<Action> {
    match action {
        Action::ListSecrets => match req(client, Request::List) {
            Response::Names(n) => {
                state.secrets_loaded(n);
                state
                    .selected_name()
                    .map(Action::FetchAllow)
                    .into_iter()
                    .collect()
            }
            other => fail(state, other),
        },
        Action::Reveal(name) => match req(client, Request::Get { name: name.clone() }) {
            Response::Value(v) => {
                state.revealed(name, String::from_utf8_lossy(&v).into_owned());
                vec![]
            }
            Response::Error(e) => {
                state.set_status(format!("denied: {e}"));
                vec![]
            }
            other => fail(state, other),
        },
        Action::Set { name, value, allow } => {
            match req(
                client,
                Request::Set {
                    name: name.clone(),
                    value: value.into_bytes(),
                    approval: allow,
                },
            ) {
                Response::Ok => {
                    state.set_status(format!("saved `{name}`"));
                    vec![Action::ListSecrets]
                }
                other => fail(state, other),
            }
        }
        Action::SetAllow { name, allow } => {
            match req(
                client,
                Request::SetApproval {
                    name: name.clone(),
                    approval: allow,
                },
            ) {
                Response::Ok => {
                    state.allow_loaded(name.clone(), allow);
                    state.set_status(format!("allow set for `{name}`"));
                    vec![]
                }
                other => fail(state, other),
            }
        }
        Action::Delete(name) => match req(client, Request::Delete { name: name.clone() }) {
            Response::Ok => {
                state.set_status(format!("deleted `{name}`"));
                vec![Action::ListSecrets]
            }
            other => fail(state, other),
        },
        Action::FetchAllow(name) => match req(client, Request::ApprovalOf { name: name.clone() }) {
            Response::Approval(mode) => {
                state.allow_loaded(name, mode);
                vec![]
            }
            // Don't surface a transient badge fetch as an error.
            _ => vec![],
        },
        Action::Copy(value) => {
            match clipboard_set(&value) {
                Ok(()) => state.set_status("copied to clipboard"),
                Err(e) => state.set_status(format!("copy failed: {e}")),
            }
            vec![]
        }
        Action::ListProfiles => match req(client, Request::ProfileList) {
            Response::Names(n) => {
                let first = n.first().cloned();
                state.profiles_loaded(n);
                first.map(Action::ShowProfile).into_iter().collect()
            }
            other => fail(state, other),
        },
        Action::ShowProfile(name) => {
            match req(client, Request::ProfileShow { name: name.clone() }) {
                Response::Names(members) => {
                    state.profile_loaded(name, members);
                    vec![]
                }
                other => fail(state, other),
            }
        }
        Action::SetProfile { name, secrets } => {
            match req(
                client,
                Request::ProfileSet {
                    name: name.clone(),
                    secrets,
                },
            ) {
                Response::Ok => {
                    state.set_status(format!("profile `{name}` saved"));
                    vec![Action::ListProfiles, Action::ShowProfile(name)]
                }
                other => fail(state, other),
            }
        }
        Action::DeleteProfile(name) => {
            match req(client, Request::ProfileDelete { name: name.clone() }) {
                Response::Ok => {
                    state.set_status(format!("profile `{name}` deleted"));
                    vec![Action::ListProfiles]
                }
                other => fail(state, other),
            }
        }
    }
}

fn req(client: &mut Client, request: Request) -> Response {
    client
        .request(&request)
        .unwrap_or_else(|e| Response::Error(format!("ipc: {e}")))
}

fn fail(state: &mut TuiState, other: Response) -> Vec<Action> {
    let msg = match other {
        Response::Error(e) => e,
        o => format!("unexpected reply: {o:?}"),
    };
    state.set_status(msg);
    vec![]
}

/// One-shot `List`-style request returning names, for startup.
fn list(client: &mut Client, request: Request) -> Result<Vec<String>> {
    match client
        .request(&request)
        .map_err(|e| Error::Backend(e.to_string()))?
    {
        Response::Names(n) => Ok(n),
        Response::Error(e) => Err(Error::Backend(e)),
        other => Err(Error::Backend(format!("unexpected response: {other:?}"))),
    }
}

/// Copy `value` to the system clipboard via the OSC 52 terminal escape — works
/// over SSH and needs no platform clipboard dependency. The terminal must have
/// clipboard writes enabled (most do; tmux needs `set -g set-clipboard on`).
fn clipboard_set(value: &str) -> std::io::Result<()> {
    use std::io::Write;
    let payload = base64_encode(value.as_bytes());
    let mut out = std::io::stdout();
    write!(out, "\x1b]52;c;{payload}\x07")?;
    out.flush()
}

/// Minimal standard base64 (no padding omitted) — avoids a dependency just for
/// the OSC 52 clipboard payload.
fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::base64_encode;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
