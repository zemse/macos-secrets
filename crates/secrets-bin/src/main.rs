//! `secrets` — the CLI client over the daemon IPC (Phase 3). Talks to `secretsd`
//! at `$SECRETS_SOCK` (see `secrets_proto::default_socket_path`).

use clap::{Parser, Subcommand};
use secrets_proto::{ApprovalMode, Client, Request, Response, default_socket_path};
use std::io::{Read, Write};
use std::process::Command as ProcCommand;

#[derive(Parser)]
#[command(name = "secrets", version, about = "Hardware-backed secrets manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show daemon status.
    Status,
    /// Read a secret to stdout (may prompt for approval).
    Get { name: String },
    /// Store a secret; the value is read from stdin.
    Set {
        name: String,
        /// Allow setting: `ask` (prompt every time, default), `never` (always
        /// allow — insecure), or a duration `30s`/`5m`/`1h` (prompt once, reuse
        /// for that long).
        #[arg(long, default_value = "ask")]
        allow: String,
    },
    /// Change a secret's allow setting (ask / never / duration) without re-entering it.
    Allow {
        name: String,
        /// `ask`, `never`, or a duration like `5m` / `1h`.
        spec: String,
    },
    /// List secret names.
    List,
    /// Delete a secret.
    Delete { name: String },
    /// Run a command with all secrets injected as environment variables.
    Run {
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Launch the terminal UI.
    Tui,
    /// git smudge filter: fill `{{secret:NAME}}` placeholders on checkout (stdin→stdout).
    GitSmudge,
    /// git clean filter: restore placeholders from values on commit (stdin→stdout).
    GitClean,
}

fn main() {
    match Cli::parse().command {
        Command::Status => {
            let mut c = client();
            match req(&mut c, Request::Status) {
                Response::Status {
                    protocol_version,
                    ok,
                } => println!(
                    "secretsd ok={ok} protocol={protocol_version} (cli {} on {})",
                    env!("CARGO_PKG_VERSION"),
                    secrets_platform::platform_name()
                ),
                other => unexpected(other),
            }
        }
        Command::Get { name } => {
            let mut c = client();
            match req(&mut c, Request::Get { name }) {
                Response::Value(v) => std::io::stdout().write_all(&v).expect("write stdout"),
                Response::Error(e) => fail(&e),
                other => unexpected(other),
            }
        }
        Command::Set { name, allow } => {
            let approval = parse_allow(&allow).unwrap_or_else(|e| fail(&e));
            let mut value = Vec::new();
            std::io::stdin()
                .read_to_end(&mut value)
                .expect("read stdin");
            let mut c = client();
            match req(
                &mut c,
                Request::Set {
                    name,
                    value,
                    approval,
                },
            ) {
                Response::Ok => {}
                Response::Error(e) => fail(&e),
                other => unexpected(other),
            }
        }
        Command::Allow { name, spec } => {
            let approval = parse_allow(&spec).unwrap_or_else(|e| fail(&e));
            let mut c = client();
            match req(&mut c, Request::SetApproval { name, approval }) {
                Response::Ok => {}
                Response::Error(e) => fail(&e),
                other => unexpected(other),
            }
        }
        Command::List => {
            let mut c = client();
            match req(&mut c, Request::List) {
                Response::Names(names) => {
                    for n in names {
                        println!("{n}");
                    }
                }
                Response::Error(e) => fail(&e),
                other => unexpected(other),
            }
        }
        Command::Delete { name } => {
            let mut c = client();
            match req(&mut c, Request::Delete { name }) {
                Response::Ok => {}
                Response::Error(e) => fail(&e),
                other => unexpected(other),
            }
        }
        Command::Run { cmd } => run_with_secrets(cmd),
        Command::Tui => {
            if let Err(e) = secrets_tui::run() {
                fail(&e.to_string());
            }
        }
        Command::GitSmudge => {
            let map: std::collections::HashMap<String, String> = fetch_all().into_iter().collect();
            let mut input = String::new();
            std::io::stdin()
                .read_to_string(&mut input)
                .expect("read stdin");
            let out = secrets_core::template::smudge(&input, |n| map.get(n).cloned());
            std::io::stdout()
                .write_all(out.as_bytes())
                .expect("write stdout");
        }
        Command::GitClean => {
            let secrets = fetch_all();
            let mut input = String::new();
            std::io::stdin()
                .read_to_string(&mut input)
                .expect("read stdin");
            let out = secrets_core::template::clean(&input, &secrets);
            std::io::stdout()
                .write_all(out.as_bytes())
                .expect("write stdout");
        }
    }
}

/// Fetch every secret as `(name, value)`, skipping non-UTF-8 values.
fn fetch_all() -> Vec<(String, String)> {
    let mut c = client();
    let names = match req(&mut c, Request::List) {
        Response::Names(n) => n,
        Response::Error(e) => fail(&e),
        other => unexpected(other),
    };
    let mut out = Vec::new();
    for name in names {
        if let Response::Value(v) = req(&mut c, Request::Get { name: name.clone() }) {
            if let Ok(s) = String::from_utf8(v) {
                out.push((name, s));
            }
        }
    }
    out
}

/// `secrets run -- <cmd>`: inject every secret as an env var (name upper-cased,
/// non-alphanumerics → `_`) into the child, then exec it.
fn run_with_secrets(cmd: Vec<String>) {
    let mut c = client();
    let names = match req(&mut c, Request::List) {
        Response::Names(n) => n,
        Response::Error(e) => fail(&e),
        other => unexpected(other),
    };

    let mut child = ProcCommand::new(&cmd[0]);
    child.args(&cmd[1..]);
    for name in names {
        if let Response::Value(v) = req(&mut c, Request::Get { name: name.clone() }) {
            if let Ok(s) = String::from_utf8(v) {
                child.env(env_key(&name), s);
            }
        }
    }
    let status = child.status().unwrap_or_else(|e| {
        eprintln!("error: cannot run `{}`: {e}", cmd[0]);
        std::process::exit(2);
    });
    std::process::exit(status.code().unwrap_or(1));
}

/// Parse an allow spec into an [`ApprovalMode`]: `ask` → prompt every time,
/// `never` → never prompt (insecure), or a duration (`30s`/`5m`/`1h`/`4h`) →
/// prompt once then reuse for that window.
fn parse_allow(spec: &str) -> Result<ApprovalMode, String> {
    match spec.trim() {
        "ask" => Ok(ApprovalMode::Always),
        "never" => Ok(ApprovalMode::Never),
        other => Ok(ApprovalMode::Cached {
            seconds: parse_duration_secs(other)?,
        }),
    }
}

/// Parse `30s` / `5m` / `1h` / `4h` / `2d` (bare number = seconds) into seconds.
fn parse_duration_secs(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    let n: u64 = num.trim().parse().map_err(|_| {
        format!("invalid allow '{s}': use `ask`, `never`, or a duration like 5m/1h")
    })?;
    if n == 0 {
        return Err("allow duration must be > 0".into());
    }
    Ok(n * mult)
}

fn env_key(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn client() -> Client {
    let path = default_socket_path();
    Client::connect(&path).unwrap_or_else(|e| {
        eprintln!(
            "error: cannot reach secretsd at {} ({e}); is it running?",
            path.display()
        );
        std::process::exit(2);
    })
}

fn req(c: &mut Client, r: Request) -> Response {
    c.request(&r).unwrap_or_else(|e| {
        eprintln!("error: IPC failed: {e}");
        std::process::exit(2);
    })
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

fn unexpected(r: Response) -> ! {
    eprintln!("error: unexpected daemon response: {r:?}");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_allow_modes() {
        assert!(matches!(parse_allow("ask"), Ok(ApprovalMode::Always)));
        assert!(matches!(parse_allow("never"), Ok(ApprovalMode::Never)));
        assert!(matches!(
            parse_allow("5m"),
            Ok(ApprovalMode::Cached { seconds: 300 })
        ));
        assert!(matches!(
            parse_allow("1h"),
            Ok(ApprovalMode::Cached { seconds: 3600 })
        ));
        assert!(matches!(
            parse_allow("90s"),
            Ok(ApprovalMode::Cached { seconds: 90 })
        ));
        assert!(matches!(
            parse_allow("45"),
            Ok(ApprovalMode::Cached { seconds: 45 })
        ));
        assert!(parse_allow("bogus").is_err());
        assert!(parse_allow("0m").is_err());
    }

    #[test]
    fn env_key_maps_namespaced_names() {
        assert_eq!(env_key("db/url"), "DB_URL");
        assert_eq!(env_key("github.token"), "GITHUB_TOKEN");
    }
}
