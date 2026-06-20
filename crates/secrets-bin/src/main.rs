//! `secrets` — the CLI client over the daemon IPC (Phase 3). Talks to `secretsd`
//! at `$SECRETS_SOCK` (see `secrets_proto::default_socket_path`).

use clap::{Parser, Subcommand};
use secrets_proto::{Client, Request, Response, default_socket_path, parse_allow};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcCommand, Stdio};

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
    /// Store a secret. Provide the value inline (`secrets set db/url <value>` —
    /// note this lands in shell history and `ps`, so prefer the other forms);
    /// pipe it on stdin (`secrets set db/url < file`); or on an interactive
    /// terminal omit it to be prompted twice with echo off (nothing hits
    /// shell history).
    Set {
        name: String,
        /// The secret value. If omitted, it is read from a piped stdin, or
        /// prompted for (twice, echo off) on an interactive terminal.
        value: Option<String>,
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
    /// Run a command with the selected secrets injected as environment variables.
    /// Only the secrets named with `-s` (and profiles with `-p`) are exposed; with
    /// none selected, nothing is injected.
    Run {
        /// Secret to inject (repeatable), e.g. `-s db/url -s stripe/key`.
        #[arg(short = 's', long = "secret", value_name = "NAME")]
        secret: Vec<String>,
        /// Profile whose secrets to inject (repeatable).
        #[arg(short = 'p', long = "profile", value_name = "PROFILE")]
        profile: Vec<String>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Launch the terminal UI.
    Tui,
    /// git smudge filter: fill `{{secret:NAME}}` placeholders on checkout (stdin→stdout).
    GitSmudge,
    /// git clean filter: restore placeholders from values on commit (stdin→stdout).
    GitClean,
    /// Manage profiles (named groups of secrets) for `run -p`.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    /// List profile names.
    List,
    /// Show the secret names in a profile.
    Show { name: String },
    /// Create or replace a profile with exactly these secrets.
    Set { name: String, secrets: Vec<String> },
    /// Add secrets to a profile (creating it if needed).
    Add { name: String, secrets: Vec<String> },
    /// Remove secrets from a profile.
    Rm { name: String, secrets: Vec<String> },
    /// Delete a profile.
    Delete { name: String },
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
        Command::Set { name, value, allow } => {
            let approval = parse_allow(&allow).unwrap_or_else(|e| fail(&e));
            let value = read_value(&name, value);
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
        Command::Run {
            secret,
            profile,
            cmd,
        } => run_with_secrets(secret, profile, cmd),
        Command::Profile { action } => run_profile(action),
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

/// `secrets run -s <name> -p <profile> -- <cmd>`: inject **only** the selected
/// secrets (named directly and via profiles) as env vars (name upper-cased,
/// non-alphanumerics → `_`), then exec the command. With no selection, nothing is
/// injected. Each fetched secret honors its allow mode (may prompt).
fn run_with_secrets(secret: Vec<String>, profile: Vec<String>, cmd: Vec<String>) {
    let mut c = client();

    // Resolve profiles to their secret names, then merge with the explicit list.
    let mut names: Vec<String> = secret;
    for p in &profile {
        match req(&mut c, Request::ProfileShow { name: p.clone() }) {
            Response::Names(secrets) => names.extend(secrets),
            Response::Error(e) => fail(&format!("profile {p}: {e}")),
            other => unexpected(other),
        }
    }
    dedup_preserve_order(&mut names);

    if names.is_empty() {
        eprintln!("secrets run: no secrets selected (use -s <name> or -p <profile>)");
    }

    let mut child = ProcCommand::new(&cmd[0]);
    child.args(&cmd[1..]);
    for name in &names {
        match req(&mut c, Request::Get { name: name.clone() }) {
            Response::Value(v) => match String::from_utf8(v) {
                Ok(s) => {
                    child.env(env_key(name), s);
                }
                Err(_) => fail(&format!(
                    "secret `{name}` is not valid UTF-8; cannot inject as env"
                )),
            },
            Response::Error(e) => fail(&format!("{name}: {e}")),
            other => unexpected(other),
        }
    }
    let status = child.status().unwrap_or_else(|e| {
        eprintln!("error: cannot run `{}`: {e}", cmd[0]);
        std::process::exit(2);
    });
    std::process::exit(status.code().unwrap_or(1));
}

fn dedup_preserve_order(names: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()));
}

/// `secrets profile ...` — manage named groups of secret names.
fn run_profile(action: ProfileAction) {
    let mut c = client();
    match action {
        ProfileAction::List => match req(&mut c, Request::ProfileList) {
            Response::Names(names) => {
                for n in names {
                    println!("{n}");
                }
            }
            Response::Error(e) => fail(&e),
            other => unexpected(other),
        },
        ProfileAction::Show { name } => match req(&mut c, Request::ProfileShow { name }) {
            Response::Names(secrets) => {
                for s in secrets {
                    println!("{s}");
                }
            }
            Response::Error(e) => fail(&e),
            other => unexpected(other),
        },
        ProfileAction::Set { name, secrets } => {
            profile_set(&mut c, name, secrets);
        }
        ProfileAction::Add { name, secrets } => {
            let mut current = profile_secrets(&mut c, &name).unwrap_or_default();
            current.extend(secrets);
            dedup_preserve_order(&mut current);
            profile_set(&mut c, name, current);
        }
        ProfileAction::Rm { name, secrets } => {
            let mut current =
                profile_secrets(&mut c, &name).unwrap_or_else(|| fail("no such profile"));
            current.retain(|s| !secrets.contains(s));
            profile_set(&mut c, name, current);
        }
        ProfileAction::Delete { name } => match req(&mut c, Request::ProfileDelete { name }) {
            Response::Ok => {}
            Response::Error(e) => fail(&e),
            other => unexpected(other),
        },
    }
}

/// Current secrets in a profile, or `None` if it doesn't exist.
fn profile_secrets(c: &mut Client, name: &str) -> Option<Vec<String>> {
    match req(
        c,
        Request::ProfileShow {
            name: name.to_string(),
        },
    ) {
        Response::Names(s) => Some(s),
        Response::Error(_) => None,
        other => unexpected(other),
    }
}

fn profile_set(c: &mut Client, name: String, secrets: Vec<String>) {
    match req(c, Request::ProfileSet { name, secrets }) {
        Response::Ok => {}
        Response::Error(e) => fail(&e),
        other => unexpected(other),
    }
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
    let client = match Client::connect(&path) {
        Ok(c) => c,
        Err(_) => {
            // No daemon yet — lazily start our own, then retry once.
            spawn_daemon(&path);
            Client::connect(&path).unwrap_or_else(|e| {
                eprintln!(
                    "error: cannot reach secretsd at {} ({e}); auto-start failed",
                    path.display()
                );
                std::process::exit(2);
            })
        }
    };
    verify_daemon(&client);
    client
}

/// Mutual auth: refuse a daemon that isn't our genuine signed binary. Without
/// this a same-user process could squat the socket and capture `set` values.
fn verify_daemon(client: &Client) {
    // Test/dev escape hatch — compiled effective only in debug builds (the check
    // is unconditional in release, so a shipped binary always verifies).
    if cfg!(debug_assertions) && std::env::var_os("SECRETS_INSECURE_SKIP_DAEMON_VERIFY").is_some() {
        return;
    }
    let verifier = secrets_platform::default_caller_verifier().unwrap_or_else(|e| {
        eprintln!("error: cannot build daemon verifier: {e}");
        std::process::exit(3);
    });
    if let Err(e) = verifier.verify(client.as_fd()) {
        eprintln!("error: refusing to trust the daemon at the socket: {e}");
        eprintln!(
            "hint: a process may be impersonating secretsd — remove the socket or kill the rogue process"
        );
        std::process::exit(3);
    }
}

/// Lazily start the sibling `secretsd` (co-located with this binary, never from
/// `$PATH`), detached, trusting this client (+ the gui sibling). Polls for the
/// socket. macOS needs no passphrase; on Linux a detached daemon can't prompt, so
/// this only works there if `SECRETS_PASSPHRASE` is already set.
fn spawn_daemon(sock: &Path) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else { return };
    let daemon = dir.join("secretsd");
    if !daemon.exists() {
        return;
    }
    let mut cmd = ProcCommand::new(&daemon);
    cmd.env("SECRETS_TRUST_CODE_ID", trusted_paths(dir, &exe))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0); // detach so it outlives this CLI invocation
    if cmd.spawn().is_err() {
        return;
    }
    // Wait (up to ~3s) for the daemon to bind the socket.
    for _ in 0..60 {
        if Client::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Comma-separated trusted code ids for a daemon we spawn: this binary, the
/// co-located `secrets-gui`, and the GUI inside an installed `Secrets.app` (so a
/// GUI opened from Finder/Launchpad — a different on-disk path than the CLI
/// sibling — is authorized too). Only paths that exist are included.
fn trusted_paths(dir: &Path, exe: &Path) -> String {
    let mut paths = vec![exe.to_string_lossy().into_owned()];
    let mut add = |p: PathBuf| {
        if p.exists() {
            paths.push(p.to_string_lossy().into_owned());
        }
    };
    add(dir.join("secrets-gui"));
    // Standard app-bundle locations (see packaging/macos/make-app.sh).
    if let Some(home) = std::env::var_os("HOME") {
        add(Path::new(&home).join("Applications/Secrets.app/Contents/MacOS/secrets-gui"));
    }
    add(PathBuf::from(
        "/Applications/Secrets.app/Contents/MacOS/secrets-gui",
    ));
    paths.join(",")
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

/// Obtain the value to store for `name`. When passed inline (`secrets set NAME
/// VALUE`) that value is used verbatim — convenient, but it lands in shell
/// history and `ps`, so the other forms are preferred. When stdin is piped
/// (`echo … | secrets set …`, `secrets set … < file`) the raw bytes are read
/// verbatim so binary values survive. Otherwise, on an interactive terminal,
/// prompt for the value with echo off and ask for it twice — the input is
/// invisible, so a typo would otherwise be stored silently.
fn read_value(name: &str, inline: Option<String>) -> Vec<u8> {
    if let Some(value) = inline {
        if value.is_empty() {
            fail("empty value; nothing was stored");
        }
        return value.into_bytes();
    }
    if !std::io::stdin().is_terminal() {
        let mut value = Vec::new();
        std::io::stdin()
            .read_to_end(&mut value)
            .expect("read stdin");
        return value;
    }

    let value = secrets_platform::tty::read_hidden_line(&format!("Value for {name}: "))
        .unwrap_or_else(|e| fail(&format!("could not read from terminal: {e}")));
    let confirm = secrets_platform::tty::read_hidden_line("Confirm: ")
        .unwrap_or_else(|e| fail(&format!("could not read from terminal: {e}")));
    if value != confirm {
        fail("values did not match; nothing was stored");
    }
    if value.is_empty() {
        fail("empty value; nothing was stored");
    }
    value.into_bytes()
}

fn unexpected(r: Response) -> ! {
    eprintln!("error: unexpected daemon response: {r:?}");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrets_proto::ApprovalMode;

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
