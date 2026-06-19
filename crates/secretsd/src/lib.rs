//! `secretsd` — the broker daemon. Owns an [`AccessEngine`] and serves it over a
//! Unix socket using the `secrets-proto` framing, verifying each connection's
//! caller (RESEARCH §5).
//!
//! The serving logic is transport-only and fully testable with the testkit
//! fakes (see `tests/socket.rs`); real per-connection peer verification is the
//! platform piece (Phase 2 platform, `secrets-platform`).

use secrets_core::{AccessEngine, CallerIdentity, CallerVerifier, Profiles};
use secrets_proto::{PROTOCOL_VERSION, Request, Response, read_frame, write_frame};
use std::{
    io,
    os::{
        fd::AsFd,
        unix::net::{UnixListener, UnixStream},
    },
    sync::{Arc, Mutex},
};

pub struct Daemon {
    engine: AccessEngine,
    verifier: Arc<dyn CallerVerifier>,
    profiles: Mutex<Profiles>,
}

impl Daemon {
    pub fn new(
        engine: AccessEngine,
        verifier: Arc<dyn CallerVerifier>,
        profiles: Profiles,
    ) -> Self {
        Self {
            engine,
            verifier,
            profiles: Mutex::new(profiles),
        }
    }

    /// Accept connections forever, handling each sequentially. A per-connection
    /// error is logged and the loop continues (one bad client can't kill the daemon).
    pub fn serve(&self, listener: UnixListener) -> io::Result<()> {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    if let Err(e) = self.handle_conn(stream) {
                        eprintln!("secretsd: connection error: {e}");
                    }
                }
                Err(e) => eprintln!("secretsd: accept error: {e}"),
            }
        }
        Ok(())
    }

    fn handle_conn(&self, mut stream: UnixStream) -> io::Result<()> {
        // Verify the peer once per connection (never trust the PID — RESEARCH §5).
        let caller = match self.verifier.verify(stream.as_fd()) {
            Ok(c) => c,
            Err(e) => {
                let _ = write_frame(&mut stream, &Response::Error(e.to_string()));
                return Ok(());
            }
        };

        loop {
            let req: Request = match read_frame(&mut stream) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            let resp = self.dispatch(req, &caller);
            write_frame(&mut stream, &resp)?;
        }
    }

    fn dispatch(&self, req: Request, caller: &secrets_core::CallerIdentity) -> Response {
        match req {
            Request::Status => Response::Status {
                protocol_version: PROTOCOL_VERSION,
                ok: true,
            },
            Request::List => match self.engine.list(caller) {
                Ok(names) => Response::Names(names.into_iter().map(|n| n.0).collect()),
                Err(e) => Response::Error(e.to_string()),
            },
            Request::Get { name } => match self.engine.get(&name, caller) {
                Ok(v) => Response::Value(v.to_vec()),
                Err(e) => Response::Error(e.to_string()),
            },
            Request::Set {
                name,
                value,
                approval,
            } => match self.engine.set(&name, &value, approval, caller) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e.to_string()),
            },
            Request::SetApproval { name, approval } => {
                match self.engine.set_approval(&name, approval, caller) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e.to_string()),
                }
            }
            Request::ApprovalOf { name } => match self.engine.approval_mode_of(&name, caller) {
                Ok(mode) => Response::Approval(mode),
                Err(e) => Response::Error(e.to_string()),
            },
            Request::Delete { name } => match self.engine.delete(&name, caller) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e.to_string()),
            },
            Request::ProfileList => {
                self.with_trusted(caller, |p| Response::Names(p.lock().unwrap().list()))
            }
            Request::ProfileShow { name } => {
                self.with_trusted(caller, |p| match p.lock().unwrap().get(&name) {
                    Some(secrets) => Response::Names(secrets),
                    None => Response::Error(format!("no such profile `{name}`")),
                })
            }
            Request::ProfileSet { name, secrets } => {
                self.with_trusted(caller, |p| match p.lock().unwrap().set(name, secrets) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e.to_string()),
                })
            }
            Request::ProfileDelete { name } => {
                self.with_trusted(caller, |p| match p.lock().unwrap().delete(&name) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e.to_string()),
                })
            }
        }
    }

    /// Run a profile op only for a trusted caller (profiles are management state).
    fn with_trusted(
        &self,
        caller: &CallerIdentity,
        f: impl FnOnce(&Mutex<Profiles>) -> Response,
    ) -> Response {
        if self.engine.is_trusted(caller) {
            f(&self.profiles)
        } else {
            Response::Error(format!(
                "{} is not a trusted caller for profile management",
                caller.display_name
            ))
        }
    }
}
