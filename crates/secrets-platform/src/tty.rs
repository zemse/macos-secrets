//! No-echo terminal input — read a secret value (or passphrase) the user types
//! without it appearing on screen or in shell history.
//!
//! Reads from the controlling terminal (`/dev/tty`) directly rather than stdin,
//! so it keeps working when stdin/stdout are redirected. Echo is toggled via
//! `termios` (the one bit of `unsafe` lives here, per the crate's invariant);
//! a drop guard restores the original terminal state on every exit path,
//! including early returns and panics.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;

/// Restores the terminal's `termios` on drop, so echo is always re-enabled even
/// if the caller returns early or panics mid-read.
struct EchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        // Best-effort: nothing useful to do if the restore itself fails.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
    }
}

/// Write `prompt` to the terminal, then read one line with echo disabled.
/// The returned string has its trailing newline stripped.
///
/// Errors if there is no controlling terminal (e.g. a daemon with no TTY) — the
/// caller should fall back to a non-interactive source in that case.
pub fn read_hidden_line(prompt: &str) -> io::Result<String> {
    let tty = File::options().read(true).write(true).open("/dev/tty")?;
    let fd = tty.as_raw_fd();

    // Snapshot the current terminal settings, then clear the ECHO flag.
    let original = unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut term) != 0 {
            return Err(io::Error::last_os_error());
        }
        let original = term;
        term.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(fd, libc::TCSANOW, &term) != 0 {
            return Err(io::Error::last_os_error());
        }
        original
    };
    let _guard = EchoGuard { fd, original };

    // Prompt is written after echo is disabled so the guard already covers it.
    let mut out = &tty;
    write!(out, "{prompt}")?;
    out.flush()?;

    let mut line = String::new();
    BufReader::new(&tty).read_line(&mut line)?;

    // The user's Enter keypress wasn't echoed, so emit the newline ourselves to
    // move the cursor off the prompt line.
    writeln!(out)?;
    out.flush()?;

    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}
