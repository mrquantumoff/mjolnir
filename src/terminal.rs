//! This process's own terminal, as `mjolnir shell` uses it: raw mode, its
//! size, and the `~.` that disconnects.

#[cfg(unix)]
#[path = "terminal/unix.rs"]
mod sys;
#[cfg(windows)]
#[path = "terminal/windows.rs"]
mod sys;

use std::io::{self, IsTerminal, Write};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};

use crate::tunnel::{Error, env_allowed};
pub use sys::{RawMode, errors, input, output, sizes, stdin_is_terminal, terminated};

/// Whatever read this process's output is gone, as in `mjolnir shell ... |
/// head`.
#[derive(Debug)]
pub struct OutputClosed;

impl std::fmt::Display for OutputClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nothing reads the output any more")
    }
}

impl std::error::Error for OutputClosed {}

impl OutputClosed {
    pub fn caused(error: &anyhow::Error) -> bool {
        let closed = |error: &io::Error| error.get_ref().is_some_and(|e| e.is::<OutputClosed>());
        error
            .chain()
            .any(|cause| match cause.downcast_ref::<Error>() {
                Some(error) => error.find().is_some_and(closed),
                None => cause.downcast_ref().is_some_and(closed),
            })
    }
}

/// Writes `message` to stderr as this process's last words. Stderr may be
/// gone, or a terminal that has stopped taking output, and neither may keep
/// the process from ending.
pub fn complain(message: String) {
    let (written, done) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _ = io::stderr().write_all(message.as_bytes());
        drop(written);
    });
    let _ = done.recv_timeout(Duration::from_secs(1));
}

/// Whether stdin only looks like a terminal. Git Bash and MSYS2 windows may
/// give a Windows program a pipe in a terminal's place, which has no raw
/// mode.
pub fn stdin_is_stand_in() -> bool {
    io::stdin().is_terminal() && !stdin_is_terminal()
}

/// The variables that describe this terminal and locale. Without a
/// terminal on the server, the ones about the terminal stay here.
pub fn environment(tty: bool) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(name, _)| env_allowed(name))
        .filter(|(name, _)| tty || !matches!(name.as_str(), "TERM" | "COLORTERM"))
        .collect();
    // Windows consoles speak this without saying so.
    if cfg!(windows) && tty && !env.iter().any(|(name, _)| name == "TERM") {
        env.push(("TERM".into(), "xterm-256color".into()));
    }
    env
}

/// Terminal input that fails on `~.` at the start of a line, the way out of
/// a shell whose server no longer answers. `~~` there gives one `~`.
pub struct Escape<R> {
    input: R,
    /// `~`, or another character in its place, or nothing.
    escape: Option<u8>,
    state: EscapeState,
    /// Input that has passed, from `sent` on not handed out yet.
    passed: Vec<u8>,
    sent: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscapeState {
    LineStart,
    /// A `~` at the start of a line, held until the next byte.
    Tilde,
    MidLine,
    /// `~.` was typed.
    Left,
}

impl EscapeState {
    /// Takes one byte, adding what passes to `out`.
    fn step(self, tilde: u8, byte: u8, out: &mut Vec<u8>) -> Self {
        match (self, byte) {
            (EscapeState::Left, _) | (EscapeState::Tilde, b'.') => return EscapeState::Left,
            (EscapeState::LineStart, byte) if byte == tilde => return EscapeState::Tilde,
            (EscapeState::Tilde, byte) if byte == tilde => out.push(tilde),
            (EscapeState::Tilde, byte) => out.extend([tilde, byte]),
            (_, byte) => out.push(byte),
        }
        match byte {
            b'\r' | b'\n' => EscapeState::LineStart,
            _ => EscapeState::MidLine,
        }
    }
}

impl<R> Escape<R> {
    pub fn new(input: R, escape: Option<u8>) -> Self {
        Escape {
            input,
            escape,
            state: EscapeState::LineStart,
            passed: Vec::new(),
            sent: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Escape<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let Some(tilde) = this.escape else {
            return Pin::new(&mut this.input).poll_read(cx, buf);
        };
        while this.sent == this.passed.len() {
            if this.state == EscapeState::Left {
                return Poll::Ready(Err(io::Error::other(
                    "disconnected by the escape character",
                )));
            }
            let mut typed = [0u8; 4096];
            let mut typed = ReadBuf::new(&mut typed);
            ready!(Pin::new(&mut this.input).poll_read(cx, &mut typed))?;
            this.passed.clear();
            this.sent = 0;
            if typed.filled().is_empty() {
                if this.state == EscapeState::Tilde {
                    this.state = EscapeState::MidLine;
                    this.passed.push(tilde);
                    continue;
                }
                return Poll::Ready(Ok(()));
            }
            for &byte in typed.filled() {
                this.state = this.state.step(tilde, byte, &mut this.passed);
            }
        }
        let rest = &this.passed[this.sent..];
        let n = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..n]);
        this.sent += n;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    /// What passes when each of `typed` arrives on its own, and whether it
    /// ended in a disconnect.
    async fn pass(typed: &[&str]) -> (String, bool) {
        let mut input = escape(typed);
        let mut out = Vec::new();
        let left = input.read_to_end(&mut out).await.is_err();
        (String::from_utf8(out).unwrap(), left)
    }

    fn escape(typed: &[&str]) -> Escape<impl AsyncRead + Unpin> {
        struct Pieces(Vec<Vec<u8>>);
        impl AsyncRead for Pieces {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if !self.0.is_empty() {
                    buf.put_slice(&self.0.remove(0));
                }
                Poll::Ready(Ok(()))
            }
        }
        let pieces = typed.iter().map(|t| t.as_bytes().to_vec()).collect();
        Escape::new(Pieces(pieces), Some(b'~'))
    }

    #[tokio::test]
    async fn tilde_dot_leaves_only_at_the_start_of_a_line() {
        let ok = |s: &str| (s.to_string(), false);
        let left = |s: &str| (s.to_string(), true);
        assert_eq!(pass(&["~."]).await, left(""));
        assert_eq!(pass(&["ls\r~.more"]).await, left("ls\r"));
        assert_eq!(pass(&["ls\r", "~", "."]).await, left("ls\r"));
        assert_eq!(pass(&["ls ~.", "\r"]).await, ok("ls ~.\r"));
        assert_eq!(pass(&["~~."]).await, ok("~."));
        assert_eq!(pass(&["~/bin\r"]).await, ok("~/bin\r"));
        assert_eq!(pass(&["~\r~."]).await, left("~\r"));
        assert_eq!(pass(&["a\r~"]).await, ok("a\r~"));
    }
}
