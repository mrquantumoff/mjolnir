//! Shells: a stream whose far end is a program on the server rather than a
//! TCP connection. With a terminal, one stream carries the PTY's bytes both
//! ways. Without one, a second stream carries stderr, so output that is
//! piped or redirected on the client stays clean.

#[cfg(unix)]
pub(super) mod host;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

/// A terminal's size in cells and, when it tells, in pixels, which
/// programs that draw images ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    pub cols: u16,
    pub rows: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

impl Default for WindowSize {
    fn default() -> Self {
        WindowSize {
            cols: 80,
            rows: 24,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

/// What a client asks a server to run: by default, a login shell without a
/// terminal.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellRequest {
    /// Refused unless it is the user the server runs as.
    pub user: Option<String>,
    /// Run by the user's shell with `-c`; `None` starts a login shell.
    pub command: Option<String>,
    /// Environment for it. The server takes only the names
    /// [`env_allowed`] accepts.
    pub env: Vec<(String, String)>,
    /// Run it on a terminal of this size.
    pub tty: Option<WindowSize>,
    /// On a terminal, hide when the user types: while they do, a frame goes
    /// each way every so often, a few milliseconds to a second, with or
    /// without a key in it. Anything else is brought into that range.
    pub obscure: Option<Duration>,
}

/// Longest command, in bytes. It has to fit a control message.
pub const MAX_COMMAND_LEN: usize = 32 << 10;

/// Whether a client may set this environment variable: the ones that
/// describe its terminal and its locale, and nothing that could change what
/// a program loads or runs.
pub fn env_allowed(name: &str) -> bool {
    matches!(name, "TERM" | "COLORTERM" | "LANG" | "LANGUAGE") || name.starts_with("LC_")
}

/// Most buffered output a terminal's stream holds on the client. What is
/// buffered still shows after Ctrl-C, so a terminal that draws slower than
/// the network delivers must hold the server back early.
pub(super) const TTY_BUFFER: usize = 256 << 10;

/// Completes once, when the program has exited.
pub(super) struct Exited(Option<Pin<Box<dyn Future<Output = ()> + Send>>>);

impl Exited {
    pub(super) fn new(mut exited: watch::Receiver<bool>) -> Self {
        Exited(Some(Box::pin(async move {
            let _ = exited.wait_for(|&exited| exited).await;
        })))
    }

    /// Whether it has; if not, the task is woken when it does.
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> bool {
        if let Some(wait) = &mut self.0 {
            if wait.as_mut().poll(cx).is_pending() {
                return false;
            }
            self.0 = None;
        }
        true
    }
}

/// The client's input, which also ends when the program has exited: nobody
/// is left to read what comes next.
pub(super) struct InputUntilExit<R> {
    input: Option<R>,
    exited: Exited,
}

impl<R> InputUntilExit<R> {
    pub(super) fn new(input: R, exited: Exited) -> Self {
        InputUntilExit {
            input: Some(input),
            exited,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InputUntilExit<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.exited.poll(cx) {
            this.input = None;
        }
        match &mut this.input {
            Some(input) => Pin::new(input).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// Most typed bytes held while the connection takes no more.
pub(super) const TYPED_AHEAD: usize = 1 << 20;

/// Passes on what the user types, and fails when reading it does, as after
/// `~.`. Runs apart from the stream, so that is noticed even when the stream
/// is stuck or nobody reads `typed` any more.
pub(super) async fn read_ahead(
    mut input: impl AsyncRead + Unpin,
    mut typed: impl AsyncWrite + Unpin,
) -> Result<Infallible> {
    let mut buf = vec![0; 16 << 10];
    loop {
        let n = input
            .read(&mut buf)
            .await
            .context("reading the local connection")?;
        // What comes after the program's exit is dropped.
        if n == 0 {
            let _ = typed.shutdown().await;
            return std::future::pending().await;
        }
        let _ = typed.write_all(&buf[..n]).await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;
    use tokio::time::timeout;

    use super::*;

    /// Input that fails after `n` bytes, as the terminal's does on `~.`.
    struct Leaves(usize);

    impl AsyncRead for Leaves {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 == 0 {
                return Poll::Ready(Err(io::Error::other("left")));
            }
            let n = self.0.min(buf.remaining());
            buf.put_slice(&vec![b'x'; n]);
            self.0 -= n;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn the_user_can_leave_whether_or_not_the_input_is_taken() {
        let limit = Duration::from_secs(10);
        let (typed, stuck) = duplex(TYPED_AHEAD);
        let left = timeout(limit, read_ahead(Leaves(TYPED_AHEAD), typed)).await;
        assert!(left.expect("stuck").is_err());
        drop(stuck);

        let (typed, exited) = duplex(TYPED_AHEAD);
        drop(exited);
        let left = timeout(limit, read_ahead(Leaves(3 * TYPED_AHEAD), typed)).await;
        assert!(left.expect("stuck").is_err());
    }

    #[test]
    fn only_terminal_and_locale_variables_cross() {
        for ok in ["TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE"] {
            assert!(env_allowed(ok), "{ok}");
        }
        for bad in [
            "PATH",
            "LD_PRELOAD",
            "BASH_ENV",
            "ENV",
            "term",
            "",
            "XLC_ALL",
        ] {
            assert!(!env_allowed(bad), "{bad}");
        }
    }
}
