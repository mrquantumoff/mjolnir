use std::io;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::tunnel::WindowSize;

/// The terminal on stdin, passing every key through, until dropped.
pub struct RawMode {
    before: libc::termios,
}

impl RawMode {
    pub fn enter() -> Result<Self> {
        // SAFETY: the kernel fills and reads one `termios`.
        unsafe {
            let mut before: libc::termios = std::mem::zeroed();
            check(libc::tcgetattr(0, &mut before)).context("reading the terminal's mode")?;
            let mut raw = before;
            libc::cfmakeraw(&mut raw);
            check(libc::tcsetattr(0, libc::TCSADRAIN, &raw)).context("setting the terminal raw")?;
            Ok(RawMode { before })
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &self.before) };
    }
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn input() -> impl AsyncRead + Unpin + Send + 'static {
    tokio::io::stdin()
}

pub fn output() -> impl AsyncWrite + Unpin + Send + 'static {
    tokio::io::stdout()
}

/// The terminal's size now and whenever it changes.
pub fn sizes() -> Result<watch::Receiver<WindowSize>> {
    let mut changes = signal(SignalKind::window_change())?;
    let (tx, rx) = watch::channel(size());
    tokio::spawn(async move {
        while changes.recv().await.is_some() {
            if tx.send(size()).is_err() {
                return;
            }
        }
    });
    Ok(rx)
}

fn size() -> WindowSize {
    [1, 0]
        .into_iter()
        .find_map(|fd| {
            // SAFETY: the kernel fills one `winsize`.
            let mut size: libc::winsize = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size) };
            (rc == 0 && size.ws_col > 0 && size.ws_row > 0).then_some(WindowSize {
                cols: size.ws_col,
                rows: size.ws_row,
                xpixel: size.ws_xpixel,
                ypixel: size.ws_ypixel,
            })
        })
        .unwrap_or_default()
}

/// Completes when this process is told to go in a way that would leave the
/// terminal raw.
pub async fn terminated() -> &'static str {
    let (Ok(mut term), Ok(mut hangup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = hangup.recv() => "SIGHUP",
    }
}
