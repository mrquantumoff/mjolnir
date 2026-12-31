use std::io::{self, IsTerminal};
use std::os::fd::RawFd;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::OutputClosed;
use crate::tunnel::WindowSize;

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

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
        // Without draining, which would wait forever for a terminal that has
        // stopped taking output.
        // SAFETY: as above.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.before) };
    }
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Stdin. `raw` is for Windows, where a raw console is read its own way.
pub fn input(_raw: bool) -> impl AsyncRead + Unpin + Send + 'static {
    Stdio::Idle(0)
}

pub fn output() -> impl AsyncWrite + Unpin + Send + 'static {
    Stdio::Idle(1)
}

pub fn errors() -> impl AsyncWrite + Unpin + Send + 'static {
    Stdio::Idle(2)
}

/// One of this process's standard streams, read or written on a thread
/// that may block. Whoever started this process may have made the stream
/// nonblocking, as rsync does, and may do so at any time. The standard
/// library, and tokio with it, then fails and loses data; this waits.
enum Stdio {
    Idle(RawFd),
    Busy(RawFd, JoinHandle<io::Result<Vec<u8>>>),
}

/// Most bytes one call moves.
const CHUNK: usize = 64 << 10;

impl Stdio {
    fn fd(&self) -> RawFd {
        match self {
            Stdio::Idle(fd) | Stdio::Busy(fd, _) => *fd,
        }
    }

    fn start(&mut self, work: impl FnOnce(RawFd) -> io::Result<Vec<u8>> + Send + 'static) {
        let fd = self.fd();
        *self = Stdio::Busy(fd, tokio::task::spawn_blocking(move || work(fd)));
    }

    /// Waits for the call in progress, if any, and gives what it read.
    fn poll_done(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Vec<u8>>> {
        let Stdio::Busy(fd, call) = self else {
            return Poll::Ready(Ok(Vec::new()));
        };
        let done = ready!(Pin::new(call).poll(cx));
        *self = Stdio::Idle(*fd);
        Poll::Ready(done.unwrap_or_else(|e| Err(io::Error::other(e))))
    }
}

/// Repeats `call`, a read or a write on `fd`, until it gets somewhere.
fn persist(
    fd: RawFd,
    events: libc::c_short,
    call: impl Fn() -> libc::ssize_t,
) -> io::Result<usize> {
    loop {
        if let Ok(n) = usize::try_from(call()) {
            return Ok(n);
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => {
                let mut wait = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                // SAFETY: the kernel reads and fills one `pollfd`.
                unsafe { libc::poll(&mut wait, 1, -1) };
            }
            _ => return Err(e),
        }
    }
}

impl AsyncRead for Stdio {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Stdio::Idle(_) = *self {
            let room = buf.remaining().min(CHUNK);
            self.start(move |fd| {
                let mut read = vec![0u8; room];
                let to = read.as_mut_ptr();
                // SAFETY: the kernel fills at most the `room` bytes of `read`.
                let n = persist(fd, libc::POLLIN, || unsafe {
                    libc::read(fd, to.cast(), room)
                })?;
                read.truncate(n);
                Ok(read)
            });
        }
        let read = ready!(self.poll_done(cx))?;
        buf.put_slice(&read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stdio {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_done(cx))?;
        let taken = buf[..buf.len().min(CHUNK)].to_vec();
        let n = taken.len();
        self.start(move |fd| {
            let mut left = &taken[..];
            while !left.is_empty() {
                let wrote = persist(fd, libc::POLLOUT, || {
                    // SAFETY: the kernel reads at most `left.len()` bytes.
                    unsafe { libc::write(fd, left.as_ptr().cast(), left.len()) }
                });
                let wrote = wrote.map_err(|e| match e.kind() {
                    io::ErrorKind::BrokenPipe => io::Error::other(OutputClosed),
                    _ => e,
                })?;
                left = &left[wrote..];
            }
            Ok(Vec::new())
        });
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_done(cx).map_ok(drop)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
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
    // Before the handler goes in: under nohup a hangup must end nothing.
    let stays = ignored(libc::SIGHUP);
    let (Ok(mut term), Ok(mut hangup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = hangup.recv(), if !stays => "SIGHUP",
    }
}

fn ignored(signal: libc::c_int) -> bool {
    // SAFETY: the kernel fills one `sigaction`.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut now) == 0
            && now.sa_sigaction == libc::SIG_IGN
    }
}
