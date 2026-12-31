//! The server's side of a shell: starts the program as this process's user,
//! on a PTY or on pipes, and adapts it to a stream's two ends.

use std::ffi::{CStr, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::watch;
use tokio::time::Sleep;

use super::{Exited, ShellRequest, WindowSize, env_allowed};

/// Once the program has exited, its terminal's output counts as over when
/// nothing has come for this long. A program it left in the background may
/// hold the terminal open forever.
const TTY_IDLE: Duration = Duration::from_millis(100);
/// And after this many more bytes, for one that never stops writing. The
/// kernel holds far less than this of what the program itself wrote.
const TTY_REST: usize = 1 << 20;

/// Variables that describe the server's own service, not the shell's.
const SERVICE_ENV: &[&str] = &[
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "LISTEN_FDNAMES",
    "LISTEN_FDS",
    "LISTEN_PID",
    "MAINPID",
    "MEMORY_PRESSURE_WATCH",
    "MEMORY_PRESSURE_WRITE",
    "NOTIFY_SOCKET",
    "SYSTEMD_EXEC_PID",
    "WATCHDOG_PID",
    "WATCHDOG_USEC",
];

/// Variables that describe the terminal the server was started from. The
/// client sends its own `TERM` and `COLORTERM`.
const TERMINAL_ENV: &[&str] = &[
    "TERM",
    "COLORTERM",
    "TERMCAP",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLUMNS",
    "LINES",
    "GPG_TTY",
    "SSH_TTY",
    "TMUX",
    "TMUX_PANE",
    "STY",
    "WINDOW",
    "WINDOWID",
    "VTE_VERSION",
    "KITTY_WINDOW_ID",
    "KITTY_PID",
    "KITTY_LISTEN_ON",
    "WEZTERM_PANE",
    "WEZTERM_UNIX_SOCKET",
    "ALACRITTY_WINDOW_ID",
    "KONSOLE_VERSION",
    "KONSOLE_DBUS_SESSION",
    "WT_SESSION",
];

/// A started program and its ends of the stream.
pub struct Program {
    pub process: Process,
    pub input: Box<dyn AsyncWrite + Unpin + Send>,
    pub output: Box<dyn AsyncRead + Unpin + Send>,
    /// Separate only without a terminal.
    pub errors: Option<ChildStderr>,
    pub pty: Option<Arc<Pty>>,
}

/// The program's process. Dropped before it has exited, it hangs up on the
/// program's process group, as closing a terminal window does.
pub struct Process {
    child: Child,
    exited: watch::Sender<bool>,
}

impl Process {
    /// Waits for the program, tells its streams, and returns its status the
    /// way a shell's `$?` gives it: 128 plus the signal for one that died
    /// of a signal.
    pub async fn wait(&mut self) -> Result<i32> {
        let status = self.child.wait().await.context("waiting for the shell")?;
        self.exited.send_replace(true);
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // `id` is `None` once the child was waited for, so its number
        // cannot be another process's by now.
        if let Some(pid) = self.child.id() {
            // SAFETY: plain system calls. The child leads its own group.
            unsafe {
                libc::kill(-(pid as i32), libc::SIGHUP);
                libc::kill(-(pid as i32), libc::SIGCONT);
            }
        }
    }
}

/// Starts what `request` asks for.
pub fn spawn(request: &ShellRequest) -> Result<Program> {
    let user = User::current();
    if let Some(asked) = &request.user {
        let name = user
            .name
            .as_deref()
            .unwrap_or(OsStr::new("a user without a name"));
        ensure!(
            name == OsStr::new(asked),
            "this server runs shells as {}, not as {asked}",
            name.display()
        );
    }
    let mut command = Command::new(&user.shell);
    let name = user.shell.file_name().unwrap_or(user.shell.as_os_str());
    match &request.command {
        Some(line) => {
            command.arg0(name).arg("-c").arg(line);
        }
        // A leading `-` is what makes a login shell.
        None => {
            let mut login = OsString::from("-");
            login.push(name);
            command.arg0(login);
        }
    }
    for name in SERVICE_ENV.iter().chain(TERMINAL_ENV) {
        command.env_remove(name);
    }
    command.env("SHELL", &user.shell).env("HOME", &user.home);
    if let Some(name) = &user.name {
        command.env("USER", name).env("LOGNAME", name);
    }
    for (name, value) in request.env.iter().filter(|(name, _)| env_allowed(name)) {
        command.env(name, value);
    }
    command.current_dir(if user.home.is_dir() {
        &user.home
    } else {
        Path::new("/")
    });
    let tty = request.tty.is_some();
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            // Ignored signals stay ignored across exec, and a server started
            // with nohup ignores SIGHUP.
            for signal in [
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
            ] {
                libc::signal(signal, libc::SIG_DFL);
            }
            check(libc::setsid())?;
            if tty {
                check(libc::ioctl(0, libc::TIOCSCTTY as _, 0))?;
            }
            Ok(())
        });
    }
    let starting = || format!("starting {}", user.shell.display());

    // `openpty` cannot make its descriptors close-on-exec, so no other
    // shell may fork before they are: holding this terminal's master, it
    // would keep the terminal from ever hanging up.
    static FORKING: Mutex<()> = Mutex::new(());
    let _forking = FORKING.lock().unwrap_or_else(|e| e.into_inner());

    let exited = watch::Sender::new(false);
    let gone = || Exited::new(exited.subscribe());
    let Some(size) = request.tty else {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().with_context(starting)?;
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = child.stdout.take().expect("stdout is piped");
        let errors = child.stderr.take();
        return Ok(Program {
            input: Box::new(Input::new(stdin, gone())),
            output: Box::new(stdout),
            errors,
            pty: None,
            process: Process { child, exited },
        });
    };

    let (pty, child) = {
        let (master, slave) = open_pty(size).context("opening a terminal")?;
        command
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        let child = command.spawn().with_context(starting)?;
        // SAFETY: an `OwnedFd` keeps its one descriptor open while it lives.
        let master = unsafe { AsyncFd::register(master) }.map_err(io::Error::from)?;
        (Pty(master), child)
    };
    // The command still holds the terminal's other side, and the terminal
    // ends only once every holder is gone.
    drop(command);
    let pty = Arc::new(pty);
    Ok(Program {
        input: Box::new(Input::new(
            PtyWriter {
                pty: pty.clone(),
                mid_line: false,
            },
            gone(),
        )),
        output: Box::new(PtyReader {
            pty: pty.clone(),
            exited: gone(),
            rest: TTY_REST,
            idle: None,
        }),
        errors: None,
        pty: Some(pty),
        process: Process { child, exited },
    })
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// The account this process runs as, from the user database, or from the
/// environment if it has no entry.
struct User {
    name: Option<OsString>,
    home: PathBuf,
    shell: PathBuf,
}

impl User {
    fn current() -> Self {
        let env = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
        let mut user = User::from_database().unwrap_or_else(|| User {
            name: env("USER"),
            home: env("HOME").unwrap_or_default().into(),
            shell: env("SHELL").unwrap_or_default().into(),
        });
        if user.home.as_os_str().is_empty() {
            user.home = "/".into();
        }
        if user.shell.as_os_str().is_empty() {
            user.shell = "/bin/sh".into();
        }
        user
    }

    fn from_database() -> Option<Self> {
        let mut buf = vec![0u8; 16 << 10];
        // SAFETY: the strings in `entry` point into `buf`, which outlives
        // the copies made of them here.
        unsafe {
            let mut entry: libc::passwd = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let rc = libc::getpwuid_r(
                libc::getuid(),
                &mut entry,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut found,
            );
            if rc != 0 || found.is_null() {
                return None;
            }
            let text = |p: *const libc::c_char| {
                OsStr::from_bytes(CStr::from_ptr(p).to_bytes()).to_os_string()
            };
            Some(User {
                name: Some(text(entry.pw_name)),
                home: text(entry.pw_dir).into(),
                shell: text(entry.pw_shell).into(),
            })
        }
    }
}

/// The master side of a terminal.
pub struct Pty(AsyncFd<OwnedFd>);

impl Pty {
    pub fn resize(&self, size: WindowSize) -> io::Result<()> {
        let size = winsize(size);
        // SAFETY: the kernel reads one `winsize`.
        check(unsafe { libc::ioctl(self.0.as_raw_fd(), libc::TIOCSWINSZ as _, &size) })?;
        Ok(())
    }
}

fn winsize(size: WindowSize) -> libc::winsize {
    libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: size.xpixel,
        ws_ypixel: size.ypixel,
    }
}

/// Opens a terminal, its master side nonblocking and both close-on-exec.
fn open_pty(size: WindowSize) -> Result<(OwnedFd, OwnedFd)> {
    let mut size = winsize(size);
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: `openpty` fills both descriptors, which are then owned here.
    let (master, slave) = unsafe {
        check(libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            // Taken as mutable on macOS and as const elsewhere.
            &raw mut size,
        ))?;
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    // SAFETY: plain calls on open descriptors.
    unsafe {
        for fd in [&master, &slave] {
            check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
        }
        let flags = check(libc::fcntl(master.as_raw_fd(), libc::F_GETFL))?;
        check(libc::fcntl(
            master.as_raw_fd(),
            libc::F_SETFL,
            flags | libc::O_NONBLOCK,
        ))?;
        // Backspace erases a whole UTF-8 character, not its last byte.
        let mut modes: libc::termios = std::mem::zeroed();
        check(libc::tcgetattr(slave.as_raw_fd(), &mut modes))?;
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            modes.c_iflag |= libc::IUTF8;
        }
        check(libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &modes))?;
    }
    Ok((master, slave))
}

/// What the program writes to its terminal.
struct PtyReader {
    pty: Arc<Pty>,
    exited: Exited,
    /// Bytes still taken once the program has exited.
    rest: usize,
    idle: Option<Pin<Box<Sleep>>>,
}

impl PtyReader {
    /// Reads until `buf` is full or the terminal has nothing more, since it
    /// hands out a few KiB at a time and each poll becomes one frame.
    /// `Ok(true)` once every holder of the other side is gone.
    fn fill(&self, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> io::Result<bool> {
        while buf.remaining() > 0 {
            let mut ready = match self.pty.0.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Ok(false),
            };
            let space = buf.initialize_unfilled();
            let read = ready.try_io(|fd| {
                // SAFETY: the kernel writes at most `space.len()` bytes.
                let n =
                    unsafe { libc::read(fd.as_raw_fd(), space.as_mut_ptr().cast(), space.len()) };
                usize::try_from(n).map_err(|_| io::Error::last_os_error())
            });
            match read {
                Ok(Ok(0)) => return Ok(true),
                Ok(Ok(n)) => buf.advance(n),
                // How Linux says that nobody holds the other side.
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Ok(true),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(e)) => return Err(e),
                Err(_not_ready) => {}
            }
        }
        Ok(false)
    }
}

impl AsyncRead for PtyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let ended = self.fill(cx, buf)?;
        let read = buf.filled().len() - before;
        let exited = self.exited.poll(cx);
        if read > 0 {
            self.idle = None;
            if exited {
                match self.rest.checked_sub(read) {
                    Some(rest) => self.rest = rest,
                    None => buf.set_filled(before),
                }
            }
            return Poll::Ready(Ok(()));
        }
        if ended {
            return Poll::Ready(Ok(()));
        }
        if !exited {
            return Poll::Pending;
        }
        self.idle
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(TTY_IDLE)))
            .as_mut()
            .poll(cx)
            .map(Ok)
    }
}

/// What the program reads from its terminal.
struct PtyWriter {
    pty: Arc<Pty>,
    /// Whether the last byte written left a line unfinished.
    mid_line: bool,
}

impl AsyncWrite for PtyWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            let mut ready = std::task::ready!(this.pty.0.poll_write_ready(cx))?;
            let wrote = ready.try_io(|fd| {
                // SAFETY: the kernel reads at most `buf.len()` bytes.
                let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
                usize::try_from(n).map_err(|_| io::Error::last_os_error())
            });
            match wrote {
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(done) => {
                    if let Ok(n @ 1..) = done {
                        this.mid_line = !matches!(buf[n - 1], b'\r' | b'\n');
                    }
                    return Poll::Ready(done);
                }
                Err(_not_ready) => {}
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// A terminal has no end of input to close, so the client's end is typed
    /// as Ctrl-D. In the middle of a line the first one only hands over what
    /// the line has so far.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let ctrl_d: &[u8] = if self.mid_line { &[4, 4] } else { &[4] };
        self.poll_write(cx, ctrl_d).map_ok(drop)
    }
}

/// The program's input. A program may stop reading or exit whenever it
/// likes; what the client still sends is then dropped, not an error.
struct Input<W> {
    to: Option<W>,
    exited: Exited,
}

impl<W> Input<W> {
    fn new(to: W, exited: Exited) -> Self {
        Input {
            to: Some(to),
            exited,
        }
    }
}

impl<W: AsyncWrite + Unpin> Input<W> {
    /// Runs `op` on the program's end, or gives `gone` when it has none.
    fn poll_with<T>(
        &mut self,
        cx: &mut TaskContext<'_>,
        gone: T,
        op: impl FnOnce(Pin<&mut W>, &mut TaskContext<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.exited.poll(cx) {
            self.to = None;
        }
        let Some(to) = &mut self.to else {
            return Poll::Ready(Ok(gone));
        };
        match op(Pin::new(to), cx) {
            Poll::Ready(Err(_)) => {
                self.to = None;
                Poll::Ready(Ok(gone))
            }
            other => other,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Input<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_with(cx, buf.len(), |to, cx| to.poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_with(cx, (), |to, cx| to.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_with(cx, (), |to, cx| to.poll_shutdown(cx)))?;
        self.to = None;
        Poll::Ready(Ok(()))
    }
}
