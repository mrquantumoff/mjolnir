use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows_sys::Win32::Globalization::CP_UTF8;
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT,
    ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
    GetConsoleOutputCP, GetConsoleScreenBufferInfo, ReadConsoleW, SetConsoleMode,
    SetConsoleOutputCP,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::tunnel::WindowSize;

/// How often the console's size is looked at. Only a console in another
/// input mode reports a change by itself.
const SIZE_POLL: Duration = Duration::from_millis(250);

fn stdin() -> HANDLE {
    io::stdin().as_raw_handle()
}

fn stdout() -> HANDLE {
    io::stdout().as_raw_handle()
}

pub fn stdin_is_terminal() -> bool {
    mode(stdin()).is_ok()
}

/// The console, passing every key through as a terminal would and drawing
/// what terminal programs send, until dropped.
pub struct RawMode {
    input: CONSOLE_MODE,
    /// `None` if stdout is no console.
    output: Option<(CONSOLE_MODE, u32)>,
}

impl RawMode {
    pub fn enter() -> Result<Self> {
        let input = mode(stdin()).context("reading the console's mode")?;
        let raw = input & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT)
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        // SAFETY: plain calls on this process's console handles.
        let output = mode(stdout())
            .ok()
            .map(|mode| (mode, unsafe { GetConsoleOutputCP() }));
        let entered = RawMode { input, output };
        unsafe {
            check(SetConsoleMode(stdin(), raw)).context("setting the console raw")?;
            if let Some((mode, _)) = output {
                let drawing = mode
                    | ENABLE_PROCESSED_OUTPUT
                    | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                    | DISABLE_NEWLINE_AUTO_RETURN;
                check(SetConsoleMode(stdout(), drawing))
                    .context("turning on the console's terminal sequences")?;
                SetConsoleOutputCP(CP_UTF8);
            }
        }
        Ok(entered)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: as above.
        unsafe {
            SetConsoleMode(stdin(), self.input);
            if let Some((mode, code_page)) = self.output {
                SetConsoleMode(stdout(), mode);
                SetConsoleOutputCP(code_page);
            }
        }
    }
}

fn mode(handle: HANDLE) -> io::Result<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: the call fills one mode.
    check(unsafe { GetConsoleMode(handle, &mut mode) })?;
    Ok(mode)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Stdin, or with `raw` the keys typed, as UTF-8.
pub fn input(raw: bool) -> impl AsyncRead + Unpin + Send + 'static {
    Input { raw, from: None }
}

/// Reads nothing until it is polled. A console read keeps the mode it
/// started in, so one from before raw mode would hold and echo a whole line.
struct Input {
    raw: bool,
    from: Option<DuplexStream>,
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let raw = self.raw;
        let from = self.from.get_or_insert_with(|| start_reading(raw));
        Pin::new(from).poll_read(cx, buf)
    }
}

/// The standard library's stdin would take Ctrl-Z on a raw console as the
/// end of the input.
fn start_reading(raw: bool) -> DuplexStream {
    let (mut keys, input) = tokio::io::duplex(64 << 10);
    let runtime = tokio::runtime::Handle::current();
    if !raw {
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut keys).await;
        });
        return input;
    }
    std::thread::spawn(move || {
        let mut units = [0u16; 1024];
        // The first half of a character whose second half has not come.
        let mut held = 0;
        loop {
            let mut read = 0;
            // SAFETY: the call fills at most the units after `held`.
            let ok = unsafe {
                ReadConsoleW(
                    stdin(),
                    units[held..].as_mut_ptr().cast(),
                    (units.len() - held) as u32,
                    &mut read,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return;
            }
            let have = held + read as usize;
            held = usize::from(have > 0 && (0xD800..0xDC00).contains(&units[have - 1]));
            let text = String::from_utf16_lossy(&units[..have - held]);
            if runtime.block_on(keys.write_all(text.as_bytes())).is_err() {
                return;
            }
            if held == 1 {
                units[0] = units[have - 1];
            }
        }
    });
    input
}

/// Stdout as bytes. The standard library's fails on what is not UTF-8.
pub fn output() -> impl AsyncWrite + Unpin + Send + 'static {
    let mut copy: HANDLE = std::ptr::null_mut();
    // SAFETY: the copy is this process's own, and owned by the file.
    unsafe {
        let process = GetCurrentProcess();
        let ok = DuplicateHandle(
            process,
            stdout(),
            process,
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
        assert!(ok != 0, "stdout cannot be duplicated");
        tokio::fs::File::from_std(OwnedHandle::from_raw_handle(copy).into())
    }
}

pub fn errors() -> impl AsyncWrite + Unpin + Send + 'static {
    tokio::io::stderr()
}

/// The console's size now and whenever it changes.
pub fn sizes() -> Result<watch::Receiver<WindowSize>> {
    let (tx, rx) = watch::channel(size());
    tokio::spawn(async move {
        while !tx.is_closed() {
            tokio::time::sleep(SIZE_POLL).await;
            let now = size();
            tx.send_if_modified(|size| std::mem::replace(size, now) != now);
        }
    });
    Ok(rx)
}

fn size() -> WindowSize {
    // SAFETY: the call fills one struct of plain numbers.
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    if unsafe { GetConsoleScreenBufferInfo(stdout(), &mut info) } == 0 {
        return WindowSize::default();
    }
    let window = info.srWindow;
    WindowSize {
        cols: (window.Right - window.Left + 1) as u16,
        rows: (window.Bottom - window.Top + 1) as u16,
        ..WindowSize::default()
    }
}

/// Never: Windows ends a console's processes along with it.
pub async fn terminated() -> &'static str {
    std::future::pending().await
}
