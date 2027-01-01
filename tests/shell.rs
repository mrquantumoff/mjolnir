//! Shells over loopback: commands on pipes and on terminals, their ends,
//! permits, jump hosts, and the CLI on a terminal of its own.
#![cfg(unix)]

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use anyhow::Result;
use mjolnir::keys::{AuthorizedKey, KeyOption};
use mjolnir::tunnel::{
    Authorize, ClientConfig, Events, Jump, Permits, Policy, Question, ServerConfig, ShellRequest,
    TunnelClient, TunnelServer, WindowSize,
};
use mjolnir::{Cipher, PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const LIMIT: Duration = Duration::from_secs(30);

struct Server {
    addr: SocketAddr,
    key: PublicKey,
}

async fn serve(client: &PrivateKey, options: Vec<KeyOption>, defaults: Permits) -> Server {
    let entry = AuthorizedKey {
        key: client.public_key(),
        options,
    };
    let server = TunnelServer::bind("127.0.0.1:0".parse().unwrap(), {
        let mut cfg = ServerConfig::new(
            PrivateKey::generate(),
            Policy::new(&[entry], defaults).unwrap(),
        );
        cfg.events = Events::stderr();
        cfg.verbose = true;
        cfg
    })
    .await
    .unwrap();
    let (addr, key) = (server.local_addr().unwrap(), server.public_key());
    tokio::spawn(server.run());
    Server { addr, key }
}

async fn shell_server(client: &PrivateKey) -> Server {
    serve(client, vec![KeyOption::Shell], Permits::default()).await
}

fn cfg(server: &Server, key: &PrivateKey, conns: u32) -> ClientConfig {
    let mut cfg = ClientConfig::new(server.addr.to_string(), key.clone(), server.key);
    cfg.cipher = Cipher::Aes256Gcm;
    cfg.conns = conns;
    cfg.events = Events::stderr();
    cfg.verbose = true;
    cfg
}

const SIZE: WindowSize = WindowSize {
    cols: 91,
    rows: 37,
    xpixel: 910,
    ypixel: 740,
};

fn request(command: &str, tty: bool) -> ShellRequest {
    let mut request = ShellRequest::default();
    request.command = Some(command.into());
    request.env = vec![("TERM".into(), "xterm-test".into())];
    request.tty = tty.then_some(SIZE);
    request.obscure = Some(Duration::from_millis(20));
    request
}

/// A shell in progress and this side's ends of it.
struct Running {
    input: Option<DuplexStream>,
    output: DuplexStream,
    errors: DuplexStream,
    size: watch::Sender<WindowSize>,
    status: JoinHandle<Result<i32, mjolnir::tunnel::Error>>,
}

async fn start(cfg: ClientConfig, request: ShellRequest) -> Running {
    let client = TunnelClient::connect(cfg).await.unwrap();
    let (input, stdin) = tokio::io::duplex(1 << 16);
    let (stdout, output) = tokio::io::duplex(1 << 16);
    let (stderr, errors) = tokio::io::duplex(1 << 16);
    let (size, sizes) = watch::channel(request.tty.unwrap_or_default());
    let status = tokio::spawn(client.shell(request, stdin, stdout, stderr, sizes, || Ok(())));
    Running {
        input: Some(input),
        output,
        errors,
        size,
        status,
    }
}

impl Running {
    async fn type_in(&mut self, text: &str) {
        let input = self.input.as_mut().unwrap();
        input.write_all(text.as_bytes()).await.unwrap();
    }

    /// Reads output until it contains `text`, and returns all of it.
    async fn read_until(&mut self, text: &str) -> String {
        let mut got = String::new();
        let mut buf = [0u8; 4096];
        while !got.contains(text) {
            let read = timeout(LIMIT, self.output.read(&mut buf)).await;
            let n = read.unwrap_or_else(|_| panic!("no {text:?} in {got:?}"));
            let n = n.unwrap();
            assert!(n > 0, "output ended without {text:?}: {got:?}");
            got += &String::from_utf8_lossy(&buf[..n]);
        }
        got
    }

    /// The rest of stdout and stderr, and the status.
    async fn finish(mut self) -> (Vec<u8>, Vec<u8>, i32) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let all = async {
            tokio::try_join!(
                self.output.read_to_end(&mut out),
                self.errors.read_to_end(&mut err)
            )
            .unwrap();
            self.status.await.unwrap().unwrap()
        };
        let status = timeout(LIMIT, all).await.expect("the shell must end");
        (out, err, status)
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_keeps_stdout_stderr_and_status_apart() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    // Its input stays open, which must not hold up the end.
    let run = start(
        cfg(&server, &key, 1),
        request("echo out; echo err >&2; test -t 0 || exit 7", false),
    )
    .await;
    let (out, err, status) = run.finish().await;
    assert_eq!((text(&out), text(&err)), ("out\n".into(), "err\n".into()));
    assert_eq!(status, 7);

    let run = start(cfg(&server, &key, 1), request("kill -TERM $$", false)).await;
    assert_eq!(run.finish().await.2, 128 + 15);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_gets_all_of_stdin_and_sees_its_end() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    for conns in [1, 4] {
        let mut run = start(cfg(&server, &key, conns), request("cat", false)).await;
        let data: Vec<u8> = (0..20u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        let mut input = run.input.take().unwrap();
        let sent = data.clone();
        tokio::spawn(async move {
            input.write_all(&sent).await.unwrap();
        });
        let (out, _, status) = run.finish().await;
        assert!(out == data, "{conns} connections: {} bytes came", out.len());
        assert_eq!(status, 0);
    }
}

/// Input the command never reads is dropped, not an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_may_ignore_its_input() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let mut run = start(
        cfg(&server, &key, 1),
        request("exec <&-; sleep 0.3; echo done", false),
    )
    .await;
    let mut input = run.input.take().unwrap();
    tokio::spawn(async move { while input.write_all(&[0; 65536]).await.is_ok() {} });
    let (out, _, status) = run.finish().await;
    assert_eq!((text(&out), status), ("done\n".into(), 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_has_the_clients_size_and_type_and_follows_a_resize() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let script = "stty size; echo $TERM; trap 'stty size; exit 3' WINCH; \
                  echo ready; while :; do sleep 0.05; done";
    let mut run = start(
        cfg(&server, &key, 1),
        request(
            &format!("exec sh -c \"{script}\"").replace("$TERM", "\\$TERM"),
            true,
        ),
    )
    .await;
    let got = run.read_until("ready").await;
    assert!(got.contains("37 91"), "{got:?}");
    assert!(got.contains("xterm-test"), "{got:?}");
    run.size.send_replace(WindowSize {
        cols: 120,
        rows: 50,
        ..SIZE
    });
    let (out, _, status) = run.finish().await;
    assert!(text(&out).contains("50 120"), "{:?}", text(&out));
    assert_eq!(status, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_echoes_interrupts_and_ends_on_ctrl_d() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let mut run = start(cfg(&server, &key, 1), request("PS1='% ' exec sh -i", true)).await;
    run.type_in("sleep 600\n").await;
    run.read_until("sleep 600").await;
    sleep(Duration::from_millis(300)).await;
    run.type_in("\x03").await;
    run.type_in("echo sum $((40 + 2))\n").await;
    run.read_until("sum 42").await;
    run.type_in("exit 5\n").await;
    assert_eq!(run.finish().await.2, 5);

    // The client's end of input is a Ctrl-D.
    let mut run = start(cfg(&server, &key, 1), request("cat; echo over", true)).await;
    run.type_in("line\n").await;
    run.read_until("line\r\nline\r\n").await;
    run.input = None;
    let (out, _, status) = run.finish().await;
    assert!(text(&out).ends_with("over\r\n"), "{:?}", text(&out));
    assert_eq!(status, 0);

    // Also in the middle of a line.
    let mut run = start(cfg(&server, &key, 1), request("cat; echo over", true)).await;
    run.type_in("li").await;
    run.input = None;
    let (out, _, status) = run.finish().await;
    assert!(text(&out).ends_with("over\r\n"), "{:?}", text(&out));
    assert_eq!(status, 0);
}

/// A program may let go of its terminal before it is done.
/// However often a program wants the cover traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_obscuring_interval_works() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    for every in [Duration::ZERO, Duration::MAX] {
        let mut request = request("read line; echo got $line", true);
        request.obscure = Some(every);
        let mut run = start(cfg(&server, &key, 1), request).await;
        run.type_in("it\n").await;
        run.read_until("got it").await;
        assert_eq!(run.finish().await.2, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_the_terminal_does_not_hang_up() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let command = "echo hi; exec <&- >&- 2>&-; sleep 0.5; exit 5";
    let mut run = start(cfg(&server, &key, 1), request(command, true)).await;
    run.input = None;
    assert_eq!(run.finish().await.2, 5);
}

/// Without a command the program is the user's login shell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_command_gives_a_login_shell() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let mut request = request("", false);
    request.command = None;
    let mut run = start(cfg(&server, &key, 1), request).await;
    run.type_in("echo \"name $0\"\nexit 4\n").await;
    let (out, _, status) = run.finish().await;
    assert!(text(&out).contains("name -"), "{:?}", text(&out));
    assert_eq!(status, 4);
}

/// Every byte a terminal program draws arrives, in order, whatever the
/// number of connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_carries_a_flood_of_output() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    for conns in [1, 4] {
        let run = start(
            cfg(&server, &key, conns),
            request("stty -opost; seq -f %.0f 1 2000000", true),
        )
        .await;
        let (out, _, status) = run.finish().await;
        let expected: String = (1..=2_000_000).map(|n| format!("{n}\n")).collect();
        assert_eq!(out.len(), expected.len(), "{conns} connections");
        assert!(out == expected.as_bytes(), "{conns} connections: reordered");
        assert_eq!(status, 0);
    }
}

/// A program left in the background holds the terminal open, silently or
/// writing without end. The shell is over all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_programs_do_not_keep_a_terminal_shell_open() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    for left in ["sleep 20", "yes"] {
        let command = format!("trap '' HUP; {left} & echo pid $!; sleep 0.2; exit 6");
        let begun = Instant::now();
        let run = start(
            cfg(&server, &key, 1),
            request(
                &format!("exec sh -c \"{}\"", command.replace("$!", "\\$!")),
                true,
            ),
        )
        .await;
        let (out, _, status) = run.finish().await;
        let out = text(&out);
        let pid = out.split("pid ").nth(1).unwrap();
        let pid: i32 = pid.lines().next().unwrap().trim().parse().unwrap();
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(status, 6, "{left}");
        assert!(begun.elapsed() < Duration::from_secs(10), "{left}");
    }
}

fn alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

/// A client that goes away hangs up on what it ran, terminal or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_the_client_hangs_up_on_the_program() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    // What the client did with its input before it left: nothing, end it, or
    // send more than the program takes. More rounds than a key may hold
    // sessions, so each must free its place.
    let inputs = ["open", "ended", "unread"];
    for (tty, input) in [false, true, false, true]
        .into_iter()
        .flat_map(|tty| inputs.map(|input| (tty, input)))
    {
        let command = "echo pid $$ end; exec sleep 600";
        let mut run = start(cfg(&server, &key, 1), request(command, tty)).await;
        let got = run.read_until("end").await;
        let pid: i32 = got.split_whitespace().nth(1).unwrap().parse().unwrap();
        match input {
            "ended" => run.input = None,
            "unread" => run.type_in(&"x\n".repeat(150_000)).await,
            _ => {}
        }
        sleep(Duration::from_millis(100)).await;
        // A terminal's Ctrl-D is not read by `sleep`, so it is there still.
        assert!(alive(pid));
        run.status.abort();
        let deadline = Instant::now() + LIMIT;
        while alive(pid) {
            assert!(
                Instant::now() < deadline,
                "tty {tty}, input {input}: {pid} still runs"
            );
            sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Taking `shell` from a key hangs up on what it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_ends_when_its_permit_is_taken_back() {
    struct Shells(AtomicBool);
    impl Authorize for Shells {
        async fn permits(&self, _: Question) -> Result<Option<Permits>> {
            Ok(Some({
                let mut permits = Permits::default();
                permits.shell = self.0.load(Relaxed);
                permits
            }))
        }
    }
    let key = PrivateKey::generate();
    for tty in [false, true] {
        let shells = Arc::new(Shells(AtomicBool::new(true)));
        let server = TunnelServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            ServerConfig::new(PrivateKey::generate(), shells.clone()),
        )
        .await
        .unwrap();
        let (addr, handle) = (server.local_addr().unwrap(), server.handle());
        let at = Server {
            addr,
            key: server.public_key(),
        };
        tokio::spawn(server.run());
        let mut run = start(cfg(&at, &key, 1), request("echo $$; sleep 1000", tty)).await;
        let pid = run.read_until("\n").await.trim().parse().unwrap();
        shells.0.store(false, Relaxed);
        handle.recheck(&key.public_key());
        let ended = timeout(LIMIT, run.status).await.unwrap().unwrap();
        let why = format!("{:#}", ended.unwrap_err());
        assert!(why.contains("no longer permitted"), "{why}");
        timeout(LIMIT, async {
            while alive(pid) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("what it ran goes on");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_needs_its_permit() {
    let key = PrivateKey::generate();
    let everything = {
        let mut permits = Permits::default();
        permits.open = vec!["*".parse().unwrap()];
        permits.listen = vec!["*".parse().unwrap()];
        permits
    };
    let server = serve(&key, vec![], everything).await;
    for tty in [false, true] {
        let run = start(cfg(&server, &key, 1), request("true", tty)).await;
        let err = timeout(LIMIT, run.status).await.unwrap().unwrap();
        let err = format!("{:#}", err.unwrap_err());
        assert_eq!(
            err,
            "the server said: shells are not permitted for this key"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_terminal_and_locale_variables_reach_the_program() {
    let key = PrivateKey::generate();
    let server = shell_server(&key).await;
    let mut request = request("echo \"[$LC_TEST][$BASH_ENV][$MJOLNIR_TEST]\"", false);
    for name in ["LC_TEST", "BASH_ENV", "MJOLNIR_TEST"] {
        request.env.push((name.into(), "set".into()));
    }
    let run = start(cfg(&server, &key, 1), request).await;
    assert_eq!(text(&run.finish().await.0), "[set][][]\n");
}

/// The jump host may open the target's port and nothing more: it runs no
/// shell for this key itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_goes_through_a_jump_host() {
    let key = PrivateKey::generate();
    let target = shell_server(&key).await;
    let open = KeyOption::PermitOpen(target.addr.to_string());
    let relay = serve(&key, vec![open], Permits::default()).await;
    let jump = Jump {
        addr: relay.addr.to_string().parse().unwrap(),
        peer: relay.key,
    };
    for conns in [1, 4] {
        let mut cfg = cfg(&target, &key, conns);
        cfg.jumps = vec![jump.clone()];
        let run = start(cfg, request("stty -opost; seq 1 500000; exit 9", true)).await;
        let (out, _, status) = run.finish().await;
        let expected: String = (1..=500_000).map(|n| format!("{n}\n")).collect();
        assert!(out == expected.as_bytes(), "{} bytes came", out.len());
        assert_eq!(status, 9);
    }
    let run = start(cfg(&relay, &key, 1), request("true", false)).await;
    assert!(run.status.await.unwrap().is_err(), "the relay ran a shell");
}

/// `mjolnir shell` and its key file, ready to run.
struct Cli {
    dir: tempfile::TempDir,
    server: Server,
}

impl Cli {
    async fn new() -> Self {
        let key = PrivateKey::generate();
        let dir = tempfile::tempdir().unwrap();
        key.save(&dir.path().join("key")).unwrap();
        Cli {
            server: shell_server(&key).await,
            dir,
        }
    }

    fn command(&self, args: &[&str]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_mjolnir"));
        command
            .arg("shell")
            .arg("--key")
            .arg(self.dir.path().join("key"))
            .arg("--peer")
            .arg(self.server.key.to_string())
            .arg(self.server.addr.to_string())
            .args(args)
            .kill_on_drop(true);
        command
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_pipes_a_command_and_exits_with_its_status() {
    let cli = Cli::new().await;
    let run = cli
        .command(&["--", "cat; echo err >&2; exit 42"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = run.unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"in\n").await.unwrap();
    drop(stdin);
    let out = timeout(LIMIT, child.wait_with_output()).await.unwrap();
    let out = out.unwrap();
    assert_eq!(
        (text(&out.stdout), text(&out.stderr)),
        ("in\n".into(), "err\n".into())
    );
    assert_eq!(out.status.code(), Some(42));

    // mjolnir's own failures are 255, usage errors included, and even when
    // nobody can be told.
    for bad in ["-z", "exec >&2; yes"] {
        let mut child = cli
            .command(&[bad])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        // One byte is enough; the rest finds nobody.
        stderr.read_exact(&mut [0]).await.unwrap();
        drop(stderr);
        let status = timeout(LIMIT, child.wait()).await.unwrap().unwrap();
        assert_eq!(status.code(), Some(255), "{bad}");
    }
    let bad = tokio::process::Command::new(env!("CARGO_BIN_EXE_mjolnir"))
        .args(["shell", "127.0.0.1:1", "--key", "/nonexistent", "--peer"])
        .arg(cli.server.key.to_string())
        .output();
    assert_eq!(bad.await.unwrap().status.code(), Some(255));
}

/// The terminal `mjolnir shell` itself runs on.
struct Screen {
    master: tokio::fs::File,
    slave: std::os::fd::OwnedFd,
}

impl Screen {
    fn new() -> Self {
        use std::os::fd::{FromRawFd, OwnedFd};
        let (mut master, mut slave) = (-1, -1);
        let mut size = libc::winsize {
            ws_row: 33,
            ws_col: 77,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let rc = libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut size,
            );
            assert_eq!(rc, 0);
            for fd in [master, slave] {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Screen {
                master: std::fs::File::from_raw_fd(master).into(),
                slave: OwnedFd::from_raw_fd(slave),
            }
        }
    }

    fn is_raw(&self) -> bool {
        use std::os::fd::AsRawFd;
        unsafe {
            let mut modes: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(self.slave.as_raw_fd(), &mut modes), 0);
            modes.c_lflag & (libc::ICANON | libc::ECHO | libc::ISIG) == 0
        }
    }

    fn attach(&self, mut command: tokio::process::Command) -> tokio::process::Child {
        command
            .stdin(self.slave.try_clone().unwrap())
            .stdout(self.slave.try_clone().unwrap())
            .stderr(self.slave.try_clone().unwrap())
            .spawn()
            .unwrap()
    }

    async fn read_until(&mut self, text: &str) -> String {
        let mut got = String::new();
        let mut buf = [0u8; 4096];
        while !got.contains(text) {
            let read = timeout(LIMIT, self.master.read(&mut buf)).await;
            let n = read.unwrap_or_else(|_| panic!("no {text:?} in {got:?}"));
            got += &String::from_utf8_lossy(&buf[..n.unwrap()]);
        }
        got
    }

    async fn type_in(&mut self, text: &str) {
        self.master.write_all(text.as_bytes()).await.unwrap();
        self.master.flush().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_takes_over_a_terminal_and_gives_it_back() {
    let cli = Cli::new().await;
    let mut screen = Screen::new();
    assert!(!screen.is_raw());
    let mut child = screen.attach(cli.command(&["-t", "stty size; PS1='% ' exec sh -i"]));
    screen.read_until("33 77").await;
    assert!(screen.is_raw());
    // Ctrl-C goes to the program there, not to mjolnir here.
    screen.type_in("sleep 600\r").await;
    screen.read_until("sleep 600").await;
    sleep(Duration::from_millis(300)).await;
    screen.type_in("\x03").await;
    screen.type_in("echo sum $((40 + 2))\r").await;
    screen.read_until("sum 42").await;
    screen.type_in("exit 5\r").await;
    let status = timeout(LIMIT, child.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(5));
    assert!(!screen.is_raw(), "the terminal was left raw");

    // `~.` leaves a program that would not, and so does SIGTERM.
    for by_signal in [false, true] {
        let mut child = screen.attach(cli.command(&["-t", "echo up; sleep 600"]));
        screen.read_until("up").await;
        assert!(screen.is_raw());
        if by_signal {
            unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) };
        } else {
            screen.type_in("\r~.").await;
        }
        let status = timeout(LIMIT, child.wait()).await.unwrap().unwrap();
        assert_eq!(status.code(), Some(255));
        assert!(!screen.is_raw(), "the terminal was left raw");
    }
}

/// A terminal that takes no more output must not keep `~.` or a signal from
/// ending the client, whether or not the program has exited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_can_leave_a_stuck_terminal() {
    let cli = Cli::new().await;
    for command in [
        "echo up; yes",
        "echo up; head -c 200000 /dev/zero | tr '\\0' x",
    ] {
        for by_signal in [false, true] {
            let mut screen = Screen::new();
            let mut child = screen.attach(cli.command(&["-t", command]));
            screen.read_until("up").await;
            sleep(Duration::from_millis(700)).await;
            assert!(screen.is_raw());
            if by_signal {
                unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) };
            } else {
                screen.type_in("\r~.").await;
            }
            let status = timeout(LIMIT, child.wait()).await;
            let status = status.unwrap_or_else(|_| panic!("{command}, signal {by_signal}: stuck"));
            assert_eq!(status.unwrap().code(), Some(255));
            assert!(!screen.is_raw(), "the terminal was left raw");
        }
    }
}

/// rsync gives the program it runs nonblocking pipes, and what fails on
/// them loses data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_works_on_nonblocking_pipes() {
    use std::os::fd::{AsRawFd, OwnedFd};
    let cli = Cli::new().await;
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    theirs.set_nonblocking(true).unwrap();
    ours.set_nonblocking(true).unwrap();
    assert!(theirs.as_raw_fd() > 2);
    let theirs = OwnedFd::from(theirs);
    let mut command = cli.command(&["cat"]);
    command.stdin(theirs.try_clone().unwrap()).stdout(theirs);
    let mut child = command.spawn().unwrap();
    drop(command);
    let (mut r, mut w) = tokio::net::UnixStream::from_std(ours).unwrap().into_split();
    let data: Vec<u8> = (0..20u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
    let sent = data.clone();
    let sending = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    // Read slowly at first, so the pipe fills up.
    sleep(Duration::from_millis(500)).await;
    timeout(LIMIT, r.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    sending.await.unwrap();
    assert!(got == data, "{} bytes came", got.len());
    assert!(child.wait().await.unwrap().success());
}

/// The parts of ssh's command line that reach the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_takes_sshs_options() {
    let cli = Cli::new().await;
    let known_hosts = cli.dir.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!("{} {}\n", cli.server.addr, cli.server.key),
    )
    .unwrap();
    let port = cli.server.addr.port().to_string();
    let run = |args: &[&str]| {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mjolnir"))
            .arg("shell")
            .arg("-i")
            .arg(cli.dir.path().join("key"))
            .arg(format!("-oUserKnownHostsFile={}", known_hosts.display()))
            .args(args)
            .stdin(Stdio::null())
            .output();
        async move { timeout(LIMIT, output).await.unwrap().unwrap() }
    };
    let me = run(&["-p", &port, "127.0.0.1", "id", "-un"]).await;
    let me = text(&me.stdout).trim().to_string();
    assert!(!me.is_empty());
    let as_me = format!("{me}@127.0.0.1");
    let out = run(&["-p", &port, &as_me, "echo", "$((1 + 1))"]).await;
    assert_eq!(text(&out.stdout), "2\n");
    let out = run(&["-p", &port, "-l", "someone-else", "127.0.0.1", "true"]).await;
    assert_eq!(out.status.code(), Some(255));
    let err = text(&out.stderr);
    assert!(
        err.contains(&format!("runs shells as {me}, not as someone-else")),
        "{err}"
    );
    // Under nohup a hangup ends nothing.
    let mut nohup = tokio::process::Command::new("nohup")
        .arg(env!("CARGO_BIN_EXE_mjolnir"))
        .args(["shell", "-oConnectTimeout=20", "-i"])
        .arg(cli.dir.path().join("key"))
        .arg(format!("-oUserKnownHostsFile={}", known_hosts.display()))
        .args(["-p", &port, "127.0.0.1", "echo up; sleep 1; exit 6"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = nohup.stdout.take().unwrap();
    out.read_exact(&mut [0; 3]).await.unwrap();
    unsafe { libc::kill(nohup.id().unwrap() as i32, libc::SIGHUP) };
    let status = timeout(LIMIT, nohup.wait()).await.unwrap().unwrap();
    assert_eq!(status.code(), Some(6));
    // A key is never trusted for having been offered.
    let out = run(&["-p", "1", "127.0.0.1", "true"]).await;
    assert_eq!(out.status.code(), Some(255));
    let err = text(&out.stderr);
    assert!(
        err.contains("public key of 127.0.0.1:1 is not known"),
        "{err}"
    );
}
