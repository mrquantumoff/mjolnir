//! End-to-end tunnels over loopback: `-L` and `-R` forwards with one and
//! several connections per stream, permits, and aborts.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mjolnir::keys::{AuthorizedKey, KeyOption};
use mjolnir::tunnel::{
    Authorize, Backoff, ClientConfig, Event, Events, ForwardSpec, Jump, Limits, Permits, Policy,
    Question, Questions, Rate, Refusal, ServerConfig, ServerHandle, TunnelClient, TunnelServer,
};
use mjolnir::{Cipher, PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// For what would hang. Debug builds need 50 seconds for some of it on the
/// Windows runners of CI.
const LIMIT: Duration = Duration::from_secs(120);

/// A target that echoes each connection's bytes back as they arrive and
/// half-closes when its input ends. Errors are ignored: a test that ends
/// by dropping the client resets the forwarded connections by design, and
/// the echo must not panic when that reset reaches it.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                if tokio::io::copy(&mut r, &mut w).await.is_ok() {
                    let _ = w.shutdown().await;
                }
            });
        }
    });
    addr
}

struct Setup {
    client_key: PrivateKey,
    server: SocketAddr,
    server_key: mjolnir::PublicKey,
    _server: JoinHandle<()>,
}

fn server_cfg(key: &PrivateKey, authorize: impl Authorize) -> ServerConfig {
    let mut cfg = ServerConfig::new(key.clone(), authorize);
    cfg.events = Events::stderr();
    cfg.verbose = true;
    cfg
}

async fn server(
    permits: Permits,
    entries: impl FnOnce(&PrivateKey) -> Vec<AuthorizedKey>,
) -> Setup {
    let client_key = PrivateKey::generate();
    let policy = Policy::new(&entries(&client_key), permits).unwrap();
    let server = TunnelServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg(&PrivateKey::generate(), policy),
    )
    .await
    .unwrap();
    let (addr, key) = (server.local_addr().unwrap(), server.public_key());
    let handle = tokio::spawn(async move {
        server.run().await.unwrap();
    });
    Setup {
        client_key,
        server: addr,
        server_key: key,
        _server: handle,
    }
}

fn plain(key: &PrivateKey) -> Vec<AuthorizedKey> {
    vec![AuthorizedKey {
        key: key.public_key(),
        options: vec![],
    }]
}

fn permits(open: &[&str], listen: &[&str]) -> Permits {
    let mut permits = Permits::default();
    permits.open = open.iter().map(|p| p.parse().unwrap()).collect();
    permits.listen = listen.iter().map(|p| p.parse().unwrap()).collect();
    permits
}

fn client_cfg(setup: &Setup, conns: u32, local: &[String], remote: &[String]) -> ClientConfig {
    let mut cfg = ClientConfig::new(
        setup.server.to_string(),
        setup.client_key.clone(),
        setup.server_key,
    );
    cfg.cipher = Cipher::Aes256Gcm;
    cfg.conns = conns;
    cfg.local = local.iter().map(|s| s.parse().unwrap()).collect();
    cfg.remote = remote.iter().map(|s| s.parse().unwrap()).collect();
    cfg.events = Events::stderr();
    cfg.verbose = true;
    cfg
}

/// Sends `data`, half-closes, and returns everything read back.
async fn round_trip(addr: SocketAddr, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await?;
    let (mut r, mut w) = s.split();
    let write = async {
        w.write_all(data).await?;
        w.shutdown().await
    };
    let read = async {
        let mut got = Vec::new();
        r.read_to_end(&mut got).await?;
        Ok(got)
    };
    let (written, got) = tokio::join!(write, read);
    written?;
    got
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_forward_carries_streams_with_one_and_many_connections() {
    let echo = echo_server().await;
    let setup = server(
        permits(&[&format!("127.0.0.1:{}", echo.port())], &[]),
        plain,
    )
    .await;
    for conns in [1, 4] {
        let spec = format!("127.0.0.1:0:127.0.0.1:{}", echo.port());
        let client = TunnelClient::connect(client_cfg(&setup, conns, &[spec], &[]))
            .await
            .unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        let data = pattern(12 << 20, conns);
        let got = timeout(LIMIT, round_trip(local, &data))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data, "{conns} connections: echo differs");
        // Small interactive exchanges on a second stream.
        let mut s = TcpStream::connect(local).await.unwrap();
        for i in 0..20u8 {
            s.write_all(&[i; 3]).await.unwrap();
            let mut back = [0u8; 3];
            timeout(LIMIT, s.read_exact(&mut back))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(back, [i; 3]);
        }
        run.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_striped_streams() {
    let echo = echo_server().await;
    let setup = server(permits(&["127.0.0.1:*"], &[]), plain).await;
    let spec = format!("0:127.0.0.1:{}", echo.port());
    let client = TunnelClient::connect(client_cfg(&setup, 3, &[spec], &[]))
        .await
        .unwrap();
    let local = client.local_addrs()[0];
    let run = tokio::spawn(client.run());
    let streams: Vec<_> = (0..16)
        .map(|i| {
            tokio::spawn(async move {
                let data = pattern((256 << 10) + i * 1000, i as u32);
                let got = round_trip(local, &data).await.unwrap();
                assert!(got == data, "stream {i} differs");
            })
        })
        .collect();
    for s in streams {
        timeout(LIMIT, s).await.unwrap().unwrap();
    }
    run.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_forward_listens_on_the_server() {
    let echo = echo_server().await;
    let setup = server(permits(&[], &["127.0.0.1:*"]), plain).await;
    for conns in [1, 5] {
        let spec = format!("127.0.0.1:0:127.0.0.1:{}", echo.port());
        let client = TunnelClient::connect(client_cfg(&setup, conns, &[], &[spec]))
            .await
            .unwrap();
        let remote: SocketAddr = client.remote_addrs()[0].parse().unwrap();
        let run = tokio::spawn(client.run());
        let data = pattern(6 << 20, 7 + conns);
        let got = timeout(LIMIT, round_trip(remote, &data))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data, "{conns} connections: echo differs");
        run.abort();
        // The listener goes away with the session.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(TcpStream::connect(remote).await.is_err());
    }
}

/// A connection that is refused must look like a failure to the app: reset
/// or closed, never a hang.
async fn expect_refused(local: SocketAddr) {
    // The reset can come before `connect` returns.
    let mut s = match TcpStream::connect(local).await {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::ConnectionReset => return,
        Err(e) => panic!("connecting to the forward: {e}"),
    };
    let _ = s.write_all(b"hello").await;
    let mut buf = [0u8; 16];
    match timeout(LIMIT, s.read(&mut buf)).await.unwrap() {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("read {n} bytes through a refused stream"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn targets_and_listeners_need_a_permit() {
    let echo = echo_server().await;
    let setup = server(permits(&["example.invalid:1"], &["127.0.0.1:1"]), plain).await;
    let spec = format!("127.0.0.1:0:127.0.0.1:{}", echo.port());
    let client = TunnelClient::connect(client_cfg(&setup, 2, std::slice::from_ref(&spec), &[]))
        .await
        .unwrap();
    let local = client.local_addrs()[0];
    let run = tokio::spawn(client.run());
    expect_refused(local).await;
    run.abort();
    let err = TunnelClient::connect(client_cfg(&setup, 1, &[], &[spec]))
        .await
        .err()
        .expect("an unpermitted -R must fail");
    assert!(format!("{err:#}").contains("not permitted"), "{err:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_key_options_replace_the_server_defaults() {
    let echo = echo_server().await;
    let allowed = format!("127.0.0.1:{}", echo.port());
    // The default would allow everything; the key's own option allows only
    // listening, so opening the echo target is refused.
    let setup = server(permits(&["*"], &["*"]), |k| {
        vec![AuthorizedKey {
            key: k.public_key(),
            options: vec![KeyOption::PermitListen("127.0.0.1:*".into())],
        }]
    })
    .await;
    let spec = format!("127.0.0.1:0:{allowed}");
    let client = TunnelClient::connect(client_cfg(
        &setup,
        1,
        std::slice::from_ref(&spec),
        std::slice::from_ref(&spec),
    ))
    .await
    .unwrap();
    let local = client.local_addrs()[0];
    let remote: SocketAddr = client.remote_addrs()[0].parse().unwrap();
    let run = tokio::spawn(client.run());
    expect_refused(local).await;
    let got = timeout(LIMIT, round_trip(remote, b"ok"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"ok");
    run.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthorized_and_mispinned_clients_are_rejected() {
    let setup = server(permits(&["*"], &[]), |_| {
        vec![AuthorizedKey {
            key: PrivateKey::generate().public_key(),
            options: vec![],
        }]
    })
    .await;
    let err = TunnelClient::connect(client_cfg(&setup, 1, &[], &[]))
        .await
        .err()
        .unwrap();
    assert!(
        format!("{err:#}").contains("rejected the handshake"),
        "{err:#}"
    );
    let mut cfg = client_cfg(&setup, 1, &[], &[]);
    cfg.peer = PrivateKey::generate().public_key();
    let err = TunnelClient::connect(cfg).await.err().unwrap();
    assert!(
        format!("{err:#}").contains("rejected the handshake"),
        "{err:#}"
    );
}

/// A target that sends `n` bytes and then resets its connection.
async fn resetting_server(n: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                s.write_all(&pattern(n, 3)).await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                socket2::SockRef::from(&s)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_target_resets_the_local_connection_instead_of_ending_it() {
    let target = resetting_server(1 << 20).await;
    let setup = server(permits(&["127.0.0.1:*"], &[]), plain).await;
    for conns in [1, 3] {
        let spec = format!("127.0.0.1:0:127.0.0.1:{}", target.port());
        let client = TunnelClient::connect(client_cfg(&setup, conns, &[spec], &[]))
            .await
            .unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        let mut s = TcpStream::connect(local).await.unwrap();
        let mut got = Vec::new();
        let err = timeout(LIMIT, s.read_to_end(&mut got))
            .await
            .unwrap()
            .expect_err("a cut-off stream must not end cleanly");
        assert_eq!(
            err.kind(),
            ErrorKind::ConnectionReset,
            "{conns} connections"
        );
        assert!(got.len() <= 1 << 20);
        run.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_close_reaches_the_target_and_the_reply_comes_back() {
    // Reads everything, then answers with its length.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).await.unwrap();
        s.write_all(all.len().to_string().as_bytes()).await.unwrap();
    });
    let setup = server(permits(&[], &["127.0.0.1:*"]), plain).await;
    let spec = format!("127.0.0.1:0:127.0.0.1:{}", target.port());
    let client = TunnelClient::connect(client_cfg(&setup, 2, &[], &[spec]))
        .await
        .unwrap();
    let remote: SocketAddr = client.remote_addrs()[0].parse().unwrap();
    let run = tokio::spawn(client.run());
    let got = timeout(LIMIT, round_trip(remote, &pattern(300_001, 1)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"300001");
    run.abort();
}

#[test]
fn forward_specs_parse_like_ssh() {
    let spec: ForwardSpec = "2222:host:22".parse().unwrap();
    assert_eq!(spec.to_string(), "127.0.0.1:2222 -> host:22");
}

/// A target that greets each connection and then keeps it open, silent.
async fn holding_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"hi").await.unwrap();
            held.push(s);
        }
    });
    addr
}

/// Reads the greeting, then expects a reset once `end` has run.
async fn expect_reset_after(mut s: TcpStream, end: impl std::future::Future<Output = ()>) {
    let mut hi = [0u8; 2];
    timeout(LIMIT, s.read_exact(&mut hi))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&hi, b"hi");
    end.await;
    let mut rest = Vec::new();
    let err = timeout(LIMIT, s.read_to_end(&mut rest))
        .await
        .unwrap()
        .expect_err("a stream cut off with its session must not end cleanly");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_or_losing_the_client_resets_its_streams() {
    let target = holding_server().await;
    let setup = server(permits(&["127.0.0.1:*"], &[]), plain).await;
    let spec = format!("127.0.0.1:0:127.0.0.1:{}", target.port());
    for conns in [1, 2] {
        // A clean stop through `run_until`.
        let client =
            TunnelClient::connect(client_cfg(&setup, conns, std::slice::from_ref(&spec), &[]))
                .await
                .unwrap();
        let local = client.local_addrs()[0];
        let stop = std::sync::Arc::new(tokio::sync::Notify::new());
        let run = tokio::spawn({
            let stop = stop.clone();
            client.run_until(async move { stop.notified().await })
        });
        let s = TcpStream::connect(local).await.unwrap();
        expect_reset_after(s, async {
            stop.notify_one();
            run.await.unwrap().unwrap();
        })
        .await;
        // The run task simply dropped.
        let client =
            TunnelClient::connect(client_cfg(&setup, conns, std::slice::from_ref(&spec), &[]))
                .await
                .unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        let s = TcpStream::connect(local).await.unwrap();
        expect_reset_after(s, async { run.abort() }).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_the_server_resets_its_streams() {
    let target = holding_server().await;
    let client_key = PrivateKey::generate();
    let server = TunnelServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        server_cfg(
            &PrivateKey::generate(),
            Policy::new(&plain(&client_key), permits(&[], &["127.0.0.1:*"])).unwrap(),
        ),
    )
    .await
    .unwrap();
    let cfg = {
        let mut cfg = ClientConfig::new(
            server.local_addr().unwrap().to_string(),
            client_key,
            server.public_key(),
        );
        cfg.cipher = Cipher::ChaCha20Poly1305;
        cfg.conns = 2;
        cfg.remote = vec![
            format!("127.0.0.1:0:127.0.0.1:{}", target.port())
                .parse()
                .unwrap(),
        ];
        cfg.events = Events::stderr();
        cfg.verbose = true;
        cfg
    };
    let stop = std::sync::Arc::new(tokio::sync::Notify::new());
    let serving = tokio::spawn({
        let stop = stop.clone();
        server.run_until(async move { stop.notified().await })
    });
    let client = TunnelClient::connect(cfg).await.unwrap();
    let remote: SocketAddr = client.remote_addrs()[0].parse().unwrap();
    let run = tokio::spawn(client.run());
    let s = TcpStream::connect(remote).await.unwrap();
    expect_reset_after(s, async {
        stop.notify_one();
        timeout(LIMIT, serving).await.unwrap().unwrap().unwrap();
    })
    .await;
    // The client notices that its session is gone.
    let ended = timeout(LIMIT, run).await.unwrap().unwrap();
    assert!(ended.is_err());
}

/// A target with nothing to say: it half-closes at once, then reads
/// slowly, and reports how many bytes it got and how its input ended.
async fn slow_half_closing_target() -> (
    SocketAddr,
    tokio::sync::mpsc::Receiver<Result<usize, String>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (report, reports) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let report = report.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                w.shutdown().await.unwrap();
                let mut buf = vec![0u8; 64 << 10];
                let mut n = 0;
                let outcome = loop {
                    match r.read(&mut buf).await {
                        Ok(0) => break Ok(n),
                        Ok(k) => n += k,
                        Err(e) => break Err(format!("{e} after {n} bytes")),
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                };
                let _ = report.send(outcome).await;
            });
        }
    });
    (addr, reports)
}

/// An upload as `-W` does it, to a target that answers nothing and reads
/// slowly: when the client reports success, the target has every byte,
/// and closing the session afterwards does not cut the stream off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stdio_upload_is_delivered_in_full_before_the_client_reports_success() {
    let (target, mut reports) = slow_half_closing_target().await;
    let setup = server(permits(&["127.0.0.1:*"], &[]), plain).await;
    for conns in [1, 4] {
        let client = TunnelClient::connect(client_cfg(&setup, conns, &[], &[]))
            .await
            .unwrap();
        let (mut app, pump_end) = tokio::io::duplex(1 << 16);
        let (r, w) = tokio::io::split(pump_end);
        let target_hp = format!("127.0.0.1:{}", target.port()).parse().unwrap();
        let carried = tokio::spawn(client.carry(target_hp, r, w));
        let data = pattern(8 << 20, conns);
        app.write_all(&data).await.unwrap();
        app.shutdown().await.unwrap();
        let mut back = Vec::new();
        app.read_to_end(&mut back).await.unwrap();
        assert!(back.is_empty());
        let traffic = timeout(LIMIT, carried).await.unwrap().unwrap().unwrap();
        assert_eq!(traffic.sent, data.len() as u64, "{conns} connections");
        // The session is over; the target must still end up with all of it.
        let got = timeout(LIMIT, reports.recv()).await.unwrap().unwrap();
        assert_eq!(got, Ok(data.len()), "{conns} connections");
    }
}

/// `mjolnir tunnel -W` as a subprocess, with its stdin held open: when the
/// target ends, the reader of its stdout must see the end at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stdio_closes_stdout_when_the_target_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"hello\n").await.unwrap();
        }
    });
    let setup = server(permits(&["127.0.0.1:*"], &[]), plain).await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("client.key");
    setup.client_key.save(&key_path).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_mjolnir"))
        .arg("tunnel")
        .arg(setup.server.to_string())
        .arg("--key")
        .arg(&key_path)
        .arg("--peer")
        .arg(setup.server_key.to_string())
        .arg("-W")
        .arg(format!("127.0.0.1:{}", target.port()))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let output = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut stdout, &mut out).map(|_| out)
    });
    let out = timeout(Duration::from_secs(10), output)
        .await
        .expect("stdout must end when the target ends, not when stdin does")
        .unwrap()
        .unwrap();
    assert_eq!(out, b"hello\n");
    drop(stdin);
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "{status}");
}

/// Waits short enough for a test, and never started over.
fn quick() -> Backoff {
    let mut backoff = Backoff::default();
    backoff.initial = Duration::from_millis(50);
    backoff.max = Duration::from_millis(500);
    backoff.stable = Duration::from_secs(3600);
    backoff
}

/// A server that runs until [`Running::stop`].
struct Running {
    addr: SocketAddr,
    stop: Arc<Notify>,
    serving: JoinHandle<()>,
}

async fn start(listen: SocketAddr, key: &PrivateKey, policy: &Policy) -> Running {
    let server = TunnelServer::bind(listen, server_cfg(key, policy.clone()))
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let stop = Arc::new(Notify::new());
    let serving = tokio::spawn({
        let stop = stop.clone();
        async move {
            server
                .run_until(async move { stop.notified().await })
                .await
                .unwrap()
        }
    });
    Running {
        addr,
        stop,
        serving,
    }
}

impl Running {
    async fn stop(self) {
        self.stop.notify_one();
        timeout(LIMIT, self.serving).await.unwrap().unwrap();
    }
}

/// A port nothing listens on at the moment.
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// Round trips through `addr` until one comes back intact.
async fn round_trip_eventually(addr: SocketAddr, data: &[u8]) {
    timeout(LIMIT, async {
        loop {
            if let Ok(got) = round_trip(addr, data).await
                && got == data
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{addr} never forwarded again"));
}

/// A connection to `addr` must be reset at once, not left waiting.
async fn expect_reset_at_once(addr: SocketAddr) {
    let ended = timeout(Duration::from_secs(5), async {
        let mut s = TcpStream::connect(addr).await?;
        let mut buf = [0u8; 16];
        s.read(&mut buf).await
    })
    .await
    .expect("a local connection waited while no session was up");
    assert_eq!(ended.unwrap_err().kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnecting_client_forwards_again_after_the_server_restarts() {
    let echo = echo_server().await;
    let (client_key, server_key) = (PrivateKey::generate(), PrivateKey::generate());
    let policy = Policy::new(
        &plain(&client_key),
        permits(&["127.0.0.1:*"], &["127.0.0.1:*"]),
    )
    .unwrap();
    let server = start("127.0.0.1:0".parse().unwrap(), &server_key, &policy).await;
    let remote = SocketAddr::from(([127, 0, 0, 1], free_port().await));
    let target = format!("127.0.0.1:{}", echo.port());
    let client = TunnelClient::connect({
        let mut cfg =
            ClientConfig::new(server.addr.to_string(), client_key, server_key.public_key());
        cfg.cipher = Cipher::Aes256Gcm;
        cfg.conns = 2;
        cfg.local = vec![format!("127.0.0.1:0:{target}").parse().unwrap()];
        cfg.remote = vec![format!("{remote}:{target}").parse().unwrap()];
        cfg.events = Events::stderr();
        cfg.verbose = true;
        cfg
    })
    .await
    .unwrap();
    let local = client.local_addrs()[0];
    let stop = Arc::new(Notify::new());
    let run = tokio::spawn({
        let stop = stop.clone();
        client.run_reconnecting(quick(), async move { stop.notified().await })
    });
    let data = pattern(1 << 20, 11);
    for addr in [local, remote] {
        let got = timeout(LIMIT, round_trip(addr, &data)).await.unwrap();
        assert!(got.unwrap() == data, "{addr} before the restart");
    }

    let mut open = TcpStream::connect(local).await.unwrap();
    open.write_all(b"hi").await.unwrap();
    let mut hi = [0u8; 2];
    timeout(LIMIT, open.read_exact(&mut hi))
        .await
        .unwrap()
        .unwrap();
    let addr = server.addr;
    server.stop().await;
    let err = timeout(LIMIT, open.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .expect_err("a stream cut off with its session must not end cleanly");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    // Holding the -R port, as a server's stale session would, fails every
    // attempt until it lets go.
    let squatter = TcpListener::bind(remote).await.unwrap();
    let server = start(addr, &server_key, &policy).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    expect_reset_at_once(local).await;
    drop(squatter);
    round_trip_eventually(local, &data).await;
    round_trip_eventually(remote, &data).await;
    stop.notify_one();
    timeout(LIMIT, run).await.unwrap().unwrap();
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnecting_client_stops_at_once_while_it_waits() {
    let (client_key, server_key) = (PrivateKey::generate(), PrivateKey::generate());
    let policy = Policy::new(&plain(&client_key), permits(&["127.0.0.1:*"], &[])).unwrap();
    let server = start("127.0.0.1:0".parse().unwrap(), &server_key, &policy).await;
    let client = TunnelClient::connect({
        let mut cfg =
            ClientConfig::new(server.addr.to_string(), client_key, server_key.public_key());
        cfg.cipher = Cipher::Aes256Gcm;
        cfg.conns = 1;
        cfg.local = vec!["127.0.0.1:0:127.0.0.1:1".parse().unwrap()];
        cfg.events = Events::stderr();
        cfg.verbose = true;
        cfg
    })
    .await
    .unwrap();
    let local = client.local_addrs()[0];
    let stop = Arc::new(Notify::new());
    let mut backoff = quick();
    backoff.initial = Duration::from_secs(3600);
    let run = tokio::spawn({
        let stop = stop.clone();
        client.run_reconnecting(backoff, async move { stop.notified().await })
    });
    server.stop().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    expect_reset_at_once(local).await;
    stop.notify_one();
    timeout(Duration::from_secs(5), run)
        .await
        .expect("stopping must not wait out the backoff")
        .unwrap();
}

fn mjolnir_tunnel(server: SocketAddr, key: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_mjolnir"));
    cmd.arg("tunnel")
        .arg(server.to_string())
        .arg("--key")
        .arg(key)
        .stdin(std::process::Stdio::null());
    cmd
}

/// Retrying is for sessions that once worked: a first connect that fails
/// exits with its error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnecting_client_still_fails_fast_on_its_first_connect() {
    let setup = server(permits(&["*"], &[]), |_| {
        vec![AuthorizedKey {
            key: PrivateKey::generate().public_key(),
            options: vec![],
        }]
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("client.key");
    setup.client_key.save(&key_path).unwrap();
    let mut cmd = mjolnir_tunnel(setup.server, &key_path);
    cmd.arg("--peer").arg(setup.server_key.to_string()).args([
        "--reconnect",
        "-L",
        "0:127.0.0.1:1",
    ]);
    let out = timeout(LIMIT, tokio::task::spawn_blocking(move || cmd.output()))
        .await
        .expect("a rejected first connect must not be retried")
        .unwrap()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("rejected the handshake"), "{stderr}");
}

#[test]
fn reconnect_and_stdio_do_not_go_together() {
    let out = mjolnir_tunnel("127.0.0.1:1".parse().unwrap(), "client.key".as_ref())
        .arg("--peer")
        .arg(PrivateKey::generate().public_key().to_string())
        .args(["--reconnect", "-W", "127.0.0.1:22"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

fn jump(setup: &Setup) -> Jump {
    format!("{}@{}", setup.server_key, setup.server)
        .parse()
        .unwrap()
}

/// Client -> relay -> middle -> server -> echo, each hop allowed to open
/// only the next one, with single and striped streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jumps_carry_a_session_through_other_servers() {
    let echo = echo_server().await;
    let mut inner = server(permits(&[&echo.to_string()], &[]), plain).await;
    let entry = || {
        let key = inner.client_key.public_key();
        move |_: &PrivateKey| {
            vec![AuthorizedKey {
                key,
                options: vec![],
            }]
        }
    };
    let middle = server(permits(&[&inner.server.to_string()], &[]), entry()).await;
    let relay = server(permits(&[&middle.server.to_string()], &[]), entry()).await;
    for conns in [1, 4] {
        let spec = format!("127.0.0.1:0:{echo}");
        let mut cfg = client_cfg(&inner, conns, &[spec], &[]);
        cfg.jumps = vec![jump(&relay), jump(&middle)];
        let client = TunnelClient::connect(cfg).await.unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        let data = pattern(12 << 20, conns);
        let got = timeout(LIMIT, round_trip(local, &data))
            .await
            .unwrap()
            .unwrap();
        assert!(got == data, "{conns} connections: echo differs");
        run.abort();
    }

    // The relay may open the middle server and nothing else, and its reason
    // is never lost, though it comes on another connection.
    for _ in 0..20 {
        let mut cfg = client_cfg(&inner, 1, &[], &[]);
        cfg.jumps = vec![jump(&relay)];
        let err = timeout(LIMIT, TunnelClient::connect(cfg)).await.unwrap();
        let err = format!("{:#}", err.err().expect("the relay must refuse"));
        let why = format!(
            "through the jump host: the server said: {} is not permitted for this key",
            inner.server
        );
        assert!(err.contains(&why), "{err}");
    }

    // A jump host is pinned like any server.
    inner.server_key = PrivateKey::generate().public_key();
    let mut cfg = client_cfg(&middle, 1, &[], &[]);
    cfg.key = inner.client_key.clone();
    cfg.jumps = vec![Jump {
        peer: inner.server_key,
        ..jump(&relay)
    }];
    let err = timeout(LIMIT, TunnelClient::connect(cfg)).await.unwrap();
    let err = format!("{:#}", err.err().expect("a wrong key must be refused"));
    assert!(err.contains("jump host"), "{err}");
}

/// Who may come in, changed by the test while the server runs.
#[derive(Default)]
struct Guests {
    list: Mutex<HashMap<PublicKey, Permits>>,
    /// Asking fails while set.
    unreachable: AtomicBool,
    /// How long an answer takes to come, once it has been looked up.
    slow: Mutex<Duration>,
}

impl Authorize for Guests {
    async fn permits(&self, Question { key, .. }: Question) -> anyhow::Result<Option<Permits>> {
        anyhow::ensure!(!self.unreachable.load(Relaxed), "nobody there");
        let answer = self.list.lock().unwrap().get(&key).cloned();
        let slow = *self.slow.lock().unwrap();
        tokio::time::sleep(slow).await;
        Ok(answer)
    }
}

impl Guests {
    fn set(&self, key: &PrivateKey, permits: Permits) {
        self.list.lock().unwrap().insert(key.public_key(), permits);
    }

    fn remove(&self, key: &PrivateKey) {
        self.list.lock().unwrap().remove(&key.public_key());
    }
}

/// A server that asks a [`Guests`] list, and what it reported.
struct Asking {
    guests: Arc<Guests>,
    handle: ServerHandle,
    setup: Setup,
    events: UnboundedReceiver<Event>,
}

async fn asking(adjust: impl FnOnce(&mut ServerConfig)) -> Asking {
    let guests = Arc::new(Guests::default());
    let (tell, events) = unbounded_channel();
    let mut cfg = {
        let mut cfg = ServerConfig::new(PrivateKey::generate(), guests.clone());
        cfg.events = Events::new(move |event| drop(tell.send(event)));
        cfg
    };
    adjust(&mut cfg);
    let server = TunnelServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let handle = server.handle();
    let setup = Setup {
        client_key: PrivateKey::generate(),
        server: server.local_addr().unwrap(),
        server_key: server.public_key(),
        _server: tokio::spawn(async move { server.run().await.unwrap() }),
    };
    Asking {
        guests,
        handle,
        setup,
        events,
    }
}

fn to(target: SocketAddr) -> String {
    format!("127.0.0.1:0:{target}")
}

async fn connect_error(cfg: ClientConfig) -> String {
    let connected = timeout(LIMIT, TunnelClient::connect(cfg)).await.unwrap();
    format!("{:#}", connected.err().expect("the server must refuse"))
}

/// Opens a connection to an echo through `addr` and checks it works.
async fn talking(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    expect_echo(&mut s).await;
    s
}

async fn expect_echo(s: &mut TcpStream) {
    s.write_all(b"ping").await.unwrap();
    let mut back = [0; 4];
    timeout(LIMIT, s.read_exact(&mut back))
        .await
        .unwrap()
        .expect("the stream was cut off");
    assert_eq!(&back, b"ping");
}

async fn expect_reset(mut s: TcpStream) {
    let err = timeout(LIMIT, s.read(&mut [0; 16]))
        .await
        .expect("the stream must end")
        .expect_err("and not cleanly");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
}

async fn next_event(
    events: &mut UnboundedReceiver<Event>,
    wanted: impl Fn(&Event) -> bool,
) -> Event {
    timeout(LIMIT, async {
        loop {
            let event = events.recv().await.expect("the events ended");
            if wanted(&event) {
                return event;
            }
        }
    })
    .await
    .expect("the event never came")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_let_in_and_taken_out_while_the_server_runs() {
    let echo = echo_server().await;
    let mut server = asking(|_| ()).await;
    let (guest, other) = (server.setup.client_key.clone(), PrivateKey::generate());
    let cfg = |key: &PrivateKey| {
        let mut cfg = client_cfg(&server.setup, 1, &[to(echo)], &[]);
        cfg.key = key.clone();
        cfg
    };
    let refused = connect_error(cfg(&guest)).await;
    assert!(refused.contains("rejected the handshake"), "{refused}");
    let key = guest.public_key();
    let event = next_event(&mut server.events, |_| true).await;
    assert!(
        matches!(event, Event::Refused { key: k, why: Refusal::NotAuthorized, .. } if k == key),
        "{event:?}"
    );

    for key in [&guest, &other] {
        server.guests.set(key, permits(&["127.0.0.1:*"], &[]));
    }
    let client = TunnelClient::connect(cfg(&guest)).await.unwrap();
    let bystander = TunnelClient::connect(cfg(&other)).await.unwrap();
    let stream = (client.local_addrs()[0], bystander.local_addrs()[0]);
    let run = tokio::spawn(client.run());
    let bystanding = tokio::spawn(bystander.run());
    let (stream, mut other_stream) = (talking(stream.0).await, talking(stream.1).await);

    server.guests.remove(&guest);
    server.handle.recheck(&key);
    expect_reset(stream).await;
    let ended = timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();
    assert!(
        ended.to_string().contains("no longer authorized"),
        "{ended}"
    );
    let up = |event: &Event| matches!(event, Event::SessionUp { key: k, .. } if *k == key);
    next_event(&mut server.events, up).await;
    let event = next_event(&mut server.events, |e| {
        matches!(e, Event::SessionEnded { .. })
    })
    .await;
    assert!(
        matches!(&event, Event::SessionEnded { key: k, error: Some(_), .. } if *k == key),
        "{event:?}"
    );
    assert_eq!(connect_error(cfg(&guest)).await, refused);
    server.handle.recheck_all();
    tokio::time::sleep(Duration::from_millis(200)).await;
    expect_echo(&mut other_stream).await;

    // Ending asks nobody, so the key may come back.
    server.handle.end(&other.public_key());
    expect_reset(other_stream).await;
    let ended = timeout(LIMIT, bystanding).await.unwrap().unwrap();
    assert!(ended.is_err());
    TunnelClient::connect(cfg(&other)).await.unwrap();
}

/// The answer that lets the key in is on its way when it is taken out, and
/// nobody asks again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_reaches_a_handshake_that_is_under_way() {
    for keep in [Duration::ZERO, Duration::from_secs(60)] {
        let server = asking(|cfg| cfg.questions.keep_allowed = keep).await;
        let guest = server.setup.client_key.clone();
        server.guests.set(&guest, Permits::default());
        *server.guests.slow.lock().unwrap() = Duration::from_millis(400);
        let cfg = client_cfg(&server.setup, 1, &[], &[]);
        let connecting = tokio::spawn(TunnelClient::connect(cfg.clone()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        server.guests.remove(&guest);
        server.handle.recheck(&guest.public_key());
        let connected = timeout(LIMIT, connecting).await.unwrap().unwrap();
        let client = connected.expect("the first answer let it in");
        let ended = timeout(LIMIT, client.run()).await.unwrap().unwrap_err();
        assert!(
            ended.to_string().contains("no longer authorized"),
            "{ended}"
        );
        connect_error(cfg).await;
    }
}

/// Nobody asks about live sessions here, so only the answer to a handshake
/// can end them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_handshake_ends_the_keys_other_sessions() {
    let echo = echo_server().await;
    let server = asking(|_| ()).await;
    let (guest, other) = (server.setup.client_key.clone(), PrivateKey::generate());
    let mut running = Vec::new();
    for key in [&guest, &guest, &other] {
        server.guests.set(key, permits(&["127.0.0.1:*"], &[]));
        let client = TunnelClient::connect({
            let mut cfg = client_cfg(&server.setup, 1, &[to(echo)], &[]);
            cfg.key = key.clone();
            cfg
        });
        let client = client.await.unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        running.push((talking(local).await, run));
    }
    let (mut bystander, _run) = running.pop().unwrap();
    server.guests.remove(&guest);
    connect_error(client_cfg(&server.setup, 1, &[], &[])).await;
    for (stream, run) in running {
        expect_reset(stream).await;
        let ended = timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();
        assert!(
            ended.to_string().contains("no longer authorized"),
            "{ended}"
        );
    }
    expect_echo(&mut bystander).await;
}

/// A yes that was looked up before the key was taken out, and comes after
/// somebody was told no.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_yes_does_not_outdo_a_no() {
    for keep in [Duration::ZERO, Duration::from_secs(60)] {
        let server = asking(|cfg| cfg.questions.keep_allowed = keep).await;
        let guest = server.setup.client_key.clone();
        server.guests.set(&guest, Permits::default());
        *server.guests.slow.lock().unwrap() = Duration::from_millis(1000);
        let cfg = client_cfg(&server.setup, 1, &[], &[]);
        let connecting = tokio::spawn(connect_error(cfg.clone()));
        tokio::time::sleep(Duration::from_millis(300)).await;
        server.guests.remove(&guest);
        *server.guests.slow.lock().unwrap() = Duration::ZERO;
        connect_error(cfg.clone()).await;
        let late = timeout(LIMIT, connecting).await.unwrap().unwrap();
        assert!(late.contains("rejected the handshake"), "{late}");
        connect_error(cfg).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permits_that_shrink_end_only_what_they_no_longer_cover() {
    let (kept, lost) = (echo_server().await, echo_server().await);
    let server = asking(|_| ()).await;
    let guest = server.setup.client_key.clone();
    let open = [kept.to_string(), lost.to_string()];
    let (kept_port, lost_port) = (free_port().await, free_port().await);
    let listen = [kept_port, lost_port].map(|port| format!("127.0.0.1:{port}"));
    for conns in [1, 3] {
        server.guests.set(
            &guest,
            permits(&[&open[0], &open[1]], &[&listen[0], &listen[1]]),
        );
        let (tell, mut events) = unbounded_channel();
        let client = TunnelClient::connect({
            let mut cfg = client_cfg(
                &server.setup,
                conns,
                &[to(kept), to(lost)],
                &listen.clone().map(|listen| format!("{listen}:{kept}")),
            );
            cfg.events = Events::new(move |event| drop(tell.send(event)));
            cfg
        })
        .await
        .unwrap();
        let local = client.local_addrs();
        let remote: Vec<SocketAddr> = client
            .remote_addrs()
            .iter()
            .map(|addr| addr.parse().unwrap())
            .collect();
        let stop = Arc::new(Notify::new());
        let run = tokio::spawn({
            let stop = stop.clone();
            client.run_until(async move { stop.notified().await })
        });
        let mut staying = [talking(local[0]).await, talking(remote[0]).await];
        let ending = [talking(local[1]).await, talking(remote[1]).await];

        server
            .guests
            .set(&guest, permits(&[&open[0]], &[&listen[0]]));
        server.handle.recheck(&guest.public_key());
        for stream in ending {
            expect_reset(stream).await;
        }
        let ended = next_event(&mut events, |e| matches!(e, Event::ListenerEnded { .. })).await;
        let Event::ListenerEnded { id: 1, error, .. } = ended else {
            panic!("{ended:?}");
        };
        assert!(error.contains("no longer permitted"), "{error}");
        assert!(TcpStream::connect(remote[1]).await.is_err());
        expect_refused(local[1]).await;
        for stream in &mut staying {
            expect_echo(stream).await;
        }
        for addr in [local[0], remote[0]] {
            talking(addr).await;
        }
        drop(staying);
        stop.notify_one();
        timeout(LIMIT, run).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_sessions_are_asked_about_at_an_interval_and_outlive_an_outage() {
    let echo = echo_server().await;
    let grace = Duration::from_millis(1500);
    let mut server = asking(|cfg| {
        cfg.questions = {
            let mut questions = Questions::default();
            questions.again = Some(Duration::from_millis(50));
            questions.grace = grace;
            questions
        };
    })
    .await;
    let guest = server.setup.client_key.clone();
    let cfg = client_cfg(&server.setup, 1, &[to(echo)], &[]);
    let start = async || {
        server.guests.set(&guest, permits(&["127.0.0.1:*"], &[]));
        let client = TunnelClient::connect(cfg.clone()).await.unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        (talking(local).await, run)
    };

    let (stream, run) = start().await;
    server.guests.remove(&guest);
    expect_reset(stream).await;
    timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();

    // A short outage changes nothing for who is in, and nobody gets in.
    let (mut stream, run) = start().await;
    server.guests.unreachable.store(true, Relaxed);
    next_event(&mut server.events, |e| {
        matches!(e, Event::Unanswered { .. })
    })
    .await;
    let err = connect_error(cfg.clone()).await;
    assert!(err.contains("rejected the handshake"), "{err}");
    expect_echo(&mut stream).await;
    server.guests.unreachable.store(false, Relaxed);
    tokio::time::sleep(grace + Duration::from_millis(500)).await;
    expect_echo(&mut stream).await;

    let down = Instant::now();
    server.guests.unreachable.store(true, Relaxed);
    expect_reset(stream).await;
    assert!(down.elapsed() > grace - Duration::from_millis(200));
    let ended = timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();
    assert!(ended.to_string().contains("could not tell"), "{ended}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_servers_limits_can_be_set() {
    let echo = echo_server().await;
    let server = asking(|cfg| {
        cfg.limits = {
            let mut limits = Limits::default();
            limits.sessions = 2;
            limits.sessions_per_key = 1;
            limits.streams = 1;
            limits
        };
    })
    .await;
    let keys: Vec<_> = (0..3).map(|_| PrivateKey::generate()).collect();
    for key in &keys {
        server.guests.set(key, permits(&["127.0.0.1:*"], &[]));
    }
    let cfg = |key: &PrivateKey| {
        let mut cfg = client_cfg(&server.setup, 1, &[to(echo)], &[]);
        cfg.key = key.clone();
        cfg
    };
    let client = TunnelClient::connect(cfg(&keys[0])).await.unwrap();
    let err = connect_error(cfg(&keys[0])).await;
    assert!(err.contains("this key has as many sessions"), "{err}");
    let _second = TunnelClient::connect(cfg(&keys[1])).await.unwrap();
    let err = connect_error(cfg(&keys[2])).await;
    assert!(err.contains("the server has as many sessions"), "{err}");

    let local = client.local_addrs()[0];
    let run = tokio::spawn(client.run());
    let mut stream = talking(local).await;
    expect_refused(local).await;
    expect_echo(&mut stream).await;
    run.abort();
}

/// Each way has the rate, over all streams, and nothing gets lost to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_held_to_its_rate() {
    const KIB: u64 = 1024;
    let echo = echo_server().await;
    let server = asking(|cfg| {
        cfg.limits.rate = Some(Rate {
            bytes_per_sec: 128 * KIB,
            burst: 64 * KIB,
        });
    })
    .await;
    let (guest, fast) = (server.setup.client_key.clone(), PrivateKey::generate());
    server.guests.set(&guest, permits(&["127.0.0.1:*"], &[]));
    let own = {
        let mut permits = permits(&["127.0.0.1:*"], &[]);
        permits.rate = Some(Rate {
            bytes_per_sec: 1 << 30,
            burst: 1 << 30,
        });
        permits
    };
    server.guests.set(&fast, own);
    // At the server's rate, the last would take longer than `LIMIT`.
    for (key, conns, kib) in [(&guest, 1, 160), (&guest, 3, 160), (&fast, 1, 10 << 10)] {
        let client = TunnelClient::connect({
            let mut cfg = client_cfg(&server.setup, conns, &[to(echo)], &[]);
            cfg.key = key.clone();
            cfg
        })
        .await
        .unwrap();
        let local = client.local_addrs()[0];
        let run = tokio::spawn(client.run());
        let started = Instant::now();
        let streams: Vec<_> = (0..2)
            .map(|i| {
                tokio::spawn(async move {
                    let data = pattern(kib << 10, i);
                    let got = timeout(LIMIT, round_trip(local, &data)).await.unwrap();
                    assert!(got.unwrap() == data, "stream {i} differs");
                })
            })
            .collect();
        for stream in streams {
            stream.await.unwrap();
        }
        let took = started.elapsed();
        if kib == 160 {
            // 320 KiB each way, less the burst, at 128 KiB/s.
            assert!(took >= Duration::from_millis(1700), "{took:?}");
        }
        run.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_server_ends_everything_it_did() {
    let echo = echo_server().await;
    let server = asking(|_| ()).await;
    let port = free_port().await;
    let listen = format!("127.0.0.1:{port}");
    server
        .guests
        .set(&server.setup.client_key, permits(&["*"], &[&listen]));
    let remote = format!("{listen}:{echo}");
    let client = TunnelClient::connect(client_cfg(&server.setup, 1, &[to(echo)], &[remote]))
        .await
        .unwrap();
    let local = client.local_addrs()[0];
    let run = tokio::spawn(client.run());
    let streams = [talking(local).await, talking(listen.parse().unwrap()).await];
    let handle = server.handle.clone();
    server.setup._server.abort();
    for stream in streams {
        expect_reset(stream).await;
    }
    timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();
    for addr in [server.setup.server, listen.parse().unwrap()] {
        TcpListener::bind(addr).await.expect("the port is free");
    }
    handle.recheck_all();
    handle.end(&server.setup.client_key.public_key());
}

/// Two ends that only reach a relay: one publishes its own server there, the
/// other goes through the relay to it, and each server asks its own list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_published_on_a_relay_is_reached_through_it() {
    let echo = echo_server().await;
    let (relay, inner) = (asking(|_| ()).await, asking(|_| ()).await);
    let (host, guest) = (PrivateKey::generate(), PrivateKey::generate());
    let published = format!("127.0.0.1:{}", free_port().await);
    relay.guests.set(&host, permits(&[], &[&published]));
    relay.guests.set(&guest, permits(&[&published], &[]));
    inner.guests.set(&guest, permits(&[&echo.to_string()], &[]));

    let publishing = TunnelClient::connect({
        let mut cfg =
            ClientConfig::new(relay.setup.server.to_string(), host, relay.setup.server_key);
        cfg.remote = vec![
            format!("{published}:{}", inner.setup.server)
                .parse()
                .unwrap(),
        ];
        cfg
    })
    .await
    .unwrap();
    let publishing = tokio::spawn(publishing.run());
    let cfg = {
        let mut cfg = ClientConfig::new(published, guest.clone(), inner.setup.server_key);
        cfg.jumps = vec![jump(&relay.setup)];
        cfg.local = vec![to(echo).parse().unwrap()];
        cfg
    };
    let client = TunnelClient::connect(cfg.clone()).await.unwrap();
    let local = client.local_addrs()[0];
    let run = tokio::spawn(client.run());
    let data = pattern(4 << 20, 5);
    let got = timeout(LIMIT, round_trip(local, &data)).await.unwrap();
    assert!(got.unwrap() == data, "echo differs");

    let stream = talking(local).await;
    relay.guests.remove(&guest);
    relay.handle.recheck(&guest.public_key());
    expect_reset(stream).await;
    timeout(LIMIT, run).await.unwrap().unwrap().unwrap_err();
    let err = connect_error(cfg).await;
    assert!(err.contains("jump host"), "{err}");
    publishing.abort();
}
