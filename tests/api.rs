//! The library as another program uses it: only what its documentation
//! covers, and connections that are not TCP.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use mjolnir::tunnel::{
    Authorize, Backoff, ClientConfig, Conn, Dial, Dialer, Error, ErrorKind, Event, Events, Jump,
    Origin, Permits, Question, ServerConfig, ServerHandle, TunnelClient, TunnelServer,
};
use mjolnir::{PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(20);

/// Lets one key open and listen on anything, and keeps what it was asked.
struct Only {
    key: PublicKey,
    asked: Mutex<Vec<Question>>,
}

impl Only {
    fn new(key: &PrivateKey) -> Arc<Self> {
        Arc::new(Only {
            key: key.public_key(),
            asked: Mutex::default(),
        })
    }
}

impl Authorize for Only {
    async fn permits(&self, question: Question) -> Result<Option<Permits>> {
        let allowed = question.key == self.key;
        self.asked.lock().unwrap().push(question);
        let mut permits = Permits::default();
        permits.open = vec!["*".parse()?];
        permits.listen = vec!["127.0.0.1:*".parse()?];
        Ok(allowed.then_some(permits))
    }
}

/// Holds what is written until it is flushed or shut down, or until there is
/// too much of it, as a TLS or WebSocket stream may.
struct Lazy {
    stream: DuplexStream,
    held: Vec<u8>,
}

const HELD: usize = 32 << 10;

impl Lazy {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.held.is_empty() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.held) {
                Poll::Ready(Ok(n)) => drop(self.held.drain(..n)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Lazy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Lazy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.held.len() >= HELD {
            std::task::ready!(self.poll_drain(cx))?;
        }
        let n = buf.len().min(HELD);
        self.held.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Hands one end of a pipe in memory to a server, and the other to a client.
struct Pipes {
    server: Mutex<ServerHandle>,
    lazy: bool,
    dialed: AtomicUsize,
}

impl Dial for Pipes {
    async fn dial(&self, addr: &str) -> Result<Conn> {
        assert_eq!(addr, "the server");
        let (near, far) = tokio::io::duplex(64 << 10);
        let (near, far) = match self.lazy {
            false => (Conn::new(near), Conn::new(far)),
            true => {
                let lazy = |stream| Lazy {
                    stream,
                    held: Vec::new(),
                };
                (Conn::new(lazy(near)), Conn::new(lazy(far)))
            }
        };
        let n = self.dialed.fetch_add(1, Relaxed);
        let server = self.server.lock().unwrap().clone();
        server
            .serve(far, Origin::named(format!("pipe {n}")))
            .await?;
        Ok(near)
    }
}

impl Pipes {
    fn to(server: &TunnelServer, lazy: bool) -> Arc<Self> {
        Arc::new(Pipes {
            server: Mutex::new(server.handle()),
            lazy,
            dialed: AtomicUsize::new(0),
        })
    }
}

async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = socket.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    addr
}

/// Sends `data`, closes that direction, and returns what comes back.
async fn round_trip(addr: SocketAddr, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut socket = TcpStream::connect(addr).await?;
    let (mut r, mut w) = socket.split();
    let mut got = Vec::new();
    let write = async {
        w.write_all(data).await?;
        w.shutdown().await
    };
    let (sent, read) = tokio::join!(write, r.read_to_end(&mut got));
    sent?;
    read?;
    Ok(got)
}

fn config(pipes: &Arc<Pipes>, key: &PrivateKey, server: PublicKey) -> ClientConfig {
    let mut config = ClientConfig::new("the server", key.clone(), server);
    config.dialer = Dialer::new(pipes.clone());
    config
}

/// `-L` and `-R`, plain and striped, over pipes that deliver at once and
/// pipes that wait for a flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_without_a_port_serves_connections_that_are_not_tcp() {
    let echo = echo().await;
    let data: Vec<u8> = (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    for (lazy, conns) in [(false, 1), (false, 4), (true, 1), (true, 4)] {
        let key = PrivateKey::generate();
        let only = Only::new(&key);
        let (tell, mut told) = mpsc::unbounded_channel();
        let mut cfg = ServerConfig::new(PrivateKey::generate(), only.clone());
        cfg.events = Events::new(move |event| drop(tell.send(event)));
        let server = TunnelServer::new(cfg);
        assert_eq!(server.local_addr(), None);
        let pipes = Pipes::to(&server, lazy);
        let mut cfg = config(&pipes, &key, server.public_key());
        cfg.conns = conns;
        cfg.local = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
        cfg.remote = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
        let serving = tokio::spawn(server.run());

        let client = timeout(LIMIT, TunnelClient::connect(cfg)).await.unwrap();
        let client = client.unwrap();
        let there = client.local_addrs()[0];
        let back = client.remote_addrs()[0].parse().unwrap();
        let stop = Arc::new(Notify::new());
        let running = tokio::spawn({
            let stop = stop.clone();
            client.run_until(async move { stop.notified().await })
        });
        for addr in [there, back] {
            let got = timeout(LIMIT, round_trip(addr, &data)).await;
            assert!(got.expect("it hangs").unwrap() == data, "{lazy} {conns}");
        }
        assert_eq!(pipes.dialed.load(Relaxed), 1 + 2 * conns as usize);
        stop.notify_one();
        running.await.unwrap().unwrap();

        let Some(Event::SessionUp { from, .. }) = told.recv().await else {
            panic!("no session");
        };
        assert_eq!(from.to_string(), "pipe 0");
        let asked = only.asked.lock().unwrap();
        assert_eq!(asked[0].from, Origin::named("pipe 0"));
        assert_eq!(asked[0].key, key.public_key());
        serving.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_with_its_own_dialer_reconnects() {
    let echo = echo().await;
    let (key, server_key) = (PrivateKey::generate(), PrivateKey::generate());
    let first = TunnelServer::new(ServerConfig::new(server_key.clone(), Only::new(&key)));
    let pipes = Pipes::to(&first, false);
    let serving = tokio::spawn(first.run());
    let (tell, mut told) = mpsc::unbounded_channel();
    let mut cfg = config(&pipes, &key, server_key.public_key());
    cfg.local = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    cfg.remote = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    cfg.events = Events::new(move |event| drop(tell.send(event)));
    let client = TunnelClient::connect(cfg).await.unwrap();
    let addr = client.local_addrs()[0];
    let mut backoff = Backoff::default();
    backoff.initial = Duration::from_millis(20);
    backoff.max = Duration::from_millis(50);
    let running = tokio::spawn(client.run_reconnecting(backoff, std::future::pending()));
    assert_eq!(round_trip(addr, b"one").await.unwrap(), b"one");

    serving.abort();
    let next = async |told: &mut mpsc::UnboundedReceiver<Event>| {
        timeout(LIMIT, told.recv()).await.unwrap().unwrap()
    };
    let Event::Disconnected { kind, .. } = next(&mut told).await else {
        panic!("still connected");
    };
    assert_eq!(kind, ErrorKind::Ended);
    let Event::ReconnectFailed { kind, .. } = next(&mut told).await else {
        panic!("connected to nothing");
    };
    assert_eq!(kind, ErrorKind::Unreachable);

    let second = TunnelServer::new(ServerConfig::new(server_key, Only::new(&key)));
    *pipes.server.lock().unwrap() = second.handle();
    tokio::spawn(second.run());
    let remote_addrs = loop {
        if let Event::Reconnected { remote_addrs, .. } = next(&mut told).await {
            break remote_addrs;
        }
    };
    let back = remote_addrs[0].parse().unwrap();
    assert_eq!(round_trip(back, b"back").await.unwrap(), b"back");
    assert_eq!(round_trip(addr, b"two").await.unwrap(), b"two");
    running.abort();
}

/// Every way to fail has a kind of its own, and names the jump host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn errors_say_what_they_are_about() {
    let (key, stranger) = (PrivateKey::generate(), PrivateKey::generate());
    let mut cfg = ServerConfig::new(PrivateKey::generate(), Only::new(&key));
    cfg.limits.sessions_per_key = 1;
    cfg.limits.conns_per_stream = 2;
    let server = TunnelServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let (addr, public) = (server.local_addr().unwrap(), server.public_key());
    tokio::spawn(server.run());
    let fails = async |cfg: ClientConfig| -> Error {
        let connecting = timeout(LIMIT, TunnelClient::connect(cfg));
        match connecting.await.expect("it hangs") {
            Ok(_) => panic!("it connects"),
            Err(error) => error,
        }
    };
    let base = || ClientConfig::new(addr.to_string(), key.clone(), public);
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };

    let mut cfg = base();
    cfg.conns = 33;
    assert_eq!(fails(cfg).await.kind(), ErrorKind::Config);

    let mut cfg = base();
    cfg.addr = "nowhere.invalid:1".into();
    assert_eq!(fails(cfg).await.kind(), ErrorKind::Resolve);

    let mut cfg = base();
    cfg.addr = closed.to_string();
    let error = fails(cfg).await;
    assert_eq!(error.kind(), ErrorKind::Unreachable);
    let io: &std::io::Error = error.find().expect("the system's error");
    assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused);

    let mut cfg = base();
    cfg.key = stranger.clone();
    assert_eq!(fails(cfg).await.kind(), ErrorKind::NotAdmitted);

    let mut cfg = base();
    cfg.peer = stranger.public_key();
    assert_eq!(fails(cfg).await.kind(), ErrorKind::NotAdmitted);

    let mut cfg = base();
    cfg.conns = 3;
    let error = fails(cfg).await;
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert!(error.to_string().contains("at most 2 connections"));

    let mut cfg = base();
    cfg.local = vec![format!("{addr}:127.0.0.1:1").parse().unwrap()];
    assert_eq!(fails(cfg).await.kind(), ErrorKind::Bind);

    let mut cfg = base();
    cfg.remote = vec![
        "127.0.0.1:0:127.0.0.1:1".parse().unwrap(),
        "192.0.2.1:0:127.0.0.1:1".parse().unwrap(),
    ];
    assert_eq!(fails(cfg).await.kind(), ErrorKind::Listen(1));

    // Through a jump host: itself not reachable, and then one that cannot
    // reach the server.
    let relay = |addr: SocketAddr| Jump {
        addr: addr.to_string().parse().unwrap(),
        peer: public,
    };
    let mut cfg = base();
    cfg.jumps = vec![relay(closed)];
    let error = fails(cfg).await;
    assert_eq!(
        (error.kind(), error.jump()),
        (ErrorKind::Unreachable, Some(0))
    );
    let mut cfg = base();
    cfg.addr = closed.to_string();
    cfg.jumps = vec![relay(addr)];
    let error = fails(cfg).await;
    assert_eq!((error.kind(), error.jump()), (ErrorKind::Unreachable, None));

    let first = TunnelClient::connect(base()).await.unwrap();
    assert_eq!(fails(base()).await.kind(), ErrorKind::Refused);
    drop(first);
}

/// What carries a single stream reports the end of its session as that, with
/// the server's reason, and a failure of the stream alone as another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carried_stream_tells_an_ended_session_from_a_failed_stream() {
    let key = PrivateKey::generate();
    let server = TunnelServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        ServerConfig::new(PrivateKey::generate(), Only::new(&key)),
    )
    .await
    .unwrap();
    let (addr, public, handle) = (
        server.local_addr().unwrap().to_string(),
        server.public_key(),
        server.handle(),
    );
    tokio::spawn(server.run());
    let echo = echo().await;
    for conns in [1, 4] {
        let mut cfg = ClientConfig::new(addr.clone(), key.clone(), public);
        cfg.conns = conns;
        let client = TunnelClient::connect(cfg.clone()).await.unwrap();
        let (mut near, far) = tokio::io::duplex(1 << 16);
        let (input, output) = tokio::io::split(far);
        let target = echo.to_string().parse().unwrap();
        let carrying = tokio::spawn(client.carry(target, input, output));
        near.write_all(b"hello").await.unwrap();
        let mut back = [0; 5];
        near.read_exact(&mut back).await.unwrap();
        handle.end(&key.public_key());
        let ended = timeout(LIMIT, carrying).await.unwrap().unwrap();
        let error = ended.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Ended, "{error:#}");
        assert!(format!("{error:#}").contains("ended this session"));

        let client = TunnelClient::connect(cfg).await.unwrap();
        let target = "127.0.0.1:1".parse().unwrap();
        let refused = client.carry(target, tokio::io::empty(), tokio::io::sink());
        let error = timeout(LIMIT, refused).await.unwrap().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Stream, "{error:#}");
    }
}

#[tokio::test]
async fn a_dialer_that_never_connects_does_not_hang_the_client() {
    struct Never;
    impl Dial for Never {
        async fn dial(&self, _: &str) -> Result<Conn> {
            std::future::pending().await
        }
    }
    struct Fails;
    impl Dial for Fails {
        async fn dial(&self, _: &str) -> Result<Conn> {
            Err(std::io::Error::other("no such peer")).context("dialing")
        }
    }
    tokio::time::pause();
    let key = PrivateKey::generate();
    let mut cfg = ClientConfig::new("anything", key.clone(), key.public_key());
    cfg.dialer = Dialer::new(Never);
    let connecting = timeout(Duration::from_secs(11), TunnelClient::connect(cfg.clone()));
    let error = connecting.await.expect("it hangs").err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Unreachable);
    cfg.dialer = Dialer::new(Fails);
    let error = TunnelClient::connect(cfg).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Unreachable);
    assert!(format!("{error:#}").ends_with("dialing: no such peer"));
}

#[tokio::test]
async fn a_connection_for_a_server_that_is_gone_is_refused() {
    let key = PrivateKey::generate();
    let server = TunnelServer::new(ServerConfig::new(key.clone(), Only::new(&key)));
    let handle = server.handle();
    drop(server);
    let (_near, far) = tokio::io::duplex(64);
    let refused = handle.serve(Conn::new(far), Origin::named("late")).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::Ended);
}
