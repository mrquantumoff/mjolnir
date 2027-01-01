//! Tunnels over iroh, on loopback: directly, and through a relay server that
//! runs here.
//!
//! `cargo test --features _iroh-test-relay --test iroh`

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use mjolnir::tunnel::iroh::iroh::endpoint::{ConnectionError, RelayMode};
use mjolnir::tunnel::iroh::iroh::test_utils::run_relay_server;
use mjolnir::tunnel::iroh::iroh::tls::CaTlsConfig;
use mjolnir::tunnel::iroh::iroh::{RelayMap, TransportAddr};
use mjolnir::tunnel::iroh::{
    self, ALPN, Endpoint, EndpointAddr, IrohDialer, Paths, SecretKey, endpoint,
};
use mjolnir::tunnel::{
    Authorize, Backoff, ClientConfig, Dialer, ErrorKind, Event, Events, Permits, Question,
    ServerConfig, ServerHandle, TunnelClient, TunnelServer,
};
use mjolnir::{PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(20);

struct Only(PublicKey);

impl Authorize for Only {
    async fn permits(&self, question: Question) -> Result<Option<Permits>> {
        let mut permits = Permits::default();
        permits.open = vec!["*".parse()?];
        permits.listen = vec!["127.0.0.1:*".parse()?];
        Ok((question.key == self.0).then_some(permits))
    }
}

struct Server {
    endpoint: Endpoint,
    key: PublicKey,
    handle: ServerHandle,
    events: mpsc::UnboundedReceiver<Event>,
    stop: Arc<Notify>,
    accepting: JoinHandle<()>,
    running: JoinHandle<()>,
}

/// Loopback only, and no relay.
async fn direct() -> Endpoint {
    bound(None, SocketAddr::from(([127, 0, 0, 1], 0))).await
}

async fn bound(key: Option<SecretKey>, addr: SocketAddr) -> Endpoint {
    let started = Instant::now();
    loop {
        let mut builder = endpoint([], Paths::Direct)
            .clear_ip_transports()
            .bind_addr(addr)
            .unwrap();
        if let Some(key) = &key {
            builder = builder.secret_key(key.clone());
        }
        match builder.bind().await {
            Ok(endpoint) => return endpoint,
            // An endpoint that was closed lets go of its port a little later.
            Err(e) => assert!(started.elapsed() < Duration::from_secs(5), "{e:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An address that other tests do not use. macOS has only 127.0.0.1.
fn own_addr(net: u8, host: u8) -> SocketAddr {
    let ip = if cfg!(target_os = "macos") {
        [127, 0, 0, 1]
    } else {
        [127, 0, net, host]
    };
    (ip, 0).into()
}

async fn relayed(relay: &RelayMap) -> Endpoint {
    let endpoint = endpoint(relay.urls::<Vec<_>>(), Paths::RelayOnly)
        .relay_mode(RelayMode::Custom(relay.clone()))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .unwrap();
    timeout(LIMIT, endpoint.online()).await.expect("no relay");
    endpoint
}

fn serve(endpoint: Endpoint, key: PrivateKey, client: &PrivateKey) -> Server {
    let (tell, events) = mpsc::unbounded_channel();
    let mut cfg = ServerConfig::new(key, Only(client.public_key()));
    cfg.events = Events::new(move |event| drop(tell.send(event)));
    // More streams than QUIC can count.
    cfg.limits.sessions_per_key = usize::MAX;
    let server = TunnelServer::new(cfg);
    let (key, handle) = (server.public_key(), server.handle());
    let stop = Arc::new(Notify::new());
    let stopped = stop.clone();
    Server {
        accepting: tokio::spawn(iroh::serve(endpoint.clone(), handle.clone())),
        running: tokio::spawn(async move {
            let stopped = async move { stopped.notified().await };
            server.run_until(stopped).await.unwrap();
        }),
        endpoint,
        key,
        handle,
        events,
        stop,
    }
}

fn config(key: &PrivateKey, server: &Server, dialer: &IrohDialer) -> ClientConfig {
    let mut cfg = ClientConfig::new("unused", key.clone(), server.key);
    cfg.dialer = Dialer::new(dialer.clone());
    cfg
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

async fn next(events: &mut mpsc::UnboundedReceiver<Event>) -> Event {
    timeout(LIMIT, events.recv()).await.expect("quiet").unwrap()
}

/// `-L` and `-R`, and a clean end, over the two given endpoints.
async fn carries(here: Endpoint, there: Endpoint, conns: u32) -> (IrohDialer, Server) {
    let (key, echo) = (PrivateKey::generate(), echo().await);
    let mut server = serve(there, PrivateKey::generate(), &key);
    let dialer = IrohDialer::new(here.clone(), server.endpoint.addr());
    let mut cfg = config(&key, &server, &dialer);
    cfg.conns = conns;
    cfg.local = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    cfg.remote = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    let client = TunnelClient::connect(cfg).await.unwrap();
    let out = client.local_addrs()[0];
    let back = client.remote_addrs()[0].parse().unwrap();
    let stop = Arc::new(Notify::new());
    let running = tokio::spawn({
        let stop = stop.clone();
        client.run_until(async move { stop.notified().await })
    });
    let data: Vec<u8> = (0..5_000_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    for addr in [out, back] {
        let got = timeout(LIMIT, round_trip(addr, &data)).await;
        assert!(got.expect("it hangs").unwrap() == data);
    }
    // Many at once, and short ones.
    let many = (0..40).map(|i| tokio::spawn(async move { round_trip(out, &[i; 100]).await }));
    for (i, one) in many.collect::<Vec<_>>().into_iter().enumerate() {
        let got = timeout(LIMIT, one).await.expect("it hangs");
        assert_eq!(got.unwrap().unwrap(), [i as u8; 100]);
    }
    stop.notify_one();
    running.await.unwrap().unwrap();
    let Event::SessionUp { from, .. } = next(&mut server.events).await else {
        panic!("no session");
    };
    assert_eq!(from.to_string(), here.id().to_string());
    let error = loop {
        if let Event::SessionEnded { error, .. } = next(&mut server.events).await {
            break error;
        }
    };
    assert_eq!(error, None);
    (dialer, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directly() {
    for conns in [1, 4] {
        let (here, there) = (direct().await, direct().await);
        let (dialer, server) = carries(here.clone(), there, conns).await;
        let connection = dialer.connection().expect("it is kept");
        assert!(connection.paths().iter().all(|path| path.is_ip()));
        here.close().await;
        server.endpoint.close().await;
        timeout(LIMIT, server.accepting).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn through_a_relay_without_telling_an_ip_address() {
    let (relay, _, _running) = run_relay_server().await.unwrap();
    let (here, there) = (relayed(&relay).await, relayed(&relay).await);
    let only_relays = |addrs: Vec<TransportAddr>| {
        assert!(!addrs.is_empty());
        for addr in addrs {
            assert!(matches!(addr, TransportAddr::Relay(_)), "{addr:?}");
        }
    };
    for endpoint in [&here, &there] {
        only_relays(endpoint.addr().addrs.into_iter().collect());
    }
    let (dialer, server) = carries(here.clone(), there.clone(), 2).await;
    let connection = dialer.connection().unwrap();
    assert!(connection.paths().iter().all(|path| path.is_relay()));
    for (endpoint, other) in [(&here, &there), (&there, &here)] {
        let known = endpoint.remote_info(other.id()).await.unwrap();
        only_relays(known.addrs().map(|addr| addr.addr().clone()).collect());
    }
    here.close().await;
    drop(server);
    there.close().await;
}

/// A relay-only side stays hidden from one that is not, which then has
/// nowhere to send but to the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_side_hides_its_own_address() {
    let (relay, _, _running) = run_relay_server().await.unwrap();
    let here = relayed(&relay).await;
    let there = endpoint([], Paths::Direct)
        .relay_mode(RelayMode::Custom(relay.clone()))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .unwrap();
    timeout(LIMIT, there.online()).await.unwrap();
    let (_dialer, _server) = carries(here.clone(), there.clone(), 1).await;
    let known = there.remote_info(here.id()).await.unwrap();
    for addr in known.addrs() {
        assert!(matches!(addr.addr(), TransportAddr::Relay(_)), "{addr:?}");
    }
    here.close().await;
    there.close().await;
}

/// The address of a server cannot make a relay-only client show itself to
/// somebody else's relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_was_not_given_is_not_used() {
    let (relay, _, _running) = run_relay_server().await.unwrap();
    let (other, elsewhere, _running) = run_relay_server().await.unwrap();
    let (here, there) = (relayed(&relay).await, relayed(&other).await);
    let key = PrivateKey::generate();
    let server = serve(there.clone(), PrivateKey::generate(), &key);
    let at = there.addr();
    assert!(at.relay_urls().eq([&elsewhere]));
    let dialer = IrohDialer::new(here.clone(), at);
    let connecting = TunnelClient::connect(config(&key, &server, &dialer));
    let error = timeout(LIMIT, connecting).await.unwrap().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Unreachable);
    assert!(format!("{error:#}").contains("at a relay that was given"));
    here.close().await;
    there.close().await;
}

/// The server comes back under the same address, and the client's ports work
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_reconnects() {
    let (key, server_key, address) = (
        PrivateKey::generate(),
        PrivateKey::generate(),
        SecretKey::generate(),
    );
    let echo = echo().await;
    let first = serve(
        bound(Some(address.clone()), own_addr(2, 1)).await,
        server_key.clone(),
        &key,
    );
    let at = first.endpoint.bound_sockets()[0];
    let here = direct().await;
    let dialer = IrohDialer::new(here.clone(), first.endpoint.addr());
    let (tell, mut told) = mpsc::unbounded_channel();
    let mut cfg = config(&key, &first, &dialer);
    cfg.local = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    cfg.events = Events::new(move |event| drop(tell.send(event)));
    let client = TunnelClient::connect(cfg).await.unwrap();
    let port = client.local_addrs()[0];
    let mut backoff = Backoff::default();
    backoff.initial = Duration::from_millis(50);
    backoff.max = Duration::from_millis(200);
    let running = tokio::spawn(client.run_reconnecting(backoff, std::future::pending()));
    assert_eq!(round_trip(port, b"one").await.unwrap(), b"one");

    // The QUIC connection alone is lost.
    let lost = dialer.connection().unwrap();
    lost.close(0u32.into(), b"");
    while !matches!(next(&mut told).await, Event::Reconnected { .. }) {}
    assert_eq!(round_trip(port, b"two").await.unwrap(), b"two");

    // The server stops, and says so right away.
    let stopping = Instant::now();
    first.stop.notify_one();
    first.running.await.unwrap();
    timeout(LIMIT, first.accepting).await.unwrap().unwrap();
    first.endpoint.close().await;
    drop(first.endpoint);
    while !matches!(next(&mut told).await, Event::Disconnected { .. }) {}
    assert!(stopping.elapsed() < Duration::from_secs(5));

    let second = serve(bound(Some(address), at).await, server_key.clone(), &key);
    while !matches!(next(&mut told).await, Event::Reconnected { .. }) {}
    assert_eq!(round_trip(port, b"three").await.unwrap(), b"three");
    running.abort();
    here.close().await;
    second.endpoint.close().await;
}

/// Streams whose target does not read hold up neither the session nor the
/// streams beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_that_stand_still_do_not_stop_others() {
    let (key, echo) = (PrivateKey::generate(), echo().await);
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let never_reads = sink.local_addr().unwrap();
    let server = serve(direct().await, PrivateKey::generate(), &key);
    let here = direct().await;
    let dialer = IrohDialer::new(here.clone(), server.endpoint.addr());
    let mut cfg = config(&key, &server, &dialer);
    cfg.local = vec![
        format!("127.0.0.1:0:{never_reads}").parse().unwrap(),
        format!("127.0.0.1:0:{echo}").parse().unwrap(),
    ];
    let client = TunnelClient::connect(cfg).await.unwrap();
    let (stuck, fine) = (client.local_addrs()[0], client.local_addrs()[1]);
    let _running = tokio::spawn(client.run());
    let mut held = Vec::new();
    for _ in 0..20 {
        let mut socket = TcpStream::connect(stuck).await.unwrap();
        let block = vec![7; 1 << 20];
        let full = async { while socket.write_all(&block).await.is_ok() {} };
        assert!(timeout(Duration::from_millis(400), full).await.is_err());
        held.push(socket);
    }
    let data = vec![1; 2_000_000];
    let got = timeout(LIMIT, round_trip(fine, &data)).await;
    assert!(got.expect("the others are held up").unwrap() == data);
    drop(held);
    here.close().await;
    server.endpoint.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_does_not_authenticate_gets_little_and_not_for_long() {
    let key = PrivateKey::generate();
    let mut server = serve(direct().await, PrivateKey::generate(), &key);
    let here = direct().await;
    let connect = || here.connect(server.endpoint.addr(), ALPN);

    let quiet = connect().await.unwrap();
    let connected = Instant::now();
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(quiet.open_bi().await.unwrap());
    }
    let fifth = timeout(Duration::from_millis(300), quiet.open_bi()).await;
    assert!(fifth.is_err(), "a stranger has five streams");
    let end = timeout(LIMIT, quiet.closed()).await.expect("it is kept");
    assert!(
        matches!(&end, ConnectionError::ApplicationClosed(why) if why.reason == "no session"),
        "{end:?}"
    );
    assert!(connected.elapsed() < Duration::from_secs(13));

    // Somebody the server knows gets in although strangers hold every place.
    let first = connect().await.unwrap();
    let mut flood = Vec::new();
    for _ in 0..256 {
        flood.push(connect().await.unwrap());
    }
    let evicted = timeout(Duration::from_secs(5), first.closed()).await;
    assert!(evicted.is_ok(), "the oldest keeps its place");
    let dialer = IrohDialer::new(direct().await, server.endpoint.addr());
    let connecting = TunnelClient::connect(config(&key, &server, &dialer));
    let client = timeout(LIMIT, connecting).await.unwrap().unwrap();

    // And out, once the key is ended.
    let running = tokio::spawn(client.run());
    while !matches!(next(&mut server.events).await, Event::SessionUp { .. }) {}
    server.handle.end(&key.public_key());
    let ended = timeout(LIMIT, running).await.unwrap().unwrap();
    assert_eq!(ended.unwrap_err().kind(), ErrorKind::Ended);
}

/// A client that is in keeps its streams, however many strangers have some.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_do_not_push_out_the_streams_of_a_client() {
    let (key, echo) = (PrivateKey::generate(), echo().await);
    let server = serve(direct().await, PrivateKey::generate(), &key);
    let dialer = IrohDialer::new(direct().await, server.endpoint.addr());
    let mut cfg = config(&key, &server, &dialer);
    cfg.local = vec![format!("127.0.0.1:0:{echo}").parse().unwrap()];
    let client = TunnelClient::connect(cfg).await.unwrap();
    let port = client.local_addrs()[0];
    let _running = tokio::spawn(client.run());
    assert_eq!(round_trip(port, b"one").await.unwrap(), b"one");

    // As many as there is room for, and none has more than the others.
    let mut strangers = Vec::new();
    for i in 1..=64 {
        strangers.push(bound(None, own_addr(1, i)).await);
    }
    let (mut w, mut r) = dialer.connection().unwrap().open_bi().await.unwrap();
    w.write_all(b"M").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let opened = Instant::now();
    let mut flood = Vec::new();
    for stranger in &strangers {
        let stranger = stranger
            .connect(server.endpoint.addr(), ALPN)
            .await
            .unwrap();
        for _ in 0..4 {
            let (mut w, r) = stranger.open_bi().await.unwrap();
            w.write_all(b"M").await.unwrap();
            flood.push((stranger.clone(), w, r));
        }
    }
    let burst = (0..60).map(|i| tokio::spawn(async move { round_trip(port, &[i; 9]).await }));
    for (i, one) in burst.collect::<Vec<_>>().into_iter().enumerate() {
        let got = timeout(LIMIT, one).await.expect("it hangs").unwrap();
        assert_eq!(got.expect("one of many was cut off"), [i as u8; 9]);
    }
    let end = timeout(Duration::from_secs(1), r.read(&mut [0; 1])).await;
    assert!(
        opened.elapsed() < Duration::from_secs(9),
        "too slow to tell"
    );
    assert!(end.is_err(), "the client's stream was closed: {end:?}");
    assert_eq!(round_trip(port, b"two").await.unwrap(), b"two");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_there_is_an_error_in_time() {
    let key = PrivateKey::generate();
    let nobody = EndpointAddr::from_parts(
        SecretKey::generate().public(),
        [TransportAddr::Ip("127.0.0.1:9".parse().unwrap())],
    );
    let here = direct().await;
    let mut cfg = ClientConfig::new("", key.clone(), key.public_key());
    cfg.dialer = Dialer::new(IrohDialer::new(here, nobody));
    let asked = Instant::now();
    let error = TunnelClient::connect(cfg).await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Unreachable);
    assert!(asked.elapsed() < Duration::from_secs(12));
}
