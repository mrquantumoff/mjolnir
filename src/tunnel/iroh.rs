//! Tunnels over [iroh](https://docs.rs/iroh): QUIC connections that find a
//! direct way through NATs, or else go through a relay server.
//!
//! For two computers that cannot reach each other, without a server that
//! carries all their traffic. Needs the `iroh` feature.
//!
//! An iroh endpoint is found by its [`EndpointAddr`], which the program has
//! to bring from the server to the client. Who may do what stays with the
//! mjolnir keys: the endpoint's own key is an address, and may be a new one
//! each time.
//!
//! ```no_run
//! use mjolnir::tunnel::iroh::{self, EndpointAddr, IrohDialer, Paths};
//! use mjolnir::tunnel::{
//!     ClientConfig, Dialer, Permits, Policy, ServerConfig, TunnelClient, TunnelServer,
//! };
//! use mjolnir::{PrivateKey, PublicKey};
//!
//! /// Serves one friend, and says how to get here.
//! async fn host(
//!     key: PrivateKey,
//!     policy: Policy,
//!     tell: impl FnOnce(EndpointAddr),
//! ) -> anyhow::Result<()> {
//!     let relays = ["https://relay.example".parse()?];
//!     let endpoint = iroh::endpoint(relays, Paths::Direct).bind().await?;
//!     let server = TunnelServer::new(ServerConfig::new(key, policy));
//!     let accepting = tokio::spawn(iroh::serve(endpoint.clone(), server.handle()));
//!     // Until then the address lacks the relay, and nobody may get here.
//!     endpoint.online().await;
//!     tell(endpoint.addr());
//!     server.run_until(async { /* ... */ }).await?;
//!     accepting.await?;
//!     endpoint.close().await;
//!     Ok(())
//! }
//!
//! async fn join(key: PrivateKey, host: PublicKey, at: EndpointAddr) -> anyhow::Result<()> {
//!     let relays = ["https://relay.example".parse()?];
//!     let endpoint = iroh::endpoint(relays, Paths::Direct).bind().await?;
//!     let mut config = ClientConfig::new("the host", key, host);
//!     config.dialer = Dialer::new(IrohDialer::new(endpoint.clone(), at));
//!     config.local = vec!["127.0.0.1:0:127.0.0.1:25565".parse()?];
//!     let client = TunnelClient::connect(config).await?;
//!     println!("connect to {}", client.local_addrs()[0]);
//!     let ended = client.run().await;
//!     endpoint.close().await;
//!     Ok(ended?)
//! }
//! ```
//!
//! # Who learns whose IP address
//!
//! With [`Paths::Direct`], an endpoint tells every endpoint it is connected
//! to its IP addresses, those in the local network too. iroh does so as soon
//! as a connection is up, which is before the client has authenticated to
//! mjolnir. So whoever has the [`EndpointAddr`] of a server can find out its
//! addresses. [`Paths::RelayOnly`] tells nobody, and the relay carries
//! everything. Each side decides for itself.
//!
//! # Ending
//!
//! QUIC runs in the process. One that exits without
//! [`Endpoint::close`] leaves the other side waiting for about 15 seconds,
//! until it gives the connection up.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ::iroh::endpoint::{
    BeforeConnectOutcome, ConnectError, ConnectWithOptsError, EndpointHooks, IncomingAddr,
    PortmapperConfig, QuicTransportConfig, RecvStream, SendStream, ServerConfig, VarInt, presets,
};
use ::iroh::{RelayMode, TransportAddr};
use anyhow::{Result, anyhow};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout, timeout_at};

use super::conn::Source;
use super::server::Pending;
use super::{Conn, Dial, HANDSHAKE_DEADLINE, Origin, ServerHandle};

/// The whole crate. Its version is part of this one's interface.
#[doc(no_inline)]
pub use ::iroh;
#[doc(no_inline)]
pub use ::iroh::endpoint::{Builder, Connection};
#[doc(no_inline)]
pub use ::iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl, SecretKey};

/// What the QUIC connections of a tunnel name as their protocol.
pub const ALPN: &[u8] = b"mjolnir/tunnel/2";

/// What a peer may have under way before it has authenticated: a preamble
/// and a handshake are a few hundred bytes.
const STRANGER_WINDOW: u32 = 64 << 10;
const STRANGER_STREAMS: u32 = 4;
/// The most streams that a client may have open, whatever the server's limits
/// come to.
const MOST_STREAMS: u64 = 1 << 20;
/// How long a connection is kept that carries no session.
const UNUSED: Duration = Duration::from_secs(30);
/// How long the streams of a server that has stopped may take to end.
const LAST_STREAMS: Duration = Duration::from_secs(6);
/// How long the other side gets to take the last bytes, and hang up.
const LINGER: Duration = Duration::from_millis(500);

/// Which ways an endpoint takes to others.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paths {
    /// Directly where that works, and through a relay until then and
    /// otherwise. The other side learns this one's IP addresses. Asks the
    /// router to forward a port, if it does such things.
    Direct,
    /// Only through the given relays. The other side learns no IP address.
    ///
    /// A server's address names the relay where it is found, which then sees
    /// the address of whoever connects. So connecting to a server whose
    /// address names another relay than the given ones, or none, fails. An
    /// address lookup that the program adds to the endpoint may still find
    /// other relays, so add none.
    RelayOnly,
}

/// An endpoint for tunnels, to be bound after any further changes. It can be
/// found at the given relay servers. Unlike iroh's own presets, it uses none
/// of the public relays, and no lookup of addresses. With [`Paths::Direct`],
/// it also goes through the relay that the address of a server names.
///
/// Its key is a new one unless [`Builder::secret_key`] sets one. For relays
/// that want a token, give their URLs here too, and then use
/// [`Builder::relay_mode`].
pub fn endpoint(relays: impl IntoIterator<Item = RelayUrl>, paths: Paths) -> Builder {
    let relays: Vec<_> = relays.into_iter().collect();
    let builder = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::custom(relays.iter().cloned()));
    match paths {
        Paths::Direct => builder,
        Paths::RelayOnly => builder
            .clear_ip_transports()
            .portmapper_config(PortmapperConfig::Disabled)
            .hooks(OnlyThrough(relays)),
    }
}

/// Keeps an endpoint from connecting through any other relay.
#[derive(Debug)]
struct OnlyThrough(Vec<RelayUrl>);

impl EndpointHooks for OnlyThrough {
    async fn before_connect<'a>(
        &'a self,
        remote: &'a EndpointAddr,
        _: &'a [u8],
    ) -> BeforeConnectOutcome {
        let mut relays = remote.relay_urls().peekable();
        // Without any, a lookup would say which.
        match relays.peek().is_some() && relays.all(|relay| self.0.contains(relay)) {
            true => BeforeConnectOutcome::Accept,
            false => BeforeConnectOutcome::Reject,
        }
    }
}

/// Connects a client to a server that [`serve`]s on iroh, for
/// [`ClientConfig::dialer`](super::ClientConfig::dialer).
///
/// All of the client's connections are streams of one QUIC connection, which
/// is made when it is needed, and again after it was lost.
/// [`ClientConfig::addr`](super::ClientConfig::addr) is not used. Clones
/// share the connection.
#[derive(Clone, Debug)]
pub struct IrohDialer(Arc<Dialing>);

#[derive(Debug)]
struct Dialing {
    endpoint: Endpoint,
    server: EndpointAddr,
    connection: Mutex<Option<Connection>>,
    /// Held while connecting, so that there is one attempt at a time.
    connecting: tokio::sync::Mutex<()>,
}

impl IrohDialer {
    pub fn new(endpoint: Endpoint, server: impl Into<EndpointAddr>) -> Self {
        IrohDialer(Arc::new(Dialing {
            endpoint,
            server: server.into(),
            connection: Mutex::default(),
            connecting: tokio::sync::Mutex::default(),
        }))
    }

    /// The QUIC connection, if there is one right now. Its
    /// [`paths`](Connection::paths) tell whether it is direct, and how long
    /// the way is.
    pub fn connection(&self) -> Option<Connection> {
        let connection = self.0.connection.lock().unwrap();
        connection
            .clone()
            .filter(|connection| connection.close_reason().is_none())
    }

    async fn connected(&self) -> Result<Connection> {
        let _turn = self.0.connecting.lock().await;
        if let Some(connection) = self.connection() {
            return Ok(connection);
        }
        let connecting = self.0.endpoint.connect(self.0.server.clone(), ALPN);
        let connection = connecting.await.map_err(|e| match e {
            ConnectError::Connect {
                source: ConnectWithOptsError::LocallyRejected { .. },
                ..
            } => anyhow!(
                "a hook of the endpoint refused it, as it does for a relay-only \
                 endpoint unless the server is at a relay that was given"
            ),
            e => e.into(),
        })?;
        *self.0.connection.lock().unwrap() = Some(connection.clone());
        Ok(connection)
    }
}

impl Dial for IrohDialer {
    async fn dial(&self, _: &str) -> Result<Conn> {
        let (writer, reader) = self.connected().await?.open_bi().await?;
        Ok(Conn::from_halves(reader, Writer::new(writer, ())))
    }
}

/// Takes connections to `endpoint` and hands what they carry to a server,
/// until either is gone. Once it returns, the endpoint can be closed without
/// cutting off the server's last words.
///
/// It takes every connection, and those for another protocol than [`ALPN`]
/// fail. A program with protocols of its own on the same endpoint accepts
/// connections itself and uses [`serve_connection`].
///
/// A connection that has not authenticated within 10 seconds is closed, as is
/// one without a session for 30, or for 40 if it goes on trying. At most 256
/// may be at the first, and then one more closes the oldest from where the
/// most come. A flood from forged addresses can take all of these places, which
/// keeps new clients out but does nothing to those that are in. [`Incoming::retry`](::iroh::endpoint::Incoming::retry)
/// is there for a program that accepts connections itself.
pub async fn serve(endpoint: Endpoint, server: ServerHandle) {
    let config = Arc::new(stranger_config(&endpoint));
    let waiting = Arc::new(Mutex::new(Pending::default()));
    let mut connections = JoinSet::new();
    let gone = server.gone();
    tokio::pin!(gone);
    loop {
        let incoming = tokio::select! {
            () = &mut gone => break,
            Some(_) = connections.join_next() => continue,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };
        let source = source(&incoming.remote_addr());
        let place = Place::take(&waiting, source.clone());
        let (config, server) = (config.clone(), server.clone());
        connections.spawn(async move {
            let deadline = Instant::now() + HANDSHAKE_DEADLINE;
            // What fails here is somebody's stray or broken packet.
            let Ok(accepting) = incoming.accept_with(config) else {
                return;
            };
            let connection = tokio::select! {
                connection = timeout_at(deadline, accepting) => connection,
                () = place.evicted.notified() => return,
                () = server.gone() => return,
            };
            if let Ok(Ok(connection)) = connection {
                carry(connection, &server, source, Some(place), deadline).await;
            }
        });
    }
    while connections.join_next().await.is_some() {}
}

/// Hands the streams of one connection to a server, until it is over. For a
/// program that accepts the endpoint's connections itself.
///
/// Limits how long the connection may go without a session, as [`serve`]
/// does. How many such connections there may be, and how much each may send
/// before it has authenticated, is up to the program and the endpoint's
/// transport configuration.
pub async fn serve_connection(connection: Connection, server: &ServerHandle) {
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let direct = connection
        .paths()
        .iter()
        .find_map(|path| match path.remote_addr() {
            TransportAddr::Ip(addr) => Some(Source::ip(addr.ip())),
            _ => None,
        });
    let source = direct.unwrap_or_else(relayed);
    carry(connection, server, source, None, deadline).await;
}

/// For connections whose peer has not authenticated yet.
fn stranger_config(endpoint: &Endpoint) -> ServerConfig {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(STRANGER_STREAMS.into())
        .max_concurrent_uni_streams(0u32.into())
        .receive_window(STRANGER_WINDOW.into())
        .datagram_receive_buffer_size(None)
        .build();
    endpoint
        .create_server_config_builder(vec![ALPN.to_vec()])
        .set_transport_config(transport)
        .build()
}

/// Who a connection is counted by until it has authenticated. All that come
/// through a relay count as one: an endpoint's key costs nothing.
fn source(addr: &IncomingAddr) -> Source {
    match addr {
        IncomingAddr::Ip(addr) => Source::ip(addr.ip()),
        _ => relayed(),
    }
}

fn relayed() -> Source {
    Source::Named("relay".into())
}

/// A connection's place among those that have not authenticated.
struct Place {
    waiting: Arc<Mutex<Pending>>,
    id: u64,
    evicted: Arc<Notify>,
}

impl Place {
    fn take(waiting: &Arc<Mutex<Pending>>, source: Source) -> Self {
        let (id, evicted) = waiting.lock().unwrap().admit(source);
        Place {
            waiting: waiting.clone(),
            id,
            evicted,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.waiting.lock().unwrap().release(self.id);
    }
}

/// The streams of one connection.
#[derive(Default)]
struct Streams {
    open: AtomicUsize,
    /// Those of `open` whose client has authenticated.
    admitted: AtomicUsize,
    /// Signalled when `admitted` grows.
    more: Notify,
}

/// Counts one stream while either half of it is there.
struct Counted {
    streams: Arc<Streams>,
    admitted: AtomicBool,
}

impl Counted {
    fn new(streams: &Arc<Streams>) -> Arc<Self> {
        streams.open.fetch_add(1, SeqCst);
        Arc::new(Counted {
            streams: streams.clone(),
            admitted: AtomicBool::new(false),
        })
    }

    fn admit(&self) {
        self.admitted.store(true, SeqCst);
        self.streams.admitted.fetch_add(1, SeqCst);
        self.streams.more.notify_one();
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        if self.admitted.load(SeqCst) {
            self.streams.admitted.fetch_sub(1, SeqCst);
        }
        self.streams.open.fetch_sub(1, SeqCst);
    }
}

async fn carry(
    connection: Connection,
    server: &ServerHandle,
    source: Source,
    mut place: Option<Place>,
    deadline: Instant,
) {
    let from = Origin::named(connection.remote_id().to_string());
    let known = Source::Known(connection.stable_id());
    let streams = Arc::new(Streams::default());
    let mut stranger = true;
    // Until when it may go on without a session.
    let mut until = deadline;
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let gone = server.gone();
    tokio::pin!(gone);
    loop {
        let evicted = async {
            match &place {
                Some(place) => place.evicted.notified().await,
                None => std::future::pending().await,
            }
        };
        let (writer, reader) = tokio::select! {
            () = &mut gone => break,
            () = evicted => return connection.close(0u32.into(), b"too many connections"),
            () = streams.more.notified(), if stranger => {
                stranger = false;
                place = None;
                // One stream that is not read must not hold up the others, so
                // each has its own window and there is none over all of them.
                connection.set_receive_window(VarInt::MAX);
                let most = server.most_connections().min(MOST_STREAMS) as u32;
                connection.set_max_concurrent_bi_streams(most.into());
                continue;
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if streams.admitted.load(SeqCst) > 0 {
                    until = now + UNUSED;
                    continue;
                }
                // For a handshake that began just in time.
                let under_way = !stranger && streams.open.load(SeqCst) > 0;
                let grace = if under_way { HANDSHAKE_DEADLINE } else { Duration::ZERO };
                if now >= until + grace {
                    return connection.close(0u32.into(), b"no session");
                }
                continue;
            }
            stream = connection.accept_bi() => match stream {
                Ok(stream) => stream,
                Err(_) => return,
            },
        };
        let counted = Counted::new(&streams);
        let reader = Reader {
            stream: reader,
            _counted: counted.clone(),
        };
        let conn = Conn::from_halves(reader, Writer::new(writer, counted.clone()));
        let admitted = move || counted.admit();
        // Strangers cannot push out the streams of who is no longer one.
        let source = if stranger { &source } else { &known };
        if server
            .serve_telling(conn, from.clone(), source.clone(), admitted)
            .await
            .is_err()
        {
            break;
        }
    }
    let ended = async {
        while streams.open.load(SeqCst) > 0 {
            sleep(Duration::from_millis(20)).await;
        }
    };
    let _ = timeout(LAST_STREAMS, ended).await;
    let _ = timeout(LINGER, connection.closed()).await;
    connection.close(0u32.into(), b"the server stopped");
}

struct Reader {
    stream: RecvStream,
    _counted: Arc<Counted>,
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

/// A stream whose shutdown is over when the peer has everything. The kernel
/// delivers what a TCP socket still holds even after the process is gone;
/// here nobody does once the connection is closed.
struct Writer<C> {
    stream: SendStream,
    acknowledged: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    _counted: C,
}

impl<C> Writer<C> {
    fn new(stream: SendStream, counted: C) -> Self {
        Writer {
            stream,
            acknowledged: None,
            _counted: counted,
        }
    }
}

impl<C: Unpin> AsyncWrite for Writer<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().stream), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Writer {
            stream,
            acknowledged,
            ..
        } = self.get_mut();
        let acknowledged = acknowledged.get_or_insert_with(|| {
            // Fails if the peer wants no more, which ends the wait too.
            let _ = stream.finish();
            let stopped = stream.stopped();
            Box::pin(async { drop(stopped.await) })
        });
        ready!(acknowledged.as_mut().poll(cx));
        Poll::Ready(Ok(()))
    }
}
