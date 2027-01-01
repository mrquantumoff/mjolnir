//! The tunnel server: authenticates clients, connects `-L` streams to their
//! targets when the client's key permits it, listens for `-R` forwards, and
//! gathers each stream's connections.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};

use super::authorize::{Asker, Authorize, Authorizer, Live, Questions};
use super::conn::{Conn, Origin, Source};
#[cfg(unix)]
use super::cover::Cover;
use super::error::{Error, ErrorKind, Kind};
use super::events::{Event, Events, Refusal};
use super::pace::{Pace, Rate};
use super::proto::{
    self, ADMITTED, CHALLENGE_LEN, CtrlRx, CtrlTx, HELLO_LEN, PROLOGUE, TunnelMsg, brief,
};
use super::pump::{BUFFER_BUDGET, Budget, ResetGuard, StreamCrypto, pump_tcp};
#[cfg(unix)]
use super::pump::{pump, pump_covered};
use super::shell::ShellRequest;
#[cfg(unix)]
use super::shell::host::{self, Program, Pty};
use super::spec::{HostPort, Permits};
use super::{
    GATHER_WAIT, HANDSHAKE_DEADLINE, MAX_CONNS, SERVER_STREAM, connect_target, connections, human,
    prepare, prepare_control,
};
use crate::crypto::{Cipher, NOISE_MSG1_MAX, Responder, SessionKeys};
use crate::keys::{PrivateKey, PublicKey};
use crate::printable::{escape, truncate};
use crate::wire::ConnKind;

/// Who a [`TunnelServer`] is, and what it allows. Made with
/// [`ServerConfig::new`], and then changed field by field.
#[non_exhaustive]
pub struct ServerConfig {
    pub key: PrivateKey,
    /// Says which client keys may come in, and what each may do.
    pub authorize: Authorizer,
    pub questions: Questions,
    pub limits: Limits,
    /// Where to say what happens.
    pub events: Events,
    /// Say it of every stream, not only of sessions and failures.
    pub verbose: bool,
}

impl ServerConfig {
    /// A server with the default limits that says nothing. See
    /// [`Authorize`] for who may come in, and [`Questions`] for when that is
    /// asked.
    pub fn new(key: PrivateKey, authorize: impl Authorize) -> Self {
        ServerConfig {
            key,
            authorize: Authorizer::new(authorize),
            questions: Questions::default(),
            limits: Limits::default(),
            events: Events::default(),
            verbose: false,
        }
    }
}

/// What one server takes on.
///
/// ```
/// use mjolnir::tunnel::{Limits, Rate};
///
/// let mut limits = Limits::default();
/// limits.sessions = 1024;
/// limits.sessions_per_key = 2;
/// limits.rate = Some(Rate {
///     bytes_per_sec: 2_000_000,
///     burst: 8_000_000,
/// });
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Sessions at once, counting ones whose control connection has closed
    /// while their streams finish.
    pub sessions: usize,
    /// Sessions one client key may hold at once.
    pub sessions_per_key: usize,
    /// Streams one session may have at once, counting ones still starting.
    pub streams: usize,
    /// Stream connections one session may have at once, over all its
    /// streams: what bounds a session's sockets and buffers when streams are
    /// striped.
    pub stream_conns: usize,
    /// Connections that one stream may use, from 1 to
    /// [`MAX_CONNS`](super::MAX_CONNS).
    pub conns_per_stream: u32,
    /// Bytes the server holds at once, over all sessions, because they came
    /// before others that go first. Only streams on more than one connection
    /// need it. Each may hold one frame more, so a low limit makes them slow
    /// and never stops them.
    pub reorder_bytes: usize,
    /// How fast the streams of one session together may go, each way. What
    /// is over it waits, and nothing is lost. [`Permits::rate`] sets another
    /// one for a key. A session starts with its whole burst, and so does the
    /// next one if the client connects again.
    pub rate: Option<Rate>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            sessions: 256,
            sessions_per_key: 8,
            streams: 256,
            stream_conns: 512,
            conns_per_stream: MAX_CONNS,
            reorder_bytes: BUFFER_BUDGET,
            rate: None,
        }
    }
}

/// Connections in their handshake at once. One more evicts one of them.
const MAX_PENDING: usize = 256;
/// `-R` listeners one session may hold.
const MAX_LISTENERS: usize = 64;
/// Control messages queued for a client at once. A client that stops
/// reading its control connection is not read either once this fills.
const CTRL_QUEUE: usize = 64;
/// How long one control message may take to write before the client
/// counts as not reading, which ends the session.
pub(crate) const CTRL_STALL: Duration = Duration::from_secs(10);
/// The control connection's kernel send buffer. Small on purpose, so the
/// writer blocks (and `CTRL_STALL` fires) when the client stops reading,
/// rather than the kernel swallowing the whole backlog.
const CTRL_SEND_BUF: usize = 16 << 10;
/// How long a shell's streams may take to end once its program has exited
/// and the client has closed the session.
#[cfg(unix)]
const LAST_BYTES: Duration = Duration::from_secs(1);
/// Why a session ends when its key is taken out.
const NOT_AUTHORIZED: &str = "this key is no longer authorized";
/// Longest host name in `Open` and `Listen`, the DNS limit.
pub(crate) const MAX_HOST_LEN: usize = 255;

/// Connections handed to a server that it has not taken yet.
const FED_QUEUE: usize = 16;

/// A tunnel server. [`TunnelServer::run`] serves until dropped.
pub struct TunnelServer {
    listener: Option<(TcpListener, SocketAddr)>,
    fed: mpsc::Receiver<Fed>,
    shared: Arc<Shared>,
}

/// A connection that the program brought.
struct Fed {
    conn: Conn,
    from: Origin,
    /// What it is counted by until it has authenticated.
    source: Source,
    /// Called once the connection has proven to be a client's.
    admitted: Option<Box<dyn FnOnce() + Send>>,
}

struct Shared {
    key: PrivateKey,
    asker: Asker,
    limits: Limits,
    events: Events,
    verbose: bool,
    next_live: AtomicU64,
    /// Live sessions by route, for stream connections to find theirs.
    sessions: Mutex<HashMap<[u8; 16], Arc<Session>>>,
    pending: Arc<Mutex<Pending>>,
    /// For [`Source::Known`], so that strangers do not compete with them.
    #[cfg(feature = "iroh")]
    pending_known: Arc<Mutex<Pending>>,
    /// Out-of-order stream bytes held across every session.
    budget: Budget,
    /// Places for sessions, held until a session and its streams are gone.
    session_places: Arc<Semaphore>,
    /// Live sessions per client key.
    sessions_per_key: Mutex<HashMap<PublicKey, usize>>,
    stop: watch::Sender<Stop>,
    feed: mpsc::Sender<Fed>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    No,
    /// The server stops: sessions end, except those whose client has closed
    /// them and whose streams are finishing.
    Soon,
    /// The server is gone, and so is everything of it.
    Now,
}

/// A [`Live`]'s place among the server's, freed when dropped.
struct LivePlace {
    shared: Arc<Shared>,
    id: u64,
    live: Arc<Live>,
}

impl Drop for LivePlace {
    fn drop(&mut self) {
        self.shared.asker.lives.lock().unwrap().remove(&self.id);
    }
}

/// Reaches into a running [`TunnelServer`], from any thread. Once the
/// server is gone it does nothing.
///
/// Change what [`Authorize`] answers first, then call one of these.
#[derive(Clone)]
pub struct ServerHandle(Weak<Shared>);

impl ServerHandle {
    /// Asks again about the key's sessions, now. Whatever its new permits
    /// no longer cover ends: the session, if it has none, or else single
    /// streams and listeners. An earlier answer is no longer remembered, and
    /// a handshake that is under way with one is asked about too.
    pub fn recheck(&self, key: &PublicKey) {
        self.reach(Some(key), |live| live.recheck.notify_one());
    }

    /// The same for every key.
    pub fn recheck_all(&self) {
        self.reach(None, |live| live.recheck.notify_one());
    }

    /// Ends every session of the key without asking. Nothing keeps it from
    /// coming back but what [`Authorize`] says then.
    pub fn end(&self, key: &PublicKey) {
        self.reach(Some(key), |live| live.end.notify_one());
    }

    /// Serves a connection that came to the program some other way than
    /// through the server's own port. `from` names the peer in the server's
    /// events. A client makes such connections with a
    /// [`Dial`](super::Dial).
    ///
    /// Returns once the connection is queued. A few fit while
    /// [`TunnelServer::run`] is not going, and then this waits. A server that
    /// stops before it came to a connection closes it. Fails if the server is
    /// gone.
    pub async fn serve(&self, conn: Conn, from: impl Into<Origin>) -> Result<(), Error> {
        let from = from.into();
        let source = from.source();
        self.feed(conn, from, source, None).await
    }

    /// Like [`ServerHandle::serve`], and calls `admitted` when the
    /// connection has proven to belong to a client that may come in. Until
    /// then, `source` is what it is counted by.
    #[cfg(feature = "iroh")]
    pub(super) async fn serve_telling(
        &self,
        conn: Conn,
        from: Origin,
        source: Source,
        admitted: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.feed(conn, from, source, Some(Box::new(admitted)))
            .await
    }

    /// Completes once the server takes no more connections.
    #[cfg(feature = "iroh")]
    pub(super) fn gone(&self) -> impl Future<Output = ()> + Send + use<> {
        let stop = self.0.upgrade().map(|shared| shared.stop.subscribe());
        async move {
            if let Some(mut stop) = stop {
                let _ = stop.wait_for(|&stop| stop != Stop::No).await;
            }
        }
    }

    /// Connections that all sessions of one key together may have.
    #[cfg(feature = "iroh")]
    pub(super) fn most_connections(&self) -> u64 {
        let limits = self.0.upgrade().map(|shared| shared.limits);
        let limits = limits.unwrap_or_default();
        let each = limits.stream_conns.saturating_add(1);
        limits.sessions_per_key.saturating_mul(each) as u64
    }

    async fn feed(
        &self,
        conn: Conn,
        from: Origin,
        source: Source,
        admitted: Option<Box<dyn FnOnce() + Send>>,
    ) -> Result<(), Error> {
        let feed = self.0.upgrade().map(|shared| shared.feed.clone());
        let fed = Fed {
            conn,
            from,
            source,
            admitted,
        };
        let sent = match feed {
            Some(feed) => feed.send(fed).await.is_ok(),
            None => false,
        };
        match sent {
            true => Ok(()),
            false => Err(Error::new(ErrorKind::Ended, anyhow!("the server is gone"))),
        }
    }

    fn reach(&self, key: Option<&PublicKey>, tell: impl Fn(&Live)) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        // First, so that who is not among the lives yet will ask anew.
        shared.asker.forget(key);
        for live in shared.asker.lives.lock().unwrap().values() {
            if key.is_none_or(|key| live.key == *key) {
                tell(live);
            }
        }
    }
}

/// A session's place among the server's and its key's sessions; dropping
/// it frees both.
struct SessionPlace {
    _server: OwnedSemaphorePermit,
    shared: Arc<Shared>,
    key: PublicKey,
}

impl Drop for SessionPlace {
    fn drop(&mut self) {
        let mut per_key = self.shared.sessions_per_key.lock().unwrap();
        if let Some(n) = per_key.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                per_key.remove(&self.key);
            }
        }
    }
}

impl Shared {
    fn live(self: &Arc<Self>, key: PublicKey, from: &Origin) -> LivePlace {
        let id = self.next_live.fetch_add(1, Relaxed);
        let live = Arc::new(Live::new(key, from.clone()));
        self.asker.lives.lock().unwrap().insert(id, live.clone());
        LivePlace {
            shared: self.clone(),
            id,
            live,
        }
    }

    /// Takes a place for a session of `key`, or says why there is none.
    fn place_session(self: &Arc<Self>, key: PublicKey) -> Result<SessionPlace, &'static str> {
        let server = self
            .session_places
            .clone()
            .try_acquire_owned()
            .map_err(|_| "the server has as many sessions as it allows")?;
        let mut per_key = self.sessions_per_key.lock().unwrap();
        let mine = per_key.entry(key).or_insert(0);
        if *mine >= self.limits.sessions_per_key {
            return Err("this key has as many sessions as the server allows");
        }
        *mine += 1;
        Ok(SessionPlace {
            _server: server,
            shared: self.clone(),
            key,
        })
    }
}

/// Connections in their handshake, oldest first. A full pool evicts a
/// connection rather than refusing the newest, so idle connections cannot
/// lock out a live client. The victim is the oldest connection of the
/// source holding the most of them: one source cannot push everyone
/// else's handshakes out, and a burst from one client is never refused
/// while the pool has room.
#[derive(Default)]
pub(super) struct Pending {
    by_age: BTreeMap<u64, (Source, Arc<Notify>)>,
    per_source: HashMap<Source, usize>,
    next: u64,
}

/// A connection's place in [`Pending`]; dropping it frees the place.
struct PendingSlot {
    pool: Arc<Mutex<Pending>>,
    id: u64,
    /// Signalled when the pool evicts this connection.
    evicted: Arc<Notify>,
}

impl Pending {
    /// Takes a place for a connection from `source`, evicting one first when
    /// the pool is full.
    pub(super) fn admit(&mut self, source: Source) -> (u64, Arc<Notify>) {
        *self.per_source.entry(source.clone()).or_insert(0) += 1;
        if self.by_age.len() >= MAX_PENDING {
            self.evict();
        }
        let id = self.next;
        self.next += 1;
        let evicted = Arc::new(Notify::new());
        self.by_age.insert(id, (source, evicted.clone()));
        (id, evicted)
    }

    /// Closes the oldest connection among those of the sources with the
    /// most.
    fn evict(&mut self) {
        let most = self.per_source.values().copied().max().unwrap_or(0);
        let &id = self
            .by_age
            .iter()
            .find(|(_, (source, _))| self.per_source[source] == most)
            .map(|(id, _)| id)
            .expect("a full pool has a connection from a heaviest source");
        let (source, evicted) = self.by_age.remove(&id).expect("just found");
        evicted.notify_one();
        self.forget(&source);
    }

    /// Frees a place; a no-op for one the pool already evicted.
    pub(super) fn release(&mut self, id: u64) {
        if let Some((source, _)) = self.by_age.remove(&id) {
            self.forget(&source);
        }
    }

    fn forget(&mut self, source: &Source) {
        if let Some(n) = self.per_source.get_mut(source) {
            *n -= 1;
            if *n == 0 {
                self.per_source.remove(source);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_age.len()
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        self.pool.lock().unwrap().release(self.id);
    }
}

impl TunnelServer {
    /// A server that listens on a TCP port.
    pub async fn bind(listen: SocketAddr, cfg: ServerConfig) -> Result<Self, Error> {
        let bound = TcpListener::bind(listen)
            .await
            .and_then(|listener| listener.local_addr().map(|addr| (listener, addr)))
            .with_context(|| format!("listening on {listen}"))
            .kind(ErrorKind::Bind)?;
        Ok(TunnelServer {
            listener: Some(bound),
            ..TunnelServer::new(cfg)
        })
    }

    /// A server without a port, for connections that the program brings with
    /// [`ServerHandle::serve`].
    pub fn new(cfg: ServerConfig) -> Self {
        let (feed, fed) = mpsc::channel(FED_QUEUE);
        TunnelServer {
            listener: None,
            fed,
            shared: Arc::new(Shared {
                key: cfg.key,
                asker: Asker::new(cfg.authorize, cfg.questions),
                limits: Limits {
                    conns_per_stream: cfg.limits.conns_per_stream.clamp(1, MAX_CONNS),
                    ..cfg.limits
                },
                events: cfg.events,
                verbose: cfg.verbose,
                next_live: AtomicU64::new(0),
                sessions: Mutex::new(HashMap::new()),
                pending: Arc::default(),
                #[cfg(feature = "iroh")]
                pending_known: Arc::default(),
                budget: Budget::new(cfg.limits.reorder_bytes),
                session_places: Arc::new(Semaphore::new(
                    cfg.limits.sessions.min(Semaphore::MAX_PERMITS),
                )),
                sessions_per_key: Mutex::new(HashMap::new()),
                stop: watch::Sender::new(Stop::No),
                feed,
            }),
        }
    }

    /// Where it listens. `None` for one made with [`TunnelServer::new`].
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.as_ref().map(|(_, addr)| *addr)
    }

    pub fn public_key(&self) -> PublicKey {
        self.shared.key.public_key()
    }

    /// To ask again about keys, or to end their sessions, while the server
    /// runs.
    pub fn handle(&self) -> ServerHandle {
        ServerHandle(Arc::downgrade(&self.shared))
    }

    /// Accepts connections until dropped. Each runs on its own task, so a
    /// slow or hostile peer holds up nobody else, and a failure is reported
    /// and dropped. Dropping the future ends every session.
    pub async fn run(self) -> Result<(), Error> {
        self.run_until(std::future::pending()).await
    }

    /// Like [`TunnelServer::run`], until `stop` completes. Then every session
    /// ends and resets the connections its streams carried, and this waits
    /// (up to 5 seconds) for that to finish.
    pub async fn run_until(mut self, stop: impl Future<Output = ()>) -> Result<(), Error> {
        let _stop = StopOnDrop(self.shared.stop.clone());
        // Every connection task holds a clone; `recv` ends when all are gone.
        let (alive, mut all_gone) = mpsc::channel::<()>(1);
        tokio::pin!(stop);
        loop {
            let accept = async {
                match &self.listener {
                    Some((listener, _)) => listener.accept().await,
                    None => std::future::pending().await,
                }
            };
            let Fed {
                conn,
                from,
                source,
                admitted,
            } = tokio::select! {
                () = &mut stop => break,
                // Never `None`: `self.shared` has a sender.
                Some(fed) = self.fed.recv() => fed,
                accepted = accept => match accepted {
                    Ok((socket, from)) => Fed {
                        conn: Conn::tcp(socket),
                        from: from.into(),
                        source: Source::ip(from.ip()),
                        admitted: None,
                    },
                    Err(e) => {
                        self.shared.events.note(format_args!("accept failed: {e}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let pool = match source {
                #[cfg(feature = "iroh")]
                Source::Known(_) => &self.shared.pending_known,
                _ => &self.shared.pending,
            };
            let (id, evicted) = pool.lock().unwrap().admit(source);
            let slot = PendingSlot {
                pool: pool.clone(),
                id,
                evicted,
            };
            let (shared, alive) = (self.shared.clone(), alive.clone());
            tokio::spawn(async move {
                if let Err(e) = serve(&shared, conn, &from, slot, admitted).await {
                    let error = format!("{e:#}");
                    shared.events.tell(Event::ConnectionFailed { from, error });
                }
                drop(alive);
            });
        }
        self.shared.stop.send_replace(Stop::Soon);
        self.fed.close();
        while self.fed.try_recv().is_ok() {}
        drop(alive);
        let _ = timeout(Duration::from_secs(5), all_gone.recv()).await;
        Ok(())
    }
}

/// Ends everything that is left of the server when dropped.
struct StopOnDrop(watch::Sender<Stop>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.send_replace(Stop::Now);
    }
}

/// What a connection turned out to be once it authenticated.
enum Admitted {
    Control(Box<Entrant>),
    Stream {
        session: Arc<Session>,
        stream: u32,
        conn: u32,
    },
}

/// Who a control connection let in, and its channel.
struct Entrant {
    keys: SessionKeys,
    live: LivePlace,
    permits: Permits,
    /// When the question was asked that `permits` answer.
    asked: Instant,
    cipher: Cipher,
    rx: CtrlRx<()>,
}

/// Runs a connection's handshake within `HANDSHAKE_DEADLINE` of its accept,
/// holding its pending place only until it has authenticated, then serves
/// it.
async fn serve(
    shared: &Arc<Shared>,
    mut stream: Conn,
    from: &Origin,
    slot: PendingSlot,
    tell: Option<Box<dyn FnOnce() + Send>>,
) -> Result<()> {
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let evicted = slot.evicted.clone();
    let mut stop = shared.stop.subscribe();
    let stopped = async { drop(stop.wait_for(|&stop| stop != Stop::No).await) };
    tokio::pin!(stopped);
    let admitted = tokio::select! {
        r = timeout_at(deadline, admit(shared, &mut stream, from)) => {
            r.map_err(|_| anyhow!("no handshake within {HANDSHAKE_DEADLINE:?}"))??
        }
        () = evicted.notified() => bail!("closed to make room for a newer connection"),
        () = &mut stopped => return Ok(()),
    };
    drop(slot);
    if let (Some(_), Some(tell)) = (&admitted, tell) {
        tell();
    }
    match admitted {
        None => Ok(()),
        Some(Admitted::Control(entrant)) => {
            if let Some(socket) = stream.socket() {
                // A small send buffer for control replies, so a client that
                // stops reading fills it within a few hundred messages and
                // the writer's own `CTRL_STALL` timeout fires; without it the
                // kernel would buffer the whole bounded backlog and the writer
                // would never block. Control messages are tiny and read
                // promptly, so this never limits a live client.
                let _ = socket2::SockRef::from(socket).set_send_buffer_size(CTRL_SEND_BUF);
                prepare_control(socket);
            }
            control(shared, stream, from, *entrant).await
        }
        Some(Admitted::Stream {
            session,
            stream: id,
            conn,
        }) => {
            if let Some(socket) = stream.socket() {
                hold_back_unsent(socket);
            }
            tokio::select! {
                attached = session.attach(id, conn, stream) => attached,
                () = stopped => Ok(()),
            }
        }
    }
}

/// The preamble and then, by kind, the Noise handshake and the `Hello`, or
/// the stream challenge and its MAC. Nothing here buffers more than a
/// fixed few bytes for a peer that has not proven itself. `None` for a key
/// that may not come in, which gets no answer.
async fn admit(shared: &Arc<Shared>, stream: &mut Conn, from: &Origin) -> Result<Option<Admitted>> {
    let mut preamble = [0u8; 6];
    stream.read_exact(&mut preamble).await?;
    match ConnKind::from_preamble(&preamble)? {
        ConnKind::TunnelControl => {
            let msg1 = proto::read_noise(stream, NOISE_MSG1_MAX)
                .await
                .context("reading Noise message 1")?;
            let responder = Responder::read(&msg1, &shared.key, PROLOGUE)?;
            let key = responder.peer();
            // Before the question, so a `ServerHandle` reaches a session
            // whose answer is out of date before it is up.
            let live = shared.live(key, from);
            let refused = |why| {
                let from = from.clone();
                shared.events.tell(Event::Refused { from, key, why });
                Ok(None)
            };
            let (permits, asked) = match shared.asker.stranger(&live.live).await {
                Ok(answer) => match answer.permits {
                    Some(permits) => (permits, answer.asked),
                    None => return refused(Refusal::NotAuthorized),
                },
                Err(e) => return refused(Refusal::Unanswered(format!("{e:#}"))),
            };
            let (msg2, keys) = responder.accept()?;
            proto::write_noise(stream, &msg2).await?;
            // Message 1 can be replayed; only the live client can seal
            // `Hello`, which is read unbuffered and at its fixed length.
            let mut rx = CtrlRx::new(&mut *stream, &keys, false);
            let cipher = rx.recv_hello().await?;
            let rx = rx.with_reader(|_| ());
            Ok(Some(Admitted::Control(Box::new(Entrant {
                keys,
                live,
                permits,
                asked,
                cipher,
                rx,
            }))))
        }
        ConnKind::TunnelData => {
            let mut challenge = [0u8; CHALLENGE_LEN];
            getrandom::fill(&mut challenge)
                .map_err(|e| anyhow!("OS random number generator: {e}"))?;
            stream.write_all(&challenge).await?;
            stream.flush().await?;
            let mut hello = [0u8; HELLO_LEN];
            stream.read_exact(&mut hello).await?;
            let (route, id, conn, mac) = proto::decode_hello(&hello);
            let session = shared
                .sessions
                .lock()
                .unwrap()
                .get(&route)
                .cloned()
                .context("stream connection for an unknown session")?;
            ensure!(
                proto::check_hello(&session.keys, &challenge, id, conn, &mac),
                "stream connection hello failed to authenticate"
            );
            Ok(Some(Admitted::Stream {
                session,
                stream: id,
                conn,
            }))
        }
        ConnKind::Control | ConnKind::Data => {
            bail!("a file sender connected, but this port runs `mjolnir tunnel-server`")
        }
    }
}

/// Registers the session, answers `Welcome`, and serves the session until
/// its control connection ends.
async fn control(shared: &Arc<Shared>, conn: Conn, from: &Origin, entrant: Entrant) -> Result<()> {
    let Entrant {
        keys,
        live,
        permits,
        asked,
        cipher,
        rx,
    } = entrant;
    let peer = live.live.key;
    let events = &shared.events;
    let (r, w) = conn.into_halves();
    let mut tx = CtrlTx::new(w, &keys, false);
    let rx = rx.with_reader(|()| BufReader::new(r));
    let place = match cipher.ensure_supported() {
        Ok(()) => shared.place_session(peer).map_err(String::from),
        Err(e) => Err(format!("the server cannot use this cipher: {e}")),
    };
    let place = match place {
        Ok(place) => place,
        Err(why) => {
            let error = TunnelMsg::Error {
                message: why.clone(),
            };
            let mut stop = shared.stop.subscribe();
            let sent = tokio::select! {
                sent = timeout(CTRL_STALL, tx.send(&error)) => sent,
                // The guard `wait_for` returns is not `Send`; drop it here.
                () = async { drop(stop.wait_for(|&stop| stop != Stop::No).await) } => Ok(Ok(())),
            };
            if let Ok(sent) = sent {
                sent?;
            }
            events.tell(Event::Refused {
                from: from.clone(),
                key: peer,
                why: Refusal::Unable(why),
            });
            return Ok(());
        }
    };
    let pace = Arc::new(Pace::new(permits.rate.or(shared.limits.rate)));
    let (ctrl, ctrl_rx) = mpsc::channel(CTRL_QUEUE);
    // Ahead of everything else, and sent by the session's writer, which does
    // not wait forever for a client that reads nothing.
    let welcome = TunnelMsg::Welcome {
        max_conns: shared.limits.conns_per_stream,
    };
    ctrl.try_send(welcome).expect("the queue is empty");
    let route = proto::route(&keys);
    let session = Arc::new(Session {
        _place: place,
        keys,
        cipher,
        peer,
        permits: watch::Sender::new(permits),
        limits: shared.limits,
        events: events.clone(),
        verbose: shared.verbose,
        budget: shared.budget.clone().paced(pace.clone()),
        pace,
        ctrl,
        slots: Mutex::new(Slots::default()),
        closing: watch::Sender::new(false),
        registered: Notify::new(),
        streams: AtomicUsize::new(0),
        conns_in_use: AtomicUsize::new(0),
        waiting: AtomicUsize::new(0),
        #[cfg(unix)]
        terminals: Mutex::new(HashMap::new()),
        next_server_stream: AtomicU32::new(0),
    });
    // Registered before the writer sends `Welcome`, so a stream connection the
    // client opens on seeing it always finds the session.
    shared
        .sessions
        .lock()
        .unwrap()
        .insert(route, session.clone());
    events.tell(Event::SessionUp {
        from: from.clone(),
        key: peer,
    });
    let stop = shared.stop.subscribe();
    let over = session.watch_over(&shared.asker, &live.live, asked);
    let result = session.run(tx, rx, ctrl_rx, stop, over).await;
    shared.sessions.lock().unwrap().remove(&route);
    session.expect_no_more();
    events.tell(Event::SessionEnded {
        from: from.clone(),
        key: peer,
        error: result.err().map(|e| format!("{e:#}")),
    });
    Ok(())
}

struct Session {
    /// Held as long as the session or any of its streams lives.
    _place: SessionPlace,
    keys: SessionKeys,
    cipher: Cipher,
    peer: PublicKey,
    /// What the key may do now. Streams and listeners watch this.
    permits: watch::Sender<Permits>,
    limits: Limits,
    events: Events,
    verbose: bool,
    budget: Budget,
    pace: Arc<Pace>,
    /// Messages for the control writer task. Bounded: senders wait when
    /// the client does not read, so nothing piles up on its behalf.
    ctrl: mpsc::Sender<TunnelMsg>,
    slots: Mutex<Slots>,
    /// Becomes true when the control connection closed cleanly.
    closing: watch::Sender<bool>,
    /// Signalled whenever a stream registers.
    registered: Notify,
    /// Streams starting or running.
    streams: AtomicUsize,
    /// Stream connections those streams asked for.
    conns_in_use: AtomicUsize,
    /// Stream connections waiting in `attach` for their `Open`.
    waiting: AtomicUsize,
    /// Terminals of running shells by stream, for `Resize`. Weak, since a
    /// terminal hangs up only once nothing here holds it.
    #[cfg(unix)]
    terminals: Mutex<HashMap<u32, Weak<Pty>>>,
    next_server_stream: AtomicU32,
}

/// Streams waiting for their connections.
#[derive(Default)]
struct Slots {
    map: HashMap<u32, Slot>,
    /// The highest client stream id opened so far; client ids only grow.
    highest_client: u32,
    /// The client opens no more streams, so nothing may wait for one.
    closed: bool,
}

struct Slot {
    conns: Vec<Option<Conn>>,
    have: usize,
    ready: oneshot::Sender<Vec<Conn>>,
}

/// A stream that was let in, and its connections once they have all come.
type Registered = (StreamGuard, oneshot::Receiver<Vec<Conn>>);

/// Counts a stream and its connections as in use until dropped.
struct StreamGuard {
    session: Arc<Session>,
    stream: u32,
    conns: usize,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.session.streams.fetch_sub(1, Relaxed);
        self.session.conns_in_use.fetch_sub(self.conns, Relaxed);
        // Still there if the stream ended while it waited for connections.
        self.session.slots.lock().unwrap().map.remove(&self.stream);
    }
}

/// Counts a connection as waiting for its `Open` until dropped.
struct Waiting<'a>(&'a Session);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Relaxed);
    }
}

impl Session {
    /// Serves the session until its client is done with it, `stop` says so,
    /// or `over` gives a reason.
    async fn run(
        self: &Arc<Self>,
        mut tx: CtrlTx<impl AsyncWrite + Unpin + Send + 'static>,
        mut rx: CtrlRx<impl AsyncRead + Unpin + Send + 'static>,
        mut ctrl_rx: mpsc::Receiver<TunnelMsg>,
        mut stop: watch::Receiver<Stop>,
        over: impl Future<Output = String>,
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        // The writer stops after sending an `Error`, so the session can
        // wait for it to go out.
        let mut writer = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                let last = matches!(msg, TunnelMsg::Error { .. });
                timeout(CTRL_STALL, tx.send(&msg))
                    .await
                    .map_err(|_| anyhow!("the client stopped reading its control connection"))??;
                if last {
                    break;
                }
            }
            anyhow::Ok(())
        });
        // Reading is not cancellation safe, so it has a task of its own.
        let (in_tx, mut in_rx) = mpsc::channel(16);
        let reader = tokio::spawn(async move {
            loop {
                let msg = rx.recv().await;
                let last = !matches!(msg, Ok(Some(_)));
                if in_tx.send(msg).await.is_err() || last {
                    return;
                }
            }
        });
        let mut listeners = HashSet::new();
        let serving = async {
            loop {
                tokio::select! {
                    msg = in_rx.recv() => {
                        let msg = match msg {
                            Some(Ok(Some(msg))) => msg,
                            // A clean close: no new streams, but the running
                            // ones finish on their own terms, so nothing the
                            // client sent before closing is thrown away.
                            Some(Ok(None)) => {
                                self.closing.send_replace(true);
                                self.expect_no_more();
                                while tasks.join_next().await.is_some() {}
                                break Ok(());
                            }
                            Some(Err(e)) => break Err(e),
                            None => break Err(anyhow!("control reader stopped")),
                        };
                        if let Err(e) = self.handle(msg, &mut tasks, &mut listeners).await {
                            self.say_goodbye(format!("{e:#}"), &mut writer).await;
                            break Err(e);
                        }
                    }
                    done = &mut writer => {
                        break match done {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(e)) => Err(e.context("writing the control connection")),
                            Err(e) => Err(anyhow!("control writer failed: {e}")),
                        };
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        };
        let stopped = async {
            let now = |stop: &Stop| match stop {
                Stop::No => false,
                Stop::Soon => !*self.closing.borrow(),
                Stop::Now => true,
            };
            // The guard `wait_for` returns is not `Send`; drop it here.
            drop(stop.wait_for(now).await)
        };
        // Beside the serving, which may wait for a client that does not
        // read, or for streams that take their time to finish.
        let mut told = None;
        let result = tokio::select! {
            result = serving => result,
            () = stopped => Err(anyhow!("the server is stopping")),
            why = over => {
                told = Some(why.clone());
                Err(anyhow!(why))
            }
        };
        reader.abort();
        // At once, so that the reason is not behind the streams that break.
        let goodbye = async {
            if let Some(why) = told {
                self.say_goodbye(why, &mut writer).await;
            }
        };
        tokio::join!(goodbye, tasks.shutdown());
        writer.abort();
        result
    }

    /// Tells the client why the session ends, if it listens.
    async fn say_goodbye(&self, message: String, writer: &mut JoinHandle<Result<()>>) {
        let error = TunnelMsg::Error { message };
        let _ = timeout(Duration::from_secs(1), self.ctrl.send(error)).await;
        let _ = timeout(Duration::from_secs(1), writer).await;
    }

    /// Asks about the session's key again, when it is time and when a
    /// [`ServerHandle`] says so, and applies what it may do now. Returns
    /// once the session has to end, with the reason, which may be the answer
    /// to somebody else's question about the key. `asked` is when the
    /// answer it started with was asked for.
    async fn watch_over(&self, asker: &Asker, live: &Live, asked: Instant) -> String {
        let ended = async {
            live.end.notified().await;
            "the server ended this session".into()
        };
        let refused = async {
            // The guard `wait_for` returns is not `Send`; drop it here.
            drop(live.refused.subscribe().wait_for(|&refused| refused).await);
            NOT_AUTHORIZED.into()
        };
        let asking = async {
            let mut failing = None;
            let mut next = asker.questions.next(asked);
            loop {
                let due = async {
                    match next {
                        Some(next) => tokio::time::sleep_until(next).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    () = due => {}
                    () = live.recheck.notified() => {}
                }
                match asker.live(live).await {
                    Ok(answer) => {
                        let Some(permits) = answer.permits else {
                            return NOT_AUTHORIZED.into();
                        };
                        self.permit(permits);
                        failing = None;
                        next = asker.questions.next(answer.asked);
                    }
                    Err(e) => {
                        if failing.is_none() {
                            self.events.tell(Event::Unanswered {
                                key: self.peer,
                                error: format!("{e:#}"),
                            });
                        }
                        let since = *failing.get_or_insert_with(Instant::now);
                        next = asker.questions.retry(since);
                        if next.is_none() {
                            return "the server could not tell for too long if this key is still authorized".into();
                        }
                    }
                }
            }
        };
        tokio::select! {
            why = ended => why,
            why = refused => why,
            why = asking => why,
        }
    }

    /// Replaces what the key may do. Streams and listeners that are no
    /// longer covered see it and end.
    fn permit(&self, permits: Permits) {
        self.pace.set(permits.rate.or(self.limits.rate));
        self.permits.send_if_modified(|now| {
            let changed = *now != permits;
            *now = permits;
            changed
        });
    }

    /// Runs `work` as long as the key's permits cover it. `false` if they
    /// stopped to, which drops it.
    async fn while_permitted(
        &self,
        covered: impl Fn(&Permits) -> bool,
        work: impl Future<Output = ()>,
    ) -> bool {
        let mut permits = self.permits.subscribe();
        tokio::select! {
            () = work => true,
            () = async { drop(permits.wait_for(|now| !covered(now)).await) } => false,
        }
    }

    /// Says that a stream was ended by new permits.
    async fn cut_off(&self, stream: u32, what: &str) {
        let why = format!("{what} no longer permitted for this key");
        self.events.forward(format_args!(
            "stream {stream} from {}: {}",
            self.peer,
            shown(&why)
        ));
        let _ = self.close(stream, why).await;
    }

    /// Handles one control message.
    async fn handle(
        self: &Arc<Self>,
        msg: TunnelMsg,
        tasks: &mut JoinSet<()>,
        listeners: &mut HashSet<u32>,
    ) -> Result<()> {
        match msg {
            TunnelMsg::Open {
                stream,
                host,
                port,
                conns,
            } => {
                let target = host_port(host, port)?;
                let permitted = if self.permits.borrow().may_open(&target) {
                    Ok(())
                } else {
                    Err(format!("{target} is not permitted for this key"))
                };
                let Some([(guard, ready)]) = self.admit_streams(stream, [conns], permitted).await?
                else {
                    return Ok(());
                };
                let session = self.clone();
                tasks.spawn(async move {
                    let work =
                        session
                            .clone()
                            .open_stream(guard, stream, target.clone(), conns, ready);
                    let covered = |now: &Permits| now.may_open(&target);
                    if !session.while_permitted(covered, work).await {
                        session.cut_off(stream, &format!("{target} is")).await;
                    }
                });
            }
            TunnelMsg::Shell {
                stream,
                conns,
                user,
                command,
                env,
                tty,
                obscure,
            } => {
                let permitted = if !self.permits.borrow().shell {
                    Err("shells are not permitted for this key".into())
                } else if cfg!(not(unix)) {
                    Err("this server runs on Windows and cannot run shells".into())
                } else {
                    Ok(())
                };
                let request = ShellRequest {
                    user,
                    command,
                    env,
                    tty,
                    obscure: obscure.map(|ms| Duration::from_millis(ms.into())),
                };
                // Without a terminal, stderr is a stream of its own.
                let (output, errors) = if tty.is_some() {
                    let admitted = self.admit_streams(stream, [conns], permitted).await?;
                    let Some([output]) = admitted else {
                        return Ok(());
                    };
                    (output, None)
                } else {
                    let admitted = self.admit_streams(stream, [conns, 1], permitted).await?;
                    let Some([output, errors]) = admitted else {
                        return Ok(());
                    };
                    (output, Some(errors))
                };
                #[cfg(unix)]
                {
                    let session = self.clone();
                    tasks.spawn(async move {
                        let work = session
                            .clone()
                            .run_shell(stream, request, conns, output, errors);
                        if !session.while_permitted(|now| now.shell, work).await {
                            session.cut_off(stream, "shells are").await;
                        }
                    });
                }
                #[cfg(not(unix))]
                {
                    let _ = (request, output, errors);
                    unreachable!("never permitted here");
                }
            }
            // A shell that has just ended is no error: the messages crossed.
            TunnelMsg::Resize { stream, size } => {
                #[cfg(unix)]
                if let Some(pty) = self.terminal(stream) {
                    let _ = pty.resize(size);
                }
                #[cfg(not(unix))]
                let _ = (stream, size);
            }
            TunnelMsg::Listen {
                id,
                host,
                port,
                conns,
            } => {
                let bind = host_port(host, port)?;
                let checked = if listeners.contains(&id) {
                    Err(format!("listener {id} already exists"))
                } else if listeners.len() >= MAX_LISTENERS {
                    Err(format!("at most {MAX_LISTENERS} listeners per session"))
                } else if let Err(why) = self.allows(conns) {
                    Err(why)
                } else if !self.permits.borrow().may_listen(&bind) {
                    Err(format!("listening on {bind} is not permitted for this key"))
                } else {
                    bind_listener(&bind)
                        .await
                        .map_err(|e| format!("listening on {bind}: {e:#}"))
                };
                match checked {
                    Ok(listener) => {
                        let addr = listener.local_addr()?;
                        self.events
                            .forward(format_args!("{} listens on {addr}", self.peer));
                        listeners.insert(id);
                        self.send(TunnelMsg::Listening {
                            id,
                            addr: addr.to_string(),
                        })
                        .await?;
                        let session = self.clone();
                        tasks.spawn(async move {
                            let work = session.clone().listen(id, listener, conns);
                            let covered = |now: &Permits| now.may_listen(&bind);
                            if !session.while_permitted(covered, work).await {
                                let message = format!(
                                    "listening on {bind} is no longer permitted for this key"
                                );
                                let _ = session.listener_failed(id, message).await;
                            }
                        });
                    }
                    Err(message) => {
                        self.listener_failed(id, message).await?;
                    }
                }
            }
            TunnelMsg::Close { stream, message } => {
                if self.verbose {
                    self.events.forward(format_args!(
                        "stream {stream}: the client gave up: {}",
                        shown(&message)
                    ));
                }
                // Dropping the slot tells the stream's task to stop.
                self.slots.lock().unwrap().map.remove(&stream);
            }
            TunnelMsg::Error { message } => {
                bail!("the client reported an error: {}", shown(&message))
            }
            other => bail!("protocol error: unexpected {}", brief(&other)),
        }
        Ok(())
    }

    /// Queues a control message, waiting up to `CTRL_STALL` for room. A
    /// queue that stays full that long means the client is not reading its
    /// replies, so the whole backlog cannot drain however large the socket
    /// buffers are; that ends the session. A session already gone drops the
    /// message.
    async fn send(&self, msg: TunnelMsg) -> Result<()> {
        match self.ctrl.send_timeout(msg, CTRL_STALL).await {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendTimeoutError::Closed(_)) => Ok(()),
            Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                bail!("the client stopped reading its control connection")
            }
        }
    }

    /// Whether one stream may use `conns` connections.
    fn allows(&self, conns: u32) -> Result<(), String> {
        let most = self.limits.conns_per_stream;
        if (1..=most).contains(&conns) {
            return Ok(());
        }
        Err(format!(
            "asks for {conns} connections; the server allows 1 to {most}"
        ))
    }

    /// Whether streams of `conns` connections each fit the session's limits.
    /// Checked, not reserved: `register` under the slots lock counts them.
    fn may_start(&self, conns: &[u32]) -> Result<(), String> {
        conns.iter().try_for_each(|&n| self.allows(n))?;
        if self.streams.load(Relaxed) + conns.len() > self.limits.streams {
            return Err(format!(
                "at most {} streams per session",
                self.limits.streams
            ));
        }
        let asked: u32 = conns.iter().sum();
        if self.conns_in_use.load(Relaxed) + asked as usize > self.limits.stream_conns {
            return Err(format!(
                "at most {} stream connections per session, over all its streams",
                self.limits.stream_conns
            ));
        }
        Ok(())
    }

    async fn listener_failed(&self, id: u32, message: String) -> Result<()> {
        self.events.forward(format_args!(
            "listener from {}: {}",
            self.peer,
            shown(&message)
        ));
        self.send(TunnelMsg::ListenFailed { id, message }).await
    }

    async fn close(&self, stream: u32, message: String) -> Result<()> {
        self.send(TunnelMsg::Close { stream, message }).await
    }

    /// Registers the client's streams `first`, `first + 1`, ... with the
    /// given connections each, if they are `permitted` and fit the limits.
    /// Otherwise logs why, tells the client, and gives `None`.
    async fn admit_streams<const N: usize>(
        self: &Arc<Self>,
        first: u32,
        conns: [u32; N],
        permitted: Result<(), String>,
    ) -> Result<Option<[Registered; N]>> {
        let allowed = self.may_start(&conns).and(permitted);
        // Raising the watermark and making the slots happen under one
        // lock, or a connection could see the one without the other.
        let registered = {
            let mut slots = self.slots.lock().unwrap();
            let last = first.saturating_add(N as u32 - 1);
            ensure!(
                last & SERVER_STREAM == 0 && first > slots.highest_client,
                "protocol error: stream {first} is out of order"
            );
            slots.highest_client = last;
            allowed.map(|()| {
                let mut stream = first;
                conns.map(|conns| {
                    let registered = self.register(&mut slots, stream, conns);
                    stream += 1;
                    registered
                })
            })
        };
        // Connections that arrived first learn either way: a slot to join,
        // or a watermark past their stream.
        self.registered.notify_waiters();
        match registered {
            Ok(registered) => Ok(Some(registered)),
            Err(why) => {
                self.events.forward(format_args!(
                    "stream {first} from {}: {}",
                    self.peer,
                    shown(&why)
                ));
                self.close(first, why).await?;
                Ok(None)
            }
        }
    }

    /// Makes a slot for `stream`'s connections. The caller then wakes any
    /// connections that arrived before the slot, with `registered`.
    fn register(self: &Arc<Self>, slots: &mut Slots, stream: u32, conns: u32) -> Registered {
        self.streams.fetch_add(1, Relaxed);
        self.conns_in_use.fetch_add(conns as usize, Relaxed);
        let (ready, rx) = oneshot::channel();
        slots.map.insert(
            stream,
            Slot {
                conns: (0..conns).map(|_| None).collect(),
                have: 0,
                ready,
            },
        );
        (
            StreamGuard {
                session: self.clone(),
                stream,
                conns: conns as usize,
            },
            rx,
        )
    }

    /// Closes the connections that came before their stream's `Open`, which
    /// would otherwise hold the session's place until they give up.
    fn expect_no_more(&self) {
        self.slots.lock().unwrap().closed = true;
        self.registered.notify_waiters();
    }

    /// Adds a connection to its stream's slot; the last one completes the
    /// slot. A connection may beat its stream's `Open` here, so an unknown
    /// client stream id above the highest seen waits for it, within the
    /// session's connection limit.
    async fn attach(&self, stream: u32, conn: u32, socket: Conn) -> Result<()> {
        let deadline = Instant::now() + GATHER_WAIT;
        let mut socket = Some(socket);
        let _waiting = Waiting(self);
        ensure!(
            self.waiting.fetch_add(1, Relaxed) < self.limits.stream_conns,
            "stream {stream}: too many connections are waiting for their Open"
        );
        loop {
            let registered = self.registered.notified();
            tokio::pin!(registered);
            registered.as_mut().enable();
            {
                let mut slots = self.slots.lock().unwrap();
                if let Some(slot) = slots.map.get_mut(&stream) {
                    let i = conn as usize;
                    ensure!(
                        i < slot.conns.len() && slot.conns[i].is_none(),
                        "stream {stream} got an unexpected connection {conn}"
                    );
                    slot.conns[i] = socket.take();
                    slot.have += 1;
                    if slot.have == slot.conns.len() {
                        let slot = slots.map.remove(&stream).unwrap();
                        let conns = slot.conns.into_iter().map(Option::unwrap).collect();
                        // A stream that gave up drops the connections.
                        let _ = slot.ready.send(conns);
                    }
                    return Ok(());
                }
                ensure!(
                    !slots.closed && stream & SERVER_STREAM == 0 && stream > slots.highest_client,
                    "stream {stream} is closed or unknown"
                );
            }
            timeout_at(deadline, registered)
                .await
                .map_err(|_| anyhow!("stream {stream} was never opened"))?;
        }
    }

    /// Waits for all of a stream's connections. `None`, once everyone has
    /// been told, if they do not come.
    async fn gather(
        &self,
        stream: u32,
        ready: oneshot::Receiver<Vec<Conn>>,
        conns: u32,
        what: &str,
    ) -> Option<Vec<Conn>> {
        match timeout(GATHER_WAIT, ready).await {
            Ok(Ok(conns)) => Some(conns),
            // The client sent `Close`, or the session ended.
            Ok(Err(_)) => None,
            Err(_) => {
                self.slots.lock().unwrap().map.remove(&stream);
                let why = format!("its {} did not arrive", connections(conns));
                self.events
                    .forward(format_args!("stream {stream} ({what}): {why}"));
                let _ = self.close(stream, why).await;
                None
            }
        }
    }

    /// Waits for a stream's connections, admits them, and pumps. `guard`
    /// resets `local` on any way out but a clean end, so an application
    /// whose stream never started sees a failure, not an empty reply.
    async fn start(
        &self,
        stream: u32,
        local: TcpStream,
        guard: ResetGuard,
        ready: oneshot::Receiver<Vec<Conn>>,
        conns: u32,
        what: &str,
    ) {
        let Some(sockets) = self.gather(stream, ready, conns, what).await else {
            return;
        };
        let sockets = match admit_all(sockets).await {
            Ok(sockets) => sockets,
            Err(e) => {
                self.events
                    .forward(format_args!("stream {stream} ({what}): {e}"));
                return;
            }
        };
        if self.verbose {
            self.events.forward(format_args!(
                "stream {stream} ({what}) open, {}",
                connections(conns)
            ));
        }
        let crypto = StreamCrypto::new(&self.keys, self.cipher, stream, conns, false);
        match pump_tcp(local, guard, sockets, crypto, self.budget.clone()).await {
            Ok(t) if self.verbose => self.events.forward(format_args!(
                "stream {stream} ({what}) closed, {} to the client, {} from it",
                human(t.sent),
                human(t.received)
            )),
            Ok(_) => {}
            Err(e) => self
                .events
                .forward(format_args!("stream {stream} ({what}) aborted: {e:#}")),
        }
    }

    /// A shell: once its connections are here, starts the program and
    /// carries its streams until they end and it has exited. Any other way
    /// out drops the program, which hangs up on it.
    #[cfg(unix)]
    async fn run_shell(
        self: Arc<Self>,
        stream: u32,
        request: ShellRequest,
        conns: u32,
        (_guard, ready): Registered,
        errors: Option<Registered>,
    ) {
        let what = format!("shell for {}", self.peer);
        let Some(sockets) = self.gather(stream, ready, conns, &what).await else {
            return;
        };
        // Its guard counts the stderr stream until the shell is over.
        let mut _errors_guard = None;
        let mut error_sockets = Vec::new();
        if let Some((guard, ready)) = errors {
            _errors_guard = Some(guard);
            match self.gather(stream + 1, ready, 1, &what).await {
                Some(sockets) => error_sockets = sockets,
                None => return,
            }
        }
        let cover = request.obscure.filter(|_| request.tty.is_some());
        // The user database may be slow, and so may a fork.
        let started = tokio::task::spawn_blocking(move || host::spawn(&request)).await;
        let program = match started.map_err(anyhow::Error::from).flatten() {
            Ok(program) => program,
            Err(e) => {
                let why = format!("{e:#}");
                self.events
                    .forward(format_args!("stream {stream} ({what}): {why}"));
                let _ = self.close(stream, why).await;
                return;
            }
        };
        let Program {
            mut process,
            input,
            output,
            errors,
            pty,
        } = program;
        // `pty` stays here to the end: a program may let go of its terminal
        // before it exits, and losing the last of this side hangs up on it.
        let _terminal = pty
            .as_ref()
            .map(|pty| Terminal::register(&self, stream, pty));
        self.events
            .forward(format_args!("stream {stream} ({what}) started"));
        let crypto =
            |stream, conns| StreamCrypto::new(&self.keys, self.cipher, stream, conns, false);
        let main = async {
            let sockets = admit_all(sockets).await?;
            let budget = self.budget.clone();
            let (crypto, cover) = (crypto(stream, conns), cover.map(Cover::Echoed));
            pump_covered(output, input, sockets, crypto, budget, cover).await
        };
        let errors = async {
            let Some(errors) = errors else {
                return Ok(());
            };
            let sockets = admit_all(error_sockets).await?;
            let (sink, crypto) = (tokio::io::sink(), crypto(stream + 1, 1));
            let budget = self.budget.clone();
            pump(errors, sink, sockets, crypto, budget).await.map(drop)
        };
        let exited = AtomicBool::new(false);
        let status = async {
            let status = process.wait().await?;
            exited.store(true, Relaxed);
            self.send(TunnelMsg::Exited { stream, status }).await?;
            Ok(status)
        };
        // The streams alone do not show that the client has gone: one whose
        // input ended earlier looks the same, and so does one whose input
        // the program does not read.
        let mut closing = self.closing.subscribe();
        let gone = async {
            let _ = closing.wait_for(|&closing| closing).await;
            if exited.load(Relaxed) {
                // It may have left with all it wanted.
                tokio::time::sleep(LAST_BYTES).await;
            }
            Err(anyhow!("the client has gone"))
        };
        let ended = tokio::select! {
            ended = async { tokio::try_join!(main, errors, status) } => ended,
            gone = gone => gone,
        };
        match ended {
            Ok((t, (), status)) => self.events.forward(format_args!(
                "stream {stream} ({what}) exited with {status}, {} to the client, {} from it",
                human(t.sent),
                human(t.received)
            )),
            Err(e) => self
                .events
                .forward(format_args!("stream {stream} ({what}) aborted: {e:#}")),
        }
    }

    #[cfg(unix)]
    fn terminal(&self, stream: u32) -> Option<Arc<Pty>> {
        self.terminals.lock().unwrap().get(&stream)?.upgrade()
    }

    /// A `-L` stream: connect to the target while the connections arrive.
    async fn open_stream(
        self: Arc<Self>,
        _guard: StreamGuard,
        stream: u32,
        target: HostPort,
        conns: u32,
        ready: oneshot::Receiver<Vec<Conn>>,
    ) {
        let what = format!("{} -> {target}", self.peer);
        let local = match connect_target(&target).await {
            Ok(s) => s,
            Err(e) => {
                self.slots.lock().unwrap().map.remove(&stream);
                let why = format!("{e:#}");
                self.events
                    .forward(format_args!("stream {stream} ({what}): {why}"));
                let _ = self.close(stream, why).await;
                return;
            }
        };
        let guard = ResetGuard::new(&local);
        self.start(stream, local, guard, ready, conns, &what).await;
    }

    /// A `-R` listener: every accepted connection becomes a server stream.
    /// When the session closes cleanly the listener goes away and its
    /// streams drain.
    async fn listen(self: Arc<Self>, id: u32, listener: TcpListener, conns: u32) {
        let mut streams = JoinSet::new();
        let mut closing = self.closing.subscribe();
        loop {
            tokio::select! {
                () = async { drop(closing.wait_for(|&closing| closing).await) } => {
                    drop(listener);
                    while streams.join_next().await.is_some() {}
                    return;
                }
                accepted = listener.accept() => {
                    let (socket, from) = match accepted {
                        Ok(a) => a,
                        Err(e) => {
                            self.events.forward(format_args!("listener {id}: accept failed: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    // Armed first, so a refused connection is reset too.
                    let guard = ResetGuard::new(&socket);
                    if let Err(why) = self.may_start(&[conns]) {
                        self.events.forward(format_args!("listener {id}: dropping {from}: {why}"));
                        continue;
                    }
                    prepare(&socket);
                    let Some(stream) = next_server_stream(&self.next_server_stream) else {
                        self.events.forward(format_args!("listener {id}: dropping {from}: this session has used every stream id; reconnect to start a new session"));
                        continue;
                    };
                    // Server streams are made before the client hears of
                    // them, so no connection ever waits for one.
                    let (counted, ready) = self.register(&mut self.slots.lock().unwrap(), stream, conns);
                    let _ = self
                        .send(TunnelMsg::Incoming {
                            listener: id,
                            stream,
                            from: from.to_string(),
                        })
                        .await;
                    let session = self.clone();
                    let what = format!("{from} -> {}", self.peer);
                    streams.spawn(async move {
                        let _counted = counted;
                        session.start(stream, socket, guard, ready, conns, &what).await;
                    });
                }
                Some(_) = streams.join_next(), if !streams.is_empty() => {}
            }
        }
    }
}

/// Tells a stream's connections that the stream has started.
async fn admit_all(mut conns: Vec<Conn>) -> Result<Vec<Conn>> {
    for conn in &mut conns {
        async { conn.write_u8(ADMITTED).await.and(conn.flush().await) }
            .await
            .context("admitting a stream connection")?;
    }
    Ok(conns)
}

/// A running shell's terminal in its session's list, until dropped.
#[cfg(unix)]
struct Terminal<'a> {
    session: &'a Session,
    stream: u32,
}

#[cfg(unix)]
impl<'a> Terminal<'a> {
    fn register(session: &'a Session, stream: u32, pty: &Arc<Pty>) -> Self {
        let mut terminals = session.terminals.lock().unwrap();
        terminals.insert(stream, Arc::downgrade(pty));
        Terminal { session, stream }
    }
}

#[cfg(unix)]
impl Drop for Terminal<'_> {
    fn drop(&mut self) {
        self.session.terminals.lock().unwrap().remove(&self.stream);
    }
}

/// Limits how much of a stream the kernel takes before it can send it. By
/// default it takes megabytes, and on a slow link all of them would still
/// show after Ctrl-C. That goes for every stream, since any of them may
/// carry a terminal to a client that uses this server as a jump host. What
/// is sent and unacknowledged is not limited, so throughput is not either.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn hold_back_unsent(socket: &TcpStream) {
    const UNSENT: u32 = 128 << 10;
    // Without it, only Ctrl-C is slower.
    let _ = socket2::SockRef::from(socket).set_tcp_notsent_lowat(UNSENT);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn hold_back_unsent(_: &TcpStream) {}

/// Binds a `-R` listener on `bind`, trying each address it resolves to.
/// The socket is exclusive on Windows: without `SO_EXCLUSIVEADDRUSE`,
/// binding `127.0.0.1:P` succeeds there while another service listens on
/// `0.0.0.0:P`, and loopback connections meant for that service go to
/// the tunnel instead. Linux refuses such a bind on its own; the option
/// makes Windows do the same.
async fn bind_listener(bind: &HostPort) -> Result<TcpListener> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bind.host.as_str(), bind.port))
        .await
        .with_context(|| format!("resolving {bind}"))?
        .collect();
    ensure!(!addrs.is_empty(), "{bind} resolved to no addresses");
    let mut last = None;
    for addr in addrs {
        match bind_exclusive(addr) {
            Ok(listener) => return Ok(listener),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one address was tried").into())
}

fn bind_exclusive(addr: SocketAddr) -> std::io::Result<TcpListener> {
    // Windows lets a specific address be bound over another socket's
    // wildcard bind of the same port, whatever options the new socket
    // sets. What it does refuse is an exclusive bind of the wildcard while
    // any socket holds the port, so that is tried first, as a probe.
    #[cfg(windows)]
    if !addr.ip().is_unspecified() {
        let wildcard = SocketAddr::new(
            match addr {
                SocketAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
            },
            addr.port(),
        );
        exclusive_socket(wildcard)?.bind(&wildcard.into())?;
    }
    let socket = exclusive_socket(addr)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// A socket for `addr` that no later bind may share: `SO_EXCLUSIVEADDRUSE`
/// on Windows. Elsewhere `SO_REUSEADDR` only lets the port be taken again
/// right after a session ends, while its last connections are in
/// TIME_WAIT; a listening socket still cannot be shadowed.
fn exclusive_socket(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt,
        };
        let on: i32 = 1;
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&on as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    Ok(socket)
}

/// The next `-R` stream id: the top bit set, then a counter. Once the
/// counter runs out the session must end, since an id used again would
/// reuse its keys and nonces.
fn next_server_stream(counter: &AtomicU32) -> Option<u32> {
    counter
        .fetch_update(Relaxed, Relaxed, |n| (n < SERVER_STREAM).then_some(n + 1))
        .ok()
        .map(|n| SERVER_STREAM | n)
}

/// A host and port from the client, with the host held to the DNS limit;
/// over it is a protocol error rather than something to echo back.
fn host_port(host: String, port: u16) -> Result<HostPort> {
    ensure!(
        host.len() <= MAX_HOST_LEN,
        "protocol error: a host name of {} bytes is over the {MAX_HOST_LEN}-byte limit",
        host.len()
    );
    Ok(HostPort { host, port })
}

/// Peer-supplied text as it may be logged: escaped and cut short.
fn shown(text: &str) -> String {
    escape(&truncate(text, 300)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    /// Another service listens on every interface; a -R listener asking
    /// for the same port on loopback must be refused, or it would take
    /// that service's loopback traffic. Linux refuses this on its own;
    /// Windows needs the exclusive option. macOS allows the bind with
    /// SO_REUSEADDR, so the check is not made there.
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn a_reverse_listener_cannot_shadow_a_wildcard_listener() {
        let wild = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = wild.local_addr().unwrap().port();
        let specific = HostPort {
            host: "127.0.0.1".into(),
            port,
        };
        let err = match bind_listener(&specific).await {
            Ok(_) => panic!("bound 127.0.0.1:{port} over a listener on 0.0.0.0:{port}"),
            Err(e) => e,
        };
        assert!(!format!("{err:#}").contains("resolving"), "{err:#}");
        drop(wild);
        bind_listener(&specific)
            .await
            .expect("the port is free once the other listener is gone");
        // The other way round as well: a wildcard request over a service
        // on loopback.
        let loopback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = loopback.local_addr().unwrap().port();
        let wildcard = HostPort {
            host: "0.0.0.0".into(),
            port,
        };
        assert!(
            bind_listener(&wildcard).await.is_err(),
            "bound 0.0.0.0:{port} over a listener on 127.0.0.1:{port}"
        );
    }

    #[test]
    fn server_stream_ids_stop_before_they_could_repeat() {
        let counter = AtomicU32::new(SERVER_STREAM - 2);
        assert_eq!(next_server_stream(&counter), Some(u32::MAX - 1));
        assert_eq!(next_server_stream(&counter), Some(u32::MAX));
        assert_eq!(next_server_stream(&counter), None);
        assert_eq!(next_server_stream(&counter), None);
        let fresh = AtomicU32::new(0);
        assert_eq!(next_server_stream(&fresh), Some(SERVER_STREAM));
        assert_eq!(next_server_stream(&fresh), Some(SERVER_STREAM | 1));
    }

    fn told(evicted: &Notify) -> bool {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            timeout(Duration::from_millis(100), evicted.notified())
                .await
                .is_ok()
        })
    }

    #[test]
    fn a_full_pool_evicts_the_oldest_of_the_heaviest_address() {
        let ip = |n: u8| Source::Ip([10, 0, 0, n].into());
        let mut pool = Pending::default();
        // One address floods; two others each hold one older connection.
        let (victim_id, victim) = pool.admit(ip(1));
        let (_, bystander) = pool.admit(ip(2));
        let mut flood = Vec::new();
        for _ in 2..MAX_PENDING {
            flood.push(pool.admit(ip(9)));
        }
        assert_eq!(pool.len(), MAX_PENDING);
        // Full: a newcomer from a third address evicts the flooder's oldest,
        // not the oldest connection overall.
        let (_, newcomer) = pool.admit(ip(3));
        assert_eq!(pool.len(), MAX_PENDING);
        assert!(told(&flood[0].1), "the flooder's oldest goes first");
        assert!(!told(&victim) && !told(&bystander) && !told(&newcomer));
        // The flooder's own newcomer evicts the flooder again.
        pool.admit(ip(9));
        assert!(told(&flood[1].1));
        // Releasing an evicted slot is a no-op; releasing a live one frees it.
        pool.release(flood[0].0);
        assert_eq!(pool.len(), MAX_PENDING);
        pool.release(victim_id);
        assert_eq!(pool.len(), MAX_PENDING - 1);
        assert!(!pool.per_source.contains_key(&ip(1)));
    }

    #[test]
    fn a_full_pool_of_equals_evicts_the_oldest() {
        let ip = |n: u16| Source::Ip([10, 0, (n >> 8) as u8, n as u8].into());
        let mut pool = Pending::default();
        let slots: Vec<_> = (0..MAX_PENDING as u16).map(|n| pool.admit(ip(n))).collect();
        pool.admit(ip(999));
        assert!(told(&slots[0].1));
        assert!(!told(&slots[1].1));
    }
}
