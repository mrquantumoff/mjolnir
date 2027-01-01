//! The tunnel client: holds the session, listens for `-L` forwards, asks
//! the server to listen for `-R` ones, and opens every stream's
//! connections.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use super::conn::{Conn, Dialer, Erased};
use super::cover::Cover;
use super::error::{Error, ErrorKind, Kind};
use super::events::{Event, Events};
use super::proto::{self, ADMITTED, CHALLENGE_LEN, CtrlRx, CtrlTx, PROLOGUE, TunnelMsg, brief};
use super::pump::{
    BUFFER_BUDGET, Budget, ResetGuard, StreamCrypto, Traffic, pump, pump_covered, pump_tcp,
};
use super::shell::{
    Exited, InputUntilExit, MAX_COMMAND_LEN, ShellRequest, TTY_BUFFER, TYPED_AHEAD, WindowSize,
    read_ahead,
};
use super::spec::{ForwardSpec, HostPort};
use super::{
    CONNECT_TIMEOUT, GATHER_WAIT, HANDSHAKE_DEADLINE, MAX_CONNS, SERVER_STREAM, connect_any,
    connect_target, connections, human, prepare_control,
};
use crate::crypto::{Cipher, Initiator, NOISE_MSG_MAX, REJECTED, SessionKeys};
use crate::keys::{PrivateKey, PublicKey};
use crate::printable::escape;
use crate::wire::ConnKind;

/// What a [`TunnelClient`] connects to, and what it forwards. Made with
/// [`ClientConfig::new`], and then changed field by field.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// `HOST:PORT` of the tunnel server. With a [`Dialer`] of its own and no
    /// jump hosts, whatever that takes for an address.
    pub addr: String,
    /// How the first server on the way is connected to.
    pub dialer: Dialer,
    pub key: PrivateKey,
    /// The server's pinned public key.
    pub peer: PublicKey,
    /// Tunnel servers to go through, first one first; empty connects to
    /// `addr` directly. Each must let `key` open the address after it.
    pub jumps: Vec<Jump>,
    pub cipher: Cipher,
    /// Connections per stream: 1 forwards like ssh, more stripe each stream.
    pub conns: u32,
    /// `-L`: listen here, connect from the server.
    pub local: Vec<ForwardSpec>,
    /// `-R`: listen on the server, connect from here.
    pub remote: Vec<ForwardSpec>,
    /// Where to say what happens.
    pub events: Events,
    /// Say it of every stream, not only of failures.
    pub verbose: bool,
}

impl ClientConfig {
    /// A client without forwards that says nothing. `addr` is the server's
    /// `HOST:PORT`, and `peer` its pinned public key.
    ///
    /// Publishes a local port on a server that only some may reach, through
    /// another one both sides can connect to:
    ///
    /// ```no_run
    /// use mjolnir::tunnel::{Backoff, ClientConfig, Event, Events, Jump, TunnelClient};
    /// use mjolnir::{PrivateKey, PublicKey};
    ///
    /// # async fn example(
    /// #     key: PrivateKey, relay: PublicKey, server: PublicKey,
    /// #     stop: impl Future<Output = ()>,
    /// # ) -> anyhow::Result<()> {
    /// // The one who publishes: port 20000 of the relay leads to port 4000 here.
    /// let mut config = ClientConfig::new("relay.example:7780", key.clone(), relay);
    /// config.remote = vec!["127.0.0.1:20000:127.0.0.1:4000".parse()?];
    /// config.events = Events::new(|event| match event {
    ///     Event::Disconnected { retry_in, .. } => println!("again in {retry_in:?}"),
    ///     Event::Reconnected { .. } => println!("back"),
    ///     _ => {}
    /// });
    /// let client = TunnelClient::connect(config).await?;
    /// client.run_reconnecting(Backoff::default(), stop).await;
    ///
    /// // The one who connects: the mjolnir server on that port is the other
    /// // end of the session, and the relay cannot read it.
    /// let mut config = ClientConfig::new("127.0.0.1:20000", key, server);
    /// config.jumps = vec![Jump {
    ///     addr: "relay.example:7780".parse()?,
    ///     peer: relay,
    /// }];
    /// config.local = vec!["127.0.0.1:0:127.0.0.1:25565".parse()?];
    /// let client = TunnelClient::connect(config).await?;
    /// println!("connect to {}", client.local_addrs()[0]);
    /// client.run().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(addr: impl Into<String>, key: PrivateKey, peer: PublicKey) -> Self {
        ClientConfig {
            addr: addr.into(),
            dialer: Dialer::tcp(),
            key,
            peer,
            jumps: Vec::new(),
            cipher: Cipher::default(),
            conns: 1,
            local: Vec::new(),
            remote: Vec::new(),
            events: Events::default(),
            verbose: false,
        }
    }
}

/// A tunnel server on the way to another one. It carries that session's
/// connections as streams of its own, already sealed end to end, so it
/// sees neither the traffic nor a way to pose as the server behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jump {
    pub addr: HostPort,
    /// Its pinned public key.
    pub peer: PublicKey,
}

/// `PUBLIC_KEY@HOST:PORT`.
impl FromStr for Jump {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let (peer, addr) = s
            .split_once('@')
            .with_context(|| format!("{s:?} is not PUBLIC_KEY@HOST:PORT"))?;
        Ok(Jump {
            addr: addr.parse()?,
            peer: peer.parse()?,
        })
    }
}

/// How long a stream connection waits for the server to admit it: the
/// server first connects to the target and gathers the stream's other
/// connections.
const ADMIT_WAIT: std::time::Duration = CONNECT_TIMEOUT.saturating_add(GATHER_WAIT);
/// `-L` streams starting or running at once. A `-L` listener accepts only
/// while one of these is free, so a flood of connections waits in the
/// kernel's backlog instead of each getting tasks and sockets here.
const MAX_LOCAL_STREAMS: usize = 256;
/// Control messages queued for the server at once.
const CTRL_QUEUE: usize = 64;

/// An established session with its forwards set up. [`TunnelClient::run`]
/// serves them until the session ends.
pub struct TunnelClient {
    session: Session,
    local: LocalForwards,
    cfg: ClientConfig,
}

/// How long [`TunnelClient::run_reconnecting`] waits before each attempt.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    /// The first wait. Each failed attempt doubles it.
    pub initial: Duration,
    /// The longest wait.
    pub max: Duration,
    /// A session that stays up this long starts the waits over.
    pub stable: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            stable: Duration::from_secs(60),
        }
    }
}

/// The waits of one reconnecting client, in order.
struct Waits {
    backoff: Backoff,
    next: Duration,
}

impl Waits {
    fn new(backoff: Backoff) -> Self {
        Waits {
            backoff,
            next: backoff.initial,
        }
    }

    /// The wait after a session that was up for `lasted`.
    fn after_session(&mut self, lasted: Duration) -> Duration {
        if lasted >= self.backoff.stable {
            self.next = self.backoff.initial;
        }
        self.take()
    }

    /// The wait after a failed attempt.
    fn take(&mut self) -> Duration {
        let wait = self.next;
        self.next = wait.saturating_mul(2).min(self.backoff.max);
        wait
    }
}

/// One authenticated session, with every `-R` listener set up on the
/// server.
struct Session {
    shared: Arc<Shared>,
    rx: CtrlRx<BufReader<Box<dyn AsyncRead + Unpin + Send>>>,
    writer: Task<Result<()>>,
    /// `-R` targets by listener id.
    remote: HashMap<u32, HostPort>,
    remote_addrs: Vec<String>,
    /// Control messages that arrived during setup, handled first by `run`.
    early: Vec<TunnelMsg>,
}

/// A task that ends when this is dropped, rather than going on alone.
struct Task<T>(JoinHandle<T>);

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An accepted `-L` connection, its target, and the stream permit it holds.
type Accepted = (TcpStream, SocketAddr, HostPort, OwnedSemaphorePermit);

/// The `-L` listeners, each accepting on a task of its own into one queue
/// that the session takes connections from.
struct LocalForwards {
    addrs: Vec<SocketAddr>,
    accepted: mpsc::Receiver<Accepted>,
    acceptors: JoinSet<()>,
}

/// How this client reaches the server, for the control connection and every
/// stream connection alike.
enum Route {
    Tcp(Vec<SocketAddr>),
    Custom(Arc<dyn Erased>, String),
    Via(Hop),
}

/// A session with a jump host, which ends when this is dropped.
struct Hop {
    shared: Arc<Shared>,
    /// The next server, as the jump host reaches it.
    target: HostPort,
    _alive: oneshot::Sender<()>,
}

/// Bytes of a connection through a jump host held in this process between
/// its two layers.
const HOP_PIPE: usize = 256 << 10;

struct Shared {
    route: Route,
    keys: SessionKeys,
    /// What the session's stream connections call it.
    name: [u8; 16],
    cipher: Cipher,
    conns: u32,
    events: Events,
    verbose: bool,
    /// Out-of-order stream bytes held across every stream.
    budget: Budget,
    /// The last stream id used. Held while an `Open` is queued, so `Open`s
    /// go out in id order, which the server checks.
    next_stream: Mutex<u32>,
    /// Bounded: a stream waits for room rather than piling requests up.
    ctrl: mpsc::Sender<TunnelMsg>,
    /// Who to tell what the server says of a stream: shells whose programs
    /// have not exited yet, and `-L` streams still being opened.
    waiting: std::sync::Mutex<HashMap<u32, oneshot::Sender<Outcome>>>,
}

/// A shell's exit status, or why the server closed the stream.
type Outcome = Result<i32, String>;

/// How long the server's reason for refusing a stream may take to arrive
/// after its connections were closed.
const REASON_WAIT: Duration = Duration::from_secs(2);
/// How long to wait, after a stream broke, for the server to say that the
/// whole session is over.
const ENDED_WAIT: Duration = Duration::from_millis(500);

impl TunnelClient {
    /// Connects, authenticates, asks the server for every `-R` listener,
    /// and binds every `-L` listener. Fails if any forward cannot be set up.
    pub async fn connect(cfg: ClientConfig) -> Result<Self, Error> {
        if !(1..=MAX_CONNS).contains(&cfg.conns) {
            let why = anyhow!("connections must be between 1 and {MAX_CONNS}");
            return Err(Error::new(ErrorKind::Config, why));
        }
        cfg.cipher.ensure_supported().kind(ErrorKind::Config)?;
        let session = Session::establish(&cfg).await?;
        let local = LocalForwards::bind(&cfg.local, &cfg.events, cfg.verbose).await?;
        Ok(TunnelClient {
            session,
            local,
            cfg,
        })
    }

    /// Where each `-L` forward listens, in the order given.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.local.addrs.clone()
    }

    /// Where the server listens for each `-R` forward, in the order given.
    pub fn remote_addrs(&self) -> &[String] {
        &self.session.remote_addrs
    }

    /// Serves the forwards until the session ends, which is always an
    /// error from this side's point of view.
    pub async fn run(self) -> Result<(), Error> {
        self.run_with(std::future::pending()).await
    }

    /// Like [`TunnelClient::run`], but returns `Ok` once `stop` completes,
    /// after resetting the connections its streams carried.
    pub async fn run_until(self, stop: impl Future<Output = ()>) -> Result<(), Error> {
        self.run_with(async {
            stop.await;
            Ok(())
        })
        .await
    }

    /// Like [`TunnelClient::run_until`], but when the session ends, waits
    /// as `backoff` says and sets up a new one, until `stop` completes.
    /// Every `-R` listener is asked for again on each new session. The `-L`
    /// listeners stay bound throughout, and reset what they accept while
    /// no session is up.
    pub async fn run_reconnecting(self, backoff: Backoff, stop: impl Future<Output = ()>) {
        let TunnelClient {
            mut session,
            mut local,
            cfg,
        } = self;
        tokio::pin!(stop);
        let mut waits = Waits::new(backoff);
        'serving: loop {
            let up = Instant::now();
            let ended = session
                .run_with(&mut local.accepted, async {
                    stop.as_mut().await;
                    Ok(())
                })
                .await;
            let Err(e) = ended else { break };
            let mut wait = waits.after_session(up.elapsed());
            cfg.events.tell(Event::Disconnected {
                kind: e.kind(),
                error: format!("{e:#}"),
                retry_in: wait,
            });
            session = loop {
                let attempt = async {
                    tokio::time::sleep(wait).await;
                    Session::establish(&cfg).await
                };
                match local.refusing_while(attempt, stop.as_mut()).await {
                    None => break 'serving,
                    Some(Ok(session)) => break session,
                    Some(Err(e)) => {
                        wait = waits.take();
                        cfg.events.tell(Event::ReconnectFailed {
                            kind: e.kind(),
                            error: format!("{e:#}"),
                            retry_in: wait,
                        });
                    }
                }
            };
            cfg.events.tell(Event::Reconnected {
                remote_addrs: session.remote_addrs.clone(),
            });
        }
        local.acceptors.shutdown().await;
    }

    /// Carries one stream to `target` over stdin and stdout, as `ssh -W`
    /// does, and returns when it ends. Stdout is closed when the target's
    /// end arrives, so whatever reads it sees that end without waiting for
    /// stdin to finish too.
    pub async fn stdio(self, target: HostPort) -> Result<Traffic, Error> {
        self.carry(target, tokio::io::stdin(), StdoutPipe::new())
            .await
    }

    /// Carries one stream to `target` between `input` and `output`, and
    /// returns when it ends: once both directions have ended and the server
    /// has written everything sent to its side.
    pub async fn carry<R, W>(self, target: HostPort, input: R, output: W) -> Result<Traffic, Error>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let shared = self.session.shared.clone();
        let stream = async move {
            let (id, crypto, conns) = shared.open(&target).await?;
            pump(input, output, conns, crypto, shared.budget.clone())
                .await
                .with_context(|| format!("stream {id} to {target}"))
        };
        self.run_with(async { stream.await.kind(ErrorKind::Stream) })
            .await
    }

    /// Runs `request` on the server and carries `input`, `output`, and,
    /// without a terminal, `errors`. Returns its exit status, once all it
    /// wrote has been written here. `size` gives the terminal's size as it
    /// changes. `started` is called when the program runs, before any input
    /// is read. Dropping the future hangs up on the program.
    pub async fn shell(
        self,
        mut request: ShellRequest,
        input: impl AsyncRead + Unpin + Send + 'static,
        output: impl AsyncWrite + Unpin + Send + 'static,
        errors: impl AsyncWrite + Unpin + Send + 'static,
        mut size: watch::Receiver<WindowSize>,
        started: impl FnOnce() -> Result<()>,
    ) -> Result<i32, Error> {
        if request
            .command
            .as_ref()
            .is_some_and(|c| c.len() > MAX_COMMAND_LEN)
        {
            let why = anyhow!("the command is over {MAX_COMMAND_LEN} bytes");
            return Err(Error::new(ErrorKind::Config, why));
        }
        // What the server is told and what is done here have to be the same.
        request.obscure = request
            .obscure
            .map(|every| Duration::from_millis(every.as_millis().clamp(1, 1000) as u64));
        let shared = self.session.shared.clone();
        // Whether the server has said anything about this shell.
        let answered = AtomicBool::new(false);
        let work = async {
            let (tty, obscure, conns) = (request.tty, request.obscure, shared.conns);
            let (stream, mut outcome) = shared.request_shell(request).await?;
            let opened = async {
                match tty {
                    Some(_) => Ok((shared.open_conns(stream, conns).await?, Vec::new())),
                    None => tokio::try_join!(
                        shared.open_conns(stream, conns),
                        shared.open_conns(stream + 1, 1)
                    ),
                }
            };
            let (main_conns, error_conns) = match opened.await {
                Ok(conns) => conns,
                Err(e) => match refusal(&mut outcome).await {
                    Some(why) => {
                        answered.store(true, Relaxed);
                        return Err(why);
                    }
                    None => return Err(e),
                },
            };
            answered.store(true, Relaxed);
            started()?;

            let exited = watch::Sender::new(false);
            // Only a terminal's user can leave by typing.
            let (input, left): (Box<dyn AsyncRead + Unpin + Send>, _) = match tty {
                Some(_) => {
                    let (ahead, typed) = tokio::io::duplex(TYPED_AHEAD);
                    (Box::new(typed), Some(read_ahead(input, ahead)))
                }
                None => (Box::new(input), None),
            };
            let left = async {
                match left {
                    Some(left) => left.await,
                    None => std::future::pending().await,
                }
            };
            let input = InputUntilExit::new(input, Exited::new(exited.subscribe()));
            let budget = match tty {
                Some(_) if conns == 1 => shared.budget.clone().capped(TTY_BUFFER),
                _ => shared.budget.clone(),
            };
            let cover = obscure.filter(|_| tty.is_some()).map(Cover::Typed);
            let main = pump_covered(
                input,
                output,
                main_conns,
                shared.crypto(stream, conns),
                budget,
                cover,
            );
            let errors = async {
                if tty.is_some() {
                    return Ok(());
                }
                let (none, budget) = (tokio::io::empty(), shared.budget.clone());
                let crypto = shared.crypto(stream + 1, 1);
                pump(none, errors, error_conns, crypto, budget)
                    .await
                    .map(drop)
            };
            let status = async {
                let status = outcome
                    .await
                    .map_err(|_| anyhow!("the session has ended"))?
                    .map_err(SaidByServer)?;
                exited.send_replace(true);
                Ok(status)
            };
            let resizes = async {
                let mut sent = tty;
                while sent.is_some() {
                    let now = *size.borrow_and_update();
                    if sent != Some(now) {
                        let resize = TunnelMsg::Resize { stream, size: now };
                        if shared.ctrl.send(resize).await.is_err() {
                            break;
                        }
                        sent = Some(now);
                    }
                    if size.changed().await.is_err() {
                        break;
                    }
                }
                std::future::pending().await
            };
            tokio::select! {
                done = async { tokio::try_join!(main, errors, status) } => {
                    done.map(|(_, (), status)| status)
                }
                never = resizes => never,
                left = left => left.map(|never| match never {}),
            }
        };
        let work = async { work.await.kind(ErrorKind::Stream) };
        self.run_with(work).await.map_err(|e| {
            if answered.load(Relaxed) {
                e
            } else {
                e.context("the server did not start a shell (mjolnir 0.5 and older cannot)")
            }
        })
    }

    /// Runs the session alongside `work`, returning when either ends.
    async fn run_with<T>(self, work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        let TunnelClient {
            session, mut local, ..
        } = self;
        let result = session.run_with(&mut local.accepted, work).await;
        local.acceptors.shutdown().await;
        result
    }
}

impl LocalForwards {
    async fn bind(specs: &[ForwardSpec], events: &Events, verbose: bool) -> Result<Self, Error> {
        let permits = Arc::new(Semaphore::new(MAX_LOCAL_STREAMS));
        let (accepted_tx, accepted) = mpsc::channel(16);
        let mut addrs = Vec::new();
        let mut acceptors = JoinSet::new();
        for spec in specs {
            let listener = TcpListener::bind((spec.listen.host.as_str(), spec.listen.port))
                .await
                .with_context(|| format!("listening for -L {spec}"))
                .kind(ErrorKind::Bind)?;
            let addr = listener.local_addr().kind(ErrorKind::Bind)?;
            if verbose {
                events.forward(format_args!(
                    "forwarding {addr} -> server -> {}",
                    spec.target
                ));
            }
            addrs.push(addr);
            acceptors.spawn(accept_local(
                listener,
                spec.target.clone(),
                permits.clone(),
                accepted_tx.clone(),
                events.clone(),
            ));
        }
        Ok(LocalForwards {
            addrs,
            accepted,
            acceptors,
        })
    }

    /// Runs `work`, resetting every connection accepted meanwhile, as a
    /// broken stream would. `None` if `stop` completes first.
    async fn refusing_while<T>(
        &mut self,
        work: impl Future<Output = T>,
        stop: impl Future<Output = ()>,
    ) -> Option<T> {
        tokio::pin!(work, stop);
        loop {
            tokio::select! {
                () = &mut stop => return None,
                done = &mut work => return Some(done),
                Some((socket, ..)) = self.accepted.recv() => drop(ResetGuard::new(&socket)),
            }
        }
    }
}

impl Session {
    /// Connects through every jump host in turn, authenticates, and asks
    /// the server for every `-R` listener. Fails if any of them cannot be
    /// set up.
    async fn establish(cfg: &ClientConfig) -> Result<Self, Error> {
        // Before anything is connected to.
        let server = match cfg.jumps.is_empty() {
            true => None,
            false => Some(cfg.addr.parse::<HostPort>().kind(ErrorKind::Config)?),
        };
        let mut route = match cfg.jumps.first() {
            Some(first) => Route::to(&cfg.dialer, &first.addr.to_string())
                .await
                .map_err(|e| e.at_jump(0, &first.addr.to_string()))?,
            None => Route::to(&cfg.dialer, &cfg.addr).await?,
        };
        for (i, jump) in cfg.jumps.iter().enumerate() {
            // One connection per stream: a striped session behind it opens
            // several streams, and each gets a connection of its own.
            let hop = ClientConfig {
                addr: jump.addr.to_string(),
                peer: jump.peer,
                conns: 1,
                jumps: Vec::new(),
                local: Vec::new(),
                remote: Vec::new(),
                ..cfg.clone()
            };
            let session = Session::open(&hop, route)
                .await
                .map_err(|e| e.at_jump(i, &jump.addr.to_string()))?;
            let next = cfg.jumps.get(i + 1).map(|next| &next.addr);
            let target = next.or(server.as_ref()).expect("parsed above").clone();
            route = Route::Via(session.into_hop(&jump.addr, target));
        }
        Session::open(cfg, route).await
    }

    /// Serves this session on a task of its own until the hop is dropped.
    fn into_hop(self, addr: &HostPort, target: HostPort) -> Hop {
        let shared = self.shared.clone();
        let events = shared.events.clone();
        let (alive, mut dropped) = oneshot::channel::<()>();
        let addr = addr.clone();
        tokio::spawn(async move {
            let (_, mut no_forwards) = mpsc::channel(1);
            let until_dropped = async {
                let _ = (&mut dropped).await;
                Ok(())
            };
            let ended = self.run_with(&mut no_forwards, until_dropped).await;
            // Once the hop is dropped the whole client may be ending, and
            // the runtime stops this session's tasks in any order.
            let in_use = matches!(dropped.try_recv(), Err(TryRecvError::Empty));
            if let (Err(e), true) = (ended, in_use) {
                events.note(format_args!("jump host {addr}: {e:#}"));
            }
        });
        Hop {
            shared,
            target,
            _alive: alive,
        }
    }

    /// Opens one session over `route`, whatever `cfg.jumps` says.
    async fn open(cfg: &ClientConfig, route: Route) -> Result<Self, Error> {
        let conn = route.dial().await.kind(ErrorKind::Unreachable)?;
        if let Some(socket) = conn.socket() {
            prepare_control(socket);
        }
        let (mut reader, mut writer) = conn.into_halves();
        let handshake = async {
            writer
                .write_all(&ConnKind::TunnelControl.preamble())
                .await?;
            let (hs, msg1) = Initiator::start(&cfg.key, &cfg.peer, PROLOGUE)?;
            proto::write_noise(&mut writer, &msg1).await?;
            let msg2 = proto::read_noise(&mut reader, NOISE_MSG_MAX)
                .await
                .map_err(|_| anyhow!(REJECTED.replace("receiver", "server")))?;
            hs.finish(&msg2)
        };
        let keys = timeout(HANDSHAKE_DEADLINE, handshake)
            .await
            .unwrap_or_else(|_| Err(anyhow!("the server did not answer the handshake")))
            .kind(ErrorKind::NotAdmitted)?;
        let (mut tx, mut rx) = proto::control(BufReader::new(reader), writer, &keys, true);
        tx.send(&TunnelMsg::Hello { cipher: cfg.cipher })
            .await
            .kind(ErrorKind::NotAdmitted)?;
        let refused = |message: &str| {
            Error::new(
                ErrorKind::Refused,
                anyhow!("the server said: {}", escape(message)),
            )
        };
        let confused = |why| Err(Error::new(ErrorKind::Protocol, why));
        match timeout(HANDSHAKE_DEADLINE, rx.recv()).await {
            Ok(Ok(Some(TunnelMsg::Welcome { max_conns }))) if cfg.conns <= max_conns => {}
            Ok(Ok(Some(TunnelMsg::Welcome { max_conns }))) => {
                let why = anyhow!("the server allows at most {max_conns} connections per stream");
                return Err(Error::new(ErrorKind::Refused, why));
            }
            Ok(Ok(Some(TunnelMsg::Error { message }))) => return Err(refused(&message)),
            Ok(Ok(None)) => {
                let why = anyhow!("the server closed the connection instead of a welcome");
                return Err(Error::new(ErrorKind::NotAdmitted, why));
            }
            Ok(Ok(Some(other))) => {
                return confused(anyhow!("expected Welcome, got {}", brief(&other)));
            }
            Ok(Err(e)) => return Err(Error::new(ErrorKind::NotAdmitted, e)),
            Err(_) => {
                let why = anyhow!("the server did not welcome the session");
                return Err(Error::new(ErrorKind::NotAdmitted, why));
            }
        }

        let mut remote = HashMap::new();
        let mut remote_addrs = Vec::new();
        let mut early = Vec::new();
        for (index, spec) in cfg.remote.iter().enumerate() {
            let id = index as u32;
            tx.send(&TunnelMsg::Listen {
                id,
                host: spec.listen.host.clone(),
                port: spec.listen.port,
                conns: cfg.conns,
            })
            .await
            .kind(ErrorKind::Ended)?;
            // A listener set up earlier may already have a connection.
            let reply = loop {
                let msg = timeout(HANDSHAKE_DEADLINE, rx.recv())
                    .await
                    .unwrap_or_else(|_| Err(anyhow!("the server did not answer -R {spec}")))
                    .kind(ErrorKind::Ended)?;
                match msg {
                    Some(msg @ TunnelMsg::Incoming { .. }) => early.push(msg),
                    other => break other,
                }
            };
            match reply {
                Some(TunnelMsg::Listening { id: got, addr }) if got == id => {
                    if cfg.verbose {
                        cfg.events
                            .forward(format_args!("forwarding server {addr} -> {}", spec.target));
                    }
                    remote_addrs.push(addr);
                }
                Some(TunnelMsg::ListenFailed { id: got, message }) if got == id => {
                    let why = anyhow!(
                        "the server cannot listen for -R {spec}: {}",
                        escape(&message)
                    );
                    return Err(Error::new(ErrorKind::Listen(index), why));
                }
                Some(TunnelMsg::Error { message }) => return Err(refused(&message)),
                None => {
                    let why = anyhow!("the server closed the session");
                    return Err(Error::new(ErrorKind::Ended, why));
                }
                other => return confused(anyhow!("expected Listening, got {}", brief(&other))),
            }
            remote.insert(id, spec.target.clone());
        }

        let (ctrl, ctrl_rx) = mpsc::channel(CTRL_QUEUE);
        let writer = Task(tokio::spawn(write_control(tx, ctrl_rx)));
        Ok(Session {
            shared: Arc::new(Shared {
                route,
                name: proto::route(&keys),
                keys,
                cipher: cfg.cipher,
                conns: cfg.conns,
                events: cfg.events.clone(),
                verbose: cfg.verbose,
                budget: Budget::new(BUFFER_BUDGET),
                next_stream: Mutex::new(0),
                ctrl,
                waiting: Default::default(),
            }),
            rx,
            writer,
            remote,
            remote_addrs,
            early,
        })
    }

    /// Runs the session alongside `work`, carrying the `-L` connections
    /// taken from `accepted`, and returns when either ends.
    async fn run_with<T>(
        self,
        accepted: &mut mpsc::Receiver<Accepted>,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let ended = |why| Err(Error::new(ErrorKind::Ended, why));
        let confused = |why| Err(Error::new(ErrorKind::Protocol, why));
        let Session {
            shared,
            mut rx,
            mut writer,
            mut remote,
            early,
            ..
        } = self;
        // Every stream task lives here, so ending the session can cancel
        // them all, and their guards reset the applications' connections,
        // before the process exits.
        let mut tasks = JoinSet::new();
        let mut last_incoming = None;
        // Reading is not cancellation safe, so it has a task of its own.
        let (in_tx, mut in_rx) = mpsc::channel(16 + early.len());
        for msg in early {
            let _ = in_tx.try_send(Ok(Some(msg)));
        }
        let reader = Task(tokio::spawn(async move {
            loop {
                let msg = rx.recv().await;
                let last = !matches!(msg, Ok(Some(_)));
                if in_tx.send(msg).await.is_err() || last {
                    return;
                }
            }
        }));
        tokio::pin!(work);
        // Why `work` failed, and until when to wait for a better reason: the
        // streams of a session that ended break too, and maybe first.
        let mut failed: Option<(Error, tokio::time::Instant)> = None;
        let result = loop {
            let given_up = async {
                match &failed {
                    Some((_, until)) => tokio::time::sleep_until(*until).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                done = &mut work, if failed.is_none() => match done {
                    Err(e)
                        if e.kind() == ErrorKind::Stream && e.find::<SaidByServer>().is_none() =>
                    {
                        failed = Some((e, tokio::time::Instant::now() + ENDED_WAIT));
                    }
                    done => break done,
                },
                () = given_up => {
                    let (e, _) = failed.take().expect("only then it gives up");
                    break Err(e);
                }
                msg = in_rx.recv() => {
                    let msg = match msg {
                        Some(Ok(Some(msg))) => msg,
                        Some(Ok(None)) => break ended(anyhow!("the server closed the session")),
                        Some(Err(e)) => break ended(e),
                        None => break ended(anyhow!("control reader stopped")),
                    };
                    match msg {
                        TunnelMsg::Incoming { listener, stream, from } => {
                            let Some(target) = remote.get(&listener).cloned() else {
                                break confused(anyhow!("protocol error: unknown listener {listener}"));
                            };
                            if let Err(e) = check_incoming(&mut last_incoming, stream) {
                                break confused(e);
                            }
                            tasks.spawn(serve_incoming(shared.clone(), stream, from, target));
                        }
                        TunnelMsg::Exited { stream, status } => {
                            let Some(shell) = shared.take_waiting(stream) else {
                                break confused(anyhow!("protocol error: unknown shell {stream}"));
                            };
                            let _ = shell.send(Ok(status));
                        }
                        TunnelMsg::Close { stream, message } => {
                            if let Some(shell) = shared.take_waiting(stream) {
                                match shell.send(Err(message)) {
                                    // `work` has the reason, and fails with it.
                                    Ok(()) => {}
                                    // It failed before the reason came.
                                    Err(Err(why)) if failed.is_some() => {
                                        let why = SaidByServer(why).into();
                                        break Err(Error::new(ErrorKind::Stream, why));
                                    }
                                    Err(_) => {}
                                }
                                continue;
                            }
                            shared.say_closed(stream, &message);
                        }
                        // What the key may do has changed since.
                        TunnelMsg::ListenFailed { id, message } => {
                            if remote.remove(&id).is_none() {
                                break confused(anyhow!("protocol error: unknown listener {id}"));
                            }
                            let error = escape(&message).into_owned();
                            let id = id as usize;
                            shared.events.tell(Event::ListenerEnded { id, error });
                        }
                        TunnelMsg::Error { message } => {
                            break ended(anyhow!("the server reported an error: {}", escape(&message)));
                        }
                        other => break confused(anyhow!("protocol error: unexpected {}", brief(&other))),
                    }
                }
                done = &mut writer.0 => {
                    break ended(match done {
                        Ok(Ok(())) => anyhow!("control writer stopped"),
                        Ok(Err(e)) => e.context("writing the control connection"),
                        Err(e) => anyhow!("control writer failed: {e}"),
                    });
                }
                Some((socket, from, target, permit)) = accepted.recv() => {
                    tasks.spawn(serve_local(shared.clone(), socket, from, target, permit));
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        };
        drop((reader, writer));
        tasks.shutdown().await;
        result
    }
}

async fn write_control(
    mut tx: CtrlTx<impl AsyncWrite + Unpin>,
    mut rx: mpsc::Receiver<TunnelMsg>,
) -> Result<()> {
    while let Some(msg) = rx.recv().await {
        tx.send(&msg).await?;
    }
    Ok(())
}

/// Server stream ids have the top bit set and only grow, so one that does
/// not is a server reusing an id, whose keys and nonces were used before.
fn check_incoming(last: &mut Option<u32>, stream: u32) -> Result<()> {
    ensure!(
        stream & SERVER_STREAM != 0 && last.is_none_or(|last| stream > last),
        "protocol error: the server reused stream id {stream}"
    );
    *last = Some(stream);
    Ok(())
}

/// Stdout as a stream's output: its shutdown closes the underlying file
/// descriptor or handle, since tokio's own only flushes. Whatever reads
/// the other end of the pipe then sees the end of the stream at once.
struct StdoutPipe(tokio::io::Stdout);

impl StdoutPipe {
    fn new() -> Self {
        StdoutPipe(tokio::io::stdout())
    }
}

impl AsyncWrite for StdoutPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        // The flush behind tokio's shutdown waits for its blocking write
        // to finish, so nothing is in flight when the descriptor closes.
        std::task::ready!(Pin::new(&mut self.0).poll_shutdown(cx))?;
        close_stdout();
        Poll::Ready(Ok(()))
    }
}

/// Closes this process's stdout. Later writes to it by the standard
/// library are ignored rather than failing.
#[cfg(unix)]
fn close_stdout() {
    use std::os::fd::AsRawFd;
    unsafe { libc::close(std::io::stdout().as_raw_fd()) };
}

#[cfg(windows)]
fn close_stdout() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    unsafe { CloseHandle(std::io::stdout().as_raw_handle()) };
}

impl Route {
    async fn to(dialer: &Dialer, addr: &str) -> Result<Self, Error> {
        if let Some(dial) = &dialer.0 {
            return Ok(Route::Custom(dial.clone(), addr.to_string()));
        }
        // Without the brackets of an IPv6 address, which hide its zone.
        let found = match addr.parse::<HostPort>() {
            Ok(HostPort { host, port }) => tokio::net::lookup_host((host, port))
                .await
                .map(Vec::from_iter),
            Err(_) => tokio::net::lookup_host(addr).await.map(Vec::from_iter),
        };
        let addrs: Vec<SocketAddr> = found
            .with_context(|| format!("resolving {addr}"))
            .kind(ErrorKind::Resolve)?;
        if addrs.is_empty() {
            let why = anyhow!("{addr} resolved to no addresses");
            return Err(Error::new(ErrorKind::Resolve, why));
        }
        Ok(Route::Tcp(addrs))
    }

    async fn dial(&self) -> Result<Conn> {
        match self {
            Route::Tcp(addrs) => connect_any(addrs).await.map(Conn::tcp),
            Route::Custom(dial, addr) => timeout(CONNECT_TIMEOUT, dial.dial(addr))
                .await
                .unwrap_or_else(|_| Err(anyhow!("timed out")))
                .with_context(|| format!("connecting to {addr}")),
            Route::Via(hop) => hop.dial().await,
        }
    }
}

impl Hop {
    /// Opens a stream to the next server and hands over its near end.
    /// Boxed, since that server's own streams may come through here.
    fn dial(&self) -> Pin<Box<dyn Future<Output = Result<Conn>> + Send + '_>> {
        Box::pin(async move {
            let (_, crypto, conns) = self
                .shared
                .open(&self.target)
                .await
                .with_context(|| format!("reaching {} through the jump host", self.target))?;
            let (near, far) = tokio::io::duplex(HOP_PIPE);
            let (r, w) = tokio::io::split(far);
            // Ends with either end of the pipe. A failure drops the far end,
            // which the session behind it sees as its connection closing.
            tokio::spawn(pump(r, w, conns, crypto, self.shared.budget.clone()));
            Ok(Conn::new(near))
        })
    }
}

impl Shared {
    /// Opens a `-L` stream to `target`: queues its `Open`, then opens its
    /// connections and waits for the server to admit them.
    async fn open(self: &Arc<Self>, target: &HostPort) -> Result<(u32, StreamCrypto, Vec<Conn>)> {
        let (outcome, mut outcome_rx) = oneshot::channel();
        let id = self
            .request(1, |stream| {
                self.waiting.lock().unwrap().insert(stream, outcome);
                TunnelMsg::Open {
                    stream,
                    host: target.host.clone(),
                    port: target.port,
                    conns: self.conns,
                }
            })
            .await?;
        let opened = match self.open_conns(id, self.conns).await {
            Ok(conns) => Ok((id, self.crypto(id, self.conns), conns)),
            Err(e) => Err(refusal(&mut outcome_rx).await.unwrap_or(e)),
        };
        // From here on, the session tells what the server says of it.
        self.take_waiting(id);
        if let (Ok(_), Ok(Err(why))) = (&opened, outcome_rx.try_recv()) {
            self.say_closed(id, &why);
        }
        opened
    }

    /// Takes the next `streams` ids and queues the message that asks for
    /// them, given the first.
    async fn request(&self, streams: u32, ask: impl FnOnce(u32) -> TunnelMsg) -> Result<u32> {
        let mut last = self.next_stream.lock().await;
        ensure!(*last < SERVER_STREAM - streams, "stream ids exhausted");
        let first = *last + 1;
        self.ctrl
            .send(ask(first))
            .await
            .map_err(|_| anyhow!("the session has ended"))?;
        *last += streams;
        Ok(first)
    }

    /// Asks for a shell. Its outcome is registered before the server can
    /// answer.
    async fn request_shell(
        &self,
        request: ShellRequest,
    ) -> Result<(u32, oneshot::Receiver<Outcome>)> {
        let ShellRequest {
            user,
            command,
            env,
            tty,
            obscure,
        } = request;
        let streams = if tty.is_some() { 1 } else { 2 };
        let (outcome, outcome_rx) = oneshot::channel();
        let stream = self
            .request(streams, |stream| {
                self.waiting.lock().unwrap().insert(stream, outcome);
                TunnelMsg::Shell {
                    stream,
                    conns: self.conns,
                    user,
                    command,
                    env,
                    tty,
                    obscure: obscure.map(|every| every.as_millis() as u16),
                }
            })
            .await?;
        Ok((stream, outcome_rx))
    }

    fn take_waiting(&self, stream: u32) -> Option<oneshot::Sender<Outcome>> {
        self.waiting.lock().unwrap().remove(&stream)
    }

    fn crypto(&self, stream: u32, conns: u32) -> StreamCrypto {
        StreamCrypto::new(&self.keys, self.cipher, stream, conns, true)
    }

    /// Opens all of a stream's connections at once. Fails if any fails.
    async fn open_conns(self: &Arc<Self>, stream: u32, conns: u32) -> Result<Vec<Conn>> {
        let mut set = JoinSet::new();
        for conn in 0..conns {
            let shared = self.clone();
            set.spawn(async move {
                let s = open_conn(&shared, stream, conn).await;
                (conn, s)
            });
        }
        let mut conns: Vec<Option<Conn>> = (0..conns).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            let (i, s) = joined.map_err(|e| anyhow!("connection task failed: {e}"))?;
            conns[i as usize] = Some(s?);
        }
        Ok(conns.into_iter().map(Option::unwrap).collect())
    }

    async fn fail(&self, stream: u32, what: &str, e: &anyhow::Error) {
        self.events
            .forward(format_args!("stream {stream} ({what}) failed: {e:#}"));
        let _ = self
            .ctrl
            .send(TunnelMsg::Close {
                stream,
                message: format!("{e:#}"),
            })
            .await;
    }

    fn say_closed(&self, stream: u32, why: &str) {
        self.events.forward(format_args!(
            "stream {stream}: the server said: {}",
            escape(why)
        ));
    }

    fn report(&self, stream: u32, what: &str, result: Result<Traffic>) {
        match result {
            Ok(t) if self.verbose => self.events.forward(format_args!(
                "stream {stream} ({what}) closed, {} sent, {} received",
                human(t.sent),
                human(t.received)
            )),
            Ok(_) => {}
            Err(e) => self
                .events
                .forward(format_args!("stream {stream} ({what}) aborted: {e:#}")),
        }
    }
}

/// The server's own reason why a stream failed.
#[derive(Debug)]
struct SaidByServer(String);

impl std::fmt::Display for SaidByServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server said: {}", escape(&self.0))
    }
}

impl std::error::Error for SaidByServer {}

/// Why the server refused a stream whose connections did not open. The
/// reason comes on the control connection, so perhaps after they closed.
async fn refusal(outcome: &mut oneshot::Receiver<Outcome>) -> Option<anyhow::Error> {
    match timeout(REASON_WAIT, outcome).await {
        Ok(Ok(Err(why))) => Some(SaidByServer(why).into()),
        _ => None,
    }
}

/// Connects one stream connection and waits for the server to admit it.
async fn open_conn(shared: &Shared, stream: u32, conn: u32) -> Result<Conn> {
    let mut s = shared.route.dial().await?;
    let hello = async {
        s.write_all(&ConnKind::TunnelData.preamble()).await?;
        s.flush().await?;
        let mut challenge = [0u8; CHALLENGE_LEN];
        s.read_exact(&mut challenge).await?;
        let hello = proto::encode_hello(&shared.keys, &shared.name, &challenge, stream, conn);
        s.write_all(&hello).await?;
        s.flush().await?;
        anyhow::Ok(())
    };
    timeout(HANDSHAKE_DEADLINE, hello)
        .await
        .map_err(|_| anyhow!("the server did not answer a stream connection"))??;
    let verdict = timeout(ADMIT_WAIT, s.read_u8())
        .await
        .map_err(|_| anyhow!("the server did not admit the stream in time"))?;
    match verdict {
        Ok(ADMITTED) => Ok(s),
        _ => bail!("the server refused the stream"),
    }
}

/// Accepts `-L` connections, each with a stream permit taken first, and
/// hands them to the session loop, which owns every stream task.
async fn accept_local(
    listener: TcpListener,
    target: HostPort,
    permits: Arc<Semaphore>,
    accepted: mpsc::Sender<Accepted>,
    events: Events,
) {
    loop {
        let Ok(permit) = permits.clone().acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((socket, from)) => {
                if accepted
                    .send((socket, from, target.clone(), permit))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => {
                events.note(format_args!("accept failed: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

/// Carries an accepted `-L` connection to `target` from the server,
/// holding its stream permit throughout.
async fn serve_local(
    shared: Arc<Shared>,
    socket: TcpStream,
    from: SocketAddr,
    target: HostPort,
    _permit: OwnedSemaphorePermit,
) {
    // Resets the application's connection if setup fails or is cancelled.
    let guard = ResetGuard::new(&socket);
    let what = format!("{from} -> {target}");
    match shared.open(&target).await {
        Ok((id, crypto, conns)) => {
            if shared.verbose {
                shared.events.forward(format_args!(
                    "stream {id} ({what}) open, {}",
                    connections(shared.conns)
                ));
            }
            let result = pump_tcp(socket, guard, conns, crypto, shared.budget.clone()).await;
            shared.report(id, &what, result);
        }
        Err(e) => shared
            .events
            .forward(format_args!("stream ({what}) failed: {e:#}")),
    }
}

/// Carries a stream the server accepted on a `-R` listener to `target`.
async fn serve_incoming(shared: Arc<Shared>, stream: u32, from: String, target: HostPort) {
    let what = format!("{} -> {target}", escape(&from));
    let (local, conns) = tokio::join!(
        connect_target(&target),
        shared.open_conns(stream, shared.conns)
    );
    // The target is reset, never left with a clean empty end, if the
    // stream's connections failed.
    let setup = local.and_then(|local| {
        let guard = ResetGuard::new(&local);
        conns.map(|conns| (local, guard, conns))
    });
    match setup {
        Ok((local, guard, conns)) => {
            if shared.verbose {
                shared.events.forward(format_args!(
                    "stream {stream} ({what}) open, {}",
                    connections(shared.conns)
                ));
            }
            let result = pump_tcp(
                local,
                guard,
                conns,
                shared.crypto(stream, shared.conns),
                shared.budget.clone(),
            )
            .await;
            shared.report(stream, &what, result);
        }
        Err(e) => shared.fail(stream, &what, &e).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_double_up_to_the_max_and_start_over_after_a_stable_session() {
        let s = Duration::from_secs;
        let mut waits = Waits::new(Backoff::default());
        assert_eq!(waits.after_session(s(5)), s(1));
        let failed: Vec<_> = (0..7).map(|_| waits.take()).collect();
        assert_eq!(failed, [2, 4, 8, 16, 32, 60, 60].map(s));
        assert_eq!(waits.after_session(s(59)), s(60), "a short session");
        assert_eq!(waits.after_session(s(60)), s(1), "a stable session");
        assert_eq!(waits.take(), s(2));
    }

    #[test]
    fn server_stream_ids_must_have_the_top_bit_and_grow() {
        let mut last = None;
        assert!(check_incoming(&mut last, 1).is_err(), "a client-side id");
        assert!(check_incoming(&mut last, SERVER_STREAM).is_ok());
        assert!(check_incoming(&mut last, SERVER_STREAM | 5).is_ok());
        assert!(
            check_incoming(&mut last, SERVER_STREAM | 5).is_err(),
            "reused"
        );
        assert!(
            check_incoming(&mut last, SERVER_STREAM | 2).is_err(),
            "gone back"
        );
        assert!(check_incoming(&mut last, SERVER_STREAM | 6).is_ok());
    }

    /// The listener accepts only while a permit is free, so connections
    /// beyond the limit wait in the backlog without a task or a socket
    /// on this side.
    #[tokio::test]
    async fn local_streams_are_accepted_only_with_a_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let permits = Arc::new(Semaphore::new(2));
        let (tx, mut rx) = mpsc::channel(16);
        let target = HostPort {
            host: "x".into(),
            port: 1,
        };
        tokio::spawn(accept_local(
            listener,
            target,
            permits,
            tx,
            Events::default(),
        ));
        let _apps: Vec<_> = futures_connect(addr, 3).await;
        let first = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let second = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "a third stream was accepted without a permit"
        );
        drop(first.3);
        drop(second.3);
        let third = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a freed permit lets the next one in")
            .unwrap();
        drop(third);
    }

    async fn futures_connect(addr: SocketAddr, n: usize) -> Vec<TcpStream> {
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(TcpStream::connect(addr).await.unwrap());
        }
        out
    }
}
