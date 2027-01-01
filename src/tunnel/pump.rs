//! Moves one tunnel stream between a local socket and its K connections.
//!
//! Outbound, one task reads the local socket, numbers each read as a frame
//! (`seq`), and queues it; K writer tasks take frames from the queue in
//! order, each sealing with its own connection's key and counter. A writer
//! only takes a frame when its socket accepted the last one, so a slow
//! connection simply carries fewer frames.
//!
//! Inbound, K reader tasks open frames and hand them to a [`Reorder`]
//! buffer, and one task writes them to the local socket in `seq` order.
//! The buffer holds at most `limit` bytes, except that the frame the local
//! writer waits for is always taken, and every out-of-order byte also
//! comes out of one budget shared by all streams of the process. Each
//! connection carries increasing `seq`s, which the reader enforces, so the
//! buffer knows which connections can still deliver the frame it waits
//! for; when none can, the stream aborts instead of waiting forever.
//!
//! A `Fin` frame ends one direction. A side shuts down its connections only
//! once it has written everything the peer sent to its local socket, and
//! the stream ends cleanly when both directions have ended and every
//! connection has been shut down by its peer. Each side's clean end
//! therefore means the other side delivered its data. Any error, or a
//! connection closing before the peer's `Fin`, aborts the stream.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::conn::Conn;
use super::cover::{Cover, MAX_OWED, read_echoed, read_typed, unpad};
use super::pace::Pace;
use super::proto::{
    Dir, FRAME_HEADER_LEN, FRAME_MAX, FrameHeader, FrameKind, frame_aad, stream_key,
};
use crate::crypto::{Cipher, FrameKey, SessionKeys, TAG_LEN};

/// Out-of-order stream bytes one client holds at once, over all its
/// streams, and a server unless told otherwise. Each stream may hold one frame more.
pub const BUFFER_BUDGET: usize = 256 << 20;
/// The budget is counted in units of this many bytes, the floor of a
/// frame's cost.
const BUDGET_UNIT: usize = 4096;

/// Each connection's keys for one stream, both directions.
pub(crate) struct StreamCrypto {
    session_id: [u8; 16],
    send: Vec<FrameKey>,
    recv: Vec<FrameKey>,
}

impl StreamCrypto {
    pub(crate) fn new(
        keys: &SessionKeys,
        cipher: Cipher,
        stream: u32,
        conns: u32,
        client: bool,
    ) -> Self {
        let (out, back) = if client {
            (Dir::ClientToServer, Dir::ServerToClient)
        } else {
            (Dir::ServerToClient, Dir::ClientToServer)
        };
        let keys_for = |dir| {
            (0..conns)
                .map(|i| FrameKey::new(cipher, &stream_key(keys, stream, i, dir)))
                .collect()
        };
        StreamCrypto {
            session_id: keys.session_id,
            send: keys_for(out),
            recv: keys_for(back),
        }
    }
}

/// What a stream shares with others: the out-of-order bytes of the process,
/// with how many of them one stream may hold, and its session's byte rate.
#[derive(Clone)]
pub(crate) struct Budget {
    shared: Arc<Semaphore>,
    per_stream: Option<usize>,
    /// Only a server has one.
    pace: Option<Arc<Pace>>,
}

impl Budget {
    pub(crate) fn new(bytes: usize) -> Self {
        Budget {
            shared: Arc::new(Semaphore::new(
                (bytes / BUDGET_UNIT).min(Semaphore::MAX_PERMITS),
            )),
            per_stream: None,
            pace: None,
        }
    }

    pub(crate) fn paced(self, pace: Arc<Pace>) -> Self {
        Budget {
            pace: Some(pace),
            ..self
        }
    }

    /// The same budget, for a stream that holds at most `bytes` of it
    /// instead of what suits its number of connections.
    pub(crate) fn capped(self, bytes: usize) -> Self {
        Budget {
            per_stream: Some(bytes),
            ..self
        }
    }
}

/// Plaintext bytes moved each way.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub sent: u64,
    pub received: u64,
}

/// Pumps a local TCP socket. Unless the stream ends cleanly (it fails, or
/// its task is cancelled because the session ended), the local socket is
/// reset rather than closed, so the application sees an error instead of an
/// end of stream that would pass a cut-off download as complete. `guard`
/// is the reset guard the caller made when it got the socket, so setup
/// failures before this point reset it too.
pub(crate) async fn pump_tcp(
    local: TcpStream,
    mut guard: ResetGuard,
    conns: Vec<Conn>,
    crypto: StreamCrypto,
    budget: Budget,
) -> Result<Traffic> {
    let _ = local.set_nodelay(true);
    let (r, w) = tokio::io::split(local);
    let result = pump(r, w, conns, crypto, budget).await;
    if result.is_ok() {
        guard.disarm();
    }
    result
}

/// Resets a socket when dropped, unless disarmed. It holds a second handle
/// to the socket, so the socket stays open until the linger choice is made
/// whatever else drops first; `tokio::io::split` halves, unlike
/// `into_split` ones, do not shut the socket down when dropped.
pub(crate) struct ResetGuard(Option<socket2::Socket>);

impl ResetGuard {
    pub(crate) fn new(socket: &TcpStream) -> Self {
        ResetGuard(SockRef::from(socket).try_clone().ok())
    }

    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ResetGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.set_linger(Some(Duration::ZERO));
            #[cfg(target_vendor = "apple")]
            reset_once_acknowledged(handle);
        }
    }
}

/// How long a reset waits for the peer to acknowledge what was sent.
#[cfg(target_vendor = "apple")]
const RESET_ACK_WAIT: Duration = Duration::from_secs(1);

/// Closes `handle`, whose linger is already zero, once the peer has
/// acknowledged everything sent on it, or after `RESET_ACK_WAIT`. macOS
/// takes a reset only at exactly the sequence number it last acknowledged.
/// A reset that follows data it has not acknowledged yet, as happens when a
/// stream aborts right after writing and the peer delays its ACK, gets a
/// challenge ACK instead, and this side, its socket closed, drops that
/// without an answer: the application would wait forever. Closing only
/// once nothing is unacknowledged puts the reset where the peer expects it.
/// The handle closes, and resets, at once if the runtime goes away first.
#[cfg(target_vendor = "apple")]
fn reset_once_acknowledged(handle: socket2::Socket) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if unacknowledged(&handle) == 0 {
        return;
    }
    runtime.spawn(async move {
        let deadline = tokio::time::Instant::now() + RESET_ACK_WAIT;
        while unacknowledged(&handle) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
}

/// Bytes in the socket's send buffer: not sent yet, or sent and not yet
/// acknowledged. Zero if the socket cannot say.
#[cfg(target_vendor = "apple")]
fn unacknowledged(handle: &socket2::Socket) -> u32 {
    use std::os::fd::AsRawFd;
    // SAFETY: the kernel fills at most `len` bytes of a plain-data struct
    // for an open socket.
    unsafe {
        let mut info: libc::tcp_connection_info = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        let rc = libc::getsockopt(
            handle.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            (&raw mut info).cast(),
            &mut len,
        );
        if rc == 0 { info.tcpi_snd_sbbytes } else { 0 }
    }
}

/// What finished.
pub(crate) enum Done {
    LocalRead(u64),
    ConnWrite,
    ConnRead,
    LocalWrite(u64),
}

/// A frame read from the local side, `FRAME_HEADER_LEN` bytes of header
/// space, the plaintext, and `TAG_LEN` bytes of tag space.
pub(crate) struct Outgoing {
    pub(crate) seq: u64,
    pub(crate) kind: FrameKind,
    pub(crate) buf: Vec<u8>,
}

pub(crate) async fn pump<R, W>(
    local_r: R,
    local_w: W,
    conns: Vec<Conn>,
    crypto: StreamCrypto,
    budget: Budget,
) -> Result<Traffic>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    pump_covered(local_r, local_w, conns, crypto, budget, None).await
}

/// Like [`pump`], for a terminal whose user's typing `cover` hides.
pub(crate) async fn pump_covered<R, W>(
    local_r: R,
    local_w: W,
    conns: Vec<Conn>,
    crypto: StreamCrypto,
    budget: Budget,
    cover: Option<Cover>,
) -> Result<Traffic>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let k = conns.len();
    assert!(k > 0 && k == crypto.send.len() && k == crypto.recv.len());
    let (tx, rx) = mpsc::channel::<Outgoing>(2 * k);
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    let limit = budget.per_stream.unwrap_or_else(|| reorder_limit(k));
    let pace = budget.pace.clone();
    let reorder = Arc::new(Reorder::new(k, limit, budget));
    // Set once the peer's data has all been written locally; the writers
    // shut their connections down only then, so the peer's clean end means
    // its data arrived.
    let (delivered, delivered_rx) = watch::channel(false);
    let sid = crypto.session_id;
    let mut tasks = JoinSet::new();
    let mut asks = None;
    match cover {
        None => tasks.spawn(read_local(local_r, tx)),
        Some(Cover::Typed(every)) => tasks.spawn(read_typed(local_r, tx, every)),
        Some(Cover::Echoed(every)) => {
            let (ask, asked) = mpsc::channel(MAX_OWED);
            asks = Some(ask);
            tasks.spawn(read_echoed(local_r, tx, asked, every))
        }
    };
    for (i, ((conn, send), recv)) in conns
        .into_iter()
        .zip(crypto.send)
        .zip(crypto.recv)
        .enumerate()
    {
        let (r, w) = conn.into_halves();
        tasks.spawn(write_conn(
            w,
            rx.clone(),
            send,
            sid,
            delivered_rx.clone(),
            pace.clone(),
        ));
        tasks.spawn(read_conn(
            i,
            r,
            reorder.clone(),
            recv,
            sid,
            asks.clone(),
            pace.clone(),
        ));
    }
    drop(asks);
    tasks.spawn(write_local(local_w, reorder, delivered));
    let mut traffic = Traffic::default();
    let (mut outbound_left, mut inbound_left) = (1 + k, 1 + k);
    while let Some(joined) = tasks.join_next().await {
        match joined.map_err(|e| anyhow!("stream task failed: {e}"))?? {
            Done::LocalRead(n) => {
                traffic.sent = n;
                outbound_left -= 1;
            }
            Done::ConnWrite => outbound_left -= 1,
            Done::ConnRead => inbound_left -= 1,
            Done::LocalWrite(n) => {
                traffic.received = n;
                inbound_left -= 1;
            }
        }
        if outbound_left == 0 && inbound_left == 0 {
            break;
        }
    }
    Ok(traffic)
}

/// Out-of-order bytes a stream over `k` connections may hold.
fn reorder_limit(k: usize) -> usize {
    ((k + 1) * (2 << 20)).min(64 << 20)
}

async fn read_local<R: AsyncRead + Unpin>(
    mut local: R,
    tx: mpsc::Sender<Outgoing>,
) -> Result<Done> {
    let mut sent = 0u64;
    for seq in 0u64.. {
        let mut buf = vec![0u8; FRAME_HEADER_LEN + FRAME_MAX + TAG_LEN];
        let n = local
            .read(&mut buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + FRAME_MAX])
            .await
            .context("reading the local connection")?;
        let kind = if n == 0 {
            FrameKind::Fin
        } else {
            FrameKind::Data
        };
        buf.truncate(FRAME_HEADER_LEN + n + TAG_LEN);
        tx.send(Outgoing { seq, kind, buf })
            .await
            .map_err(|_| anyhow!("every stream connection failed"))?;
        if n == 0 {
            break;
        }
        sent += n as u64;
    }
    Ok(Done::LocalRead(sent))
}

async fn write_conn(
    mut w: impl AsyncWrite + Unpin,
    queue: Arc<tokio::sync::Mutex<mpsc::Receiver<Outgoing>>>,
    key: FrameKey,
    sid: [u8; 16],
    mut delivered: watch::Receiver<bool>,
    pace: Option<Arc<Pace>>,
) -> Result<Done> {
    for k in 0u64.. {
        // Holding the lock while waiting keeps the queue strictly FIFO across
        // writers, so each connection carries increasing seqs.
        let next = queue.lock().await.recv().await;
        let Some(Outgoing { seq, kind, mut buf }) = next else {
            break;
        };
        if let Some(pace) = &pace {
            pace.to_client.take(buf.len()).await;
        }
        let header = FrameHeader {
            seq,
            kind,
            ct_len: (buf.len() - FRAME_HEADER_LEN) as u32,
        }
        .encode();
        buf[..FRAME_HEADER_LEN].copy_from_slice(&header);
        key.seal(k, &frame_aad(&sid, &header), &mut buf[FRAME_HEADER_LEN..])?;
        async { w.write_all(&buf).await.and(w.flush().await) }
            .await
            .context("writing a stream connection")?;
    }
    delivered
        .wait_for(|&done| done)
        .await
        .map_err(|_| anyhow!("the local writer stopped"))?;
    w.shutdown().await.context("closing a stream connection")?;
    Ok(Done::ConnWrite)
}

async fn read_conn(
    conn: usize,
    r: impl AsyncRead + Unpin,
    reorder: Arc<Reorder>,
    key: FrameKey,
    sid: [u8; 16],
    asks: Option<mpsc::Sender<Instant>>,
    pace: Option<Arc<Pace>>,
) -> Result<Done> {
    let mut r = BufReader::with_capacity(FRAME_HEADER_LEN + FRAME_MAX + TAG_LEN, r);
    for k in 0u64.. {
        let mut header = [0u8; FRAME_HEADER_LEN];
        if !read_header(&mut r, &mut header).await? {
            reorder.conn_closed(conn);
            return Ok(Done::ConnRead);
        }
        let h = FrameHeader::decode(&header)?;
        let mut body = vec![0u8; h.ct_len as usize];
        r.read_exact(&mut body)
            .await
            .context("stream connection closed mid-frame")?;
        key.open(k, &frame_aad(&sid, &header), &mut body)
            .context("stream frame failed to authenticate")?;
        if let Some(pace) = &pace {
            pace.from_client.take(header.len() + body.len()).await;
        }
        body.truncate(body.len() - TAG_LEN);
        let frame = match h.kind {
            FrameKind::Data => Frame::Data(body),
            FrameKind::Fin => Frame::Fin,
            FrameKind::Padded => {
                if let Some(asks) = &asks {
                    let _ = asks.try_send(Instant::now());
                }
                Frame::Data(unpad(body)?)
            }
        };
        reorder.push(conn, h.seq, frame).await?;
    }
    unreachable!("u64 frame counter exhausted")
}

/// Reads a whole header; `false` on a clean end of stream before its first
/// byte.
async fn read_header<R: AsyncRead + Unpin>(r: &mut R, header: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < header.len() {
        match r.read(&mut header[filled..]).await? {
            0 if filled == 0 => return Ok(false),
            0 => bail!("stream connection closed mid-header"),
            n => filled += n,
        }
    }
    Ok(true)
}

async fn write_local<W: AsyncWrite + Unpin>(
    mut local: W,
    reorder: Arc<Reorder>,
    delivered: watch::Sender<bool>,
) -> Result<Done> {
    let mut received = 0u64;
    loop {
        match reorder.pop().await? {
            Frame::Data(bytes) => {
                local
                    .write_all(&bytes)
                    .await
                    .context("writing the local connection")?;
                local.flush().await?;
                received += bytes.len() as u64;
            }
            Frame::Fin => {
                local
                    .shutdown()
                    .await
                    .context("closing the local connection")?;
                delivered.send_replace(true);
                return Ok(Done::LocalWrite(received));
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Data(Vec<u8>),
    Fin,
}

impl Frame {
    /// Bytes a frame counts for against the limit; a floor keeps a flood of
    /// tiny frames bounded too.
    fn cost(&self) -> usize {
        match self {
            Frame::Data(b) => b.len().max(BUDGET_UNIT),
            Frame::Fin => BUDGET_UNIT,
        }
    }

    fn units(&self) -> u32 {
        self.cost().div_ceil(BUDGET_UNIT) as u32
    }
}

/// Puts frames from K connections back in `seq` order, holding at most
/// `limit` bytes of its own and its share of the process budget (plus the
/// frame that is next).
pub(crate) struct Reorder {
    state: Mutex<ReorderState>,
    changed: Notify,
    limit: usize,
    budget: Budget,
}

struct ReorderState {
    next: u64,
    pending: BTreeMap<u64, Held>,
    held: usize,
    conns: Vec<Stripe>,
    fin: Option<u64>,
}

/// A buffered frame and the budget it holds.
struct Held {
    frame: Frame,
    _budget: Option<OwnedSemaphorePermit>,
}

/// What one connection has delivered: the last `seq` seen on it, which
/// later frames must exceed, the one that waits for room, and whether it is
/// still open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stripe {
    last: Option<u64>,
    waiting: Option<u64>,
    open: bool,
}

impl ReorderState {
    /// Whether the frame the writer needs next can still arrive: only on
    /// an open connection that has not gone past it.
    fn next_can_arrive(&self) -> bool {
        self.conns.iter().any(|c| {
            c.open
                && match c.waiting {
                    Some(seq) => seq == self.next,
                    None => c.last.is_none_or(|last| last < self.next),
                }
        })
    }

    /// Whether a frame may still come, which another connection's may have
    /// changed while this one waited for room.
    fn check(&self, seq: u64, frame: &Frame) -> Result<()> {
        ensure!(
            seq >= self.next && !self.pending.contains_key(&seq),
            "stream frame {seq} arrived twice"
        );
        if *frame == Frame::Fin {
            let waiting = self.conns.iter().filter_map(|c| c.waiting);
            ensure!(
                self.pending
                    .keys()
                    .copied()
                    .chain(waiting)
                    .all(|other| other <= seq),
                "stream frames came after the end"
            );
        } else {
            ensure!(
                self.fin.is_none_or(|fin| seq < fin),
                "stream frame {seq} came after the end"
            );
        }
        Ok(())
    }
}

impl Reorder {
    pub(crate) fn new(conns: usize, limit: usize, budget: Budget) -> Self {
        Reorder {
            state: Mutex::new(ReorderState {
                next: 0,
                pending: BTreeMap::new(),
                held: 0,
                conns: vec![
                    Stripe {
                        last: None,
                        waiting: None,
                        open: true
                    };
                    conns
                ],
                fin: None,
            }),
            changed: Notify::new(),
            limit,
            budget,
        }
    }

    /// Adds a frame from connection `conn`, waiting while the buffer or the
    /// process budget is full unless this is the frame the writer needs
    /// next. A frame that waits tells what its connection can still deliver:
    /// that frame and then later ones. So a healthy stream is never mistaken
    /// for a gap, and a gap never waits for room that cannot come.
    pub(crate) async fn push(&self, conn: usize, seq: u64, frame: Frame) -> Result<()> {
        let cost = frame.cost();
        let units = frame.units();
        {
            let mut s = self.state.lock().unwrap();
            ensure!(
                s.conns[conn].last.is_none_or(|last| seq > last),
                "stream frame {seq} is out of order on connection {conn}"
            );
            s.check(seq, &frame)?;
            if frame == Frame::Fin {
                ensure!(s.fin.is_none(), "the stream ended twice");
                s.fin = Some(seq);
            }
            s.conns[conn].waiting = Some(seq);
        }
        self.changed.notify_waiters();
        let mut frame = Some(frame);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let fits = {
                let mut s = self.state.lock().unwrap();
                s.check(seq, frame.as_ref().unwrap())?;
                if seq == s.next {
                    self.store(&mut s, conn, seq, frame.take().unwrap(), cost, None);
                    return Ok(());
                }
                s.held + cost <= self.limit
            };
            if fits {
                tokio::select! {
                    permit = self.budget.shared.clone().acquire_many_owned(units) => {
                        let permit = permit.expect("the budget is never closed");
                        let mut s = self.state.lock().unwrap();
                        s.check(seq, frame.as_ref().unwrap())?;
                        // Room may have gone while waiting; the next frame
                        // is still always taken.
                        if seq == s.next || s.held + cost <= self.limit {
                            self.store(&mut s, conn, seq, frame.take().unwrap(), cost, Some(permit));
                            return Ok(());
                        }
                    }
                    () = &mut changed => {}
                }
            } else {
                changed.await;
            }
        }
    }

    fn store(
        &self,
        s: &mut std::sync::MutexGuard<'_, ReorderState>,
        conn: usize,
        seq: u64,
        frame: Frame,
        cost: usize,
        budget: Option<OwnedSemaphorePermit>,
    ) {
        s.held += cost;
        s.conns[conn].last = Some(seq);
        s.conns[conn].waiting = None;
        s.pending.insert(
            seq,
            Held {
                frame,
                _budget: budget,
            },
        );
        self.changed.notify_waiters();
    }

    /// The next frame in order. Fails once no connection can deliver it:
    /// the peer aborted the stream, or sent frames that skip it.
    pub(crate) async fn pop(&self) -> Result<Frame> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut s = self.state.lock().unwrap();
                let next = s.next;
                if let Some(held) = s.pending.remove(&next) {
                    s.next += 1;
                    s.held -= held.frame.cost();
                    drop(s);
                    self.changed.notify_waiters();
                    return Ok(held.frame);
                }
                if !s.next_can_arrive() {
                    bail!("the peer aborted the stream");
                }
            }
            changed.await;
        }
    }

    pub(crate) fn conn_closed(&self, conn: usize) {
        self.state.lock().unwrap().conns[conn].open = false;
        self.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    fn data(n: u8) -> Frame {
        Frame::Data(vec![n; 10])
    }

    fn reorder(conns: usize, limit: usize) -> Reorder {
        Reorder::new(conns, limit, Budget::new(BUFFER_BUDGET))
    }

    #[tokio::test]
    async fn reorder_delivers_in_seq_order() {
        let r = reorder(2, 1 << 20);
        for (conn, seq) in [(0, 2), (1, 0), (0, 3), (1, 1)] {
            r.push(conn, seq, data(seq as u8)).await.unwrap();
        }
        r.push(0, 4, Frame::Fin).await.unwrap();
        for seq in 0..4 {
            assert_eq!(r.pop().await.unwrap(), data(seq));
        }
        assert_eq!(r.pop().await.unwrap(), Frame::Fin);
    }

    #[tokio::test]
    async fn reorder_rejects_duplicates_and_frames_past_the_end() {
        let r = reorder(2, 1 << 20);
        r.push(0, 1, data(1)).await.unwrap();
        assert!(r.push(1, 1, data(1)).await.is_err());
        r.push(1, 0, data(0)).await.unwrap();
        r.pop().await.unwrap();
        assert!(r.push(1, 0, data(0)).await.is_err());
        r.push(0, 3, Frame::Fin).await.unwrap();
        assert!(r.push(1, 4, data(4)).await.is_err());
        let r = reorder(2, 1 << 20);
        r.push(0, 5, data(5)).await.unwrap();
        assert!(r.push(1, 4, Frame::Fin).await.is_err());
    }

    #[tokio::test]
    async fn a_skipped_frame_aborts_the_stream_even_without_any_room() {
        let r = Reorder::new(1, 1 << 20, Budget::new(0));
        let (pushed, popped) = tokio::join!(
            timeout(Duration::from_millis(100), r.push(0, 1, data(1))),
            timeout(Duration::from_secs(5), r.pop()),
        );
        assert!(pushed.is_err(), "there is no room");
        assert!(
            popped
                .expect("it waits for a frame that cannot come")
                .is_err()
        );
    }

    /// Frames that were fine when they came, and no longer once there is room.
    #[tokio::test]
    async fn frames_that_waited_for_room_are_checked_again() {
        let full = || async {
            let r = reorder(3, 2 * BUDGET_UNIT);
            r.push(0, 1, data(1)).await.unwrap();
            r.push(0, 2, data(2)).await.unwrap();
            r
        };
        let drain = async |r: &Reorder| {
            tokio::time::sleep(Duration::from_millis(50)).await;
            r.push(2, 0, data(0)).await.unwrap();
            for _ in 0..3 {
                r.pop().await.unwrap();
            }
        };
        let r = full().await;
        let (one, two, ()) = tokio::join!(r.push(0, 3, data(3)), r.push(1, 3, data(3)), drain(&r));
        assert!(one.is_ok() != two.is_ok(), "a duplicate got through");

        let r = full().await;
        let late = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            r.push(1, 3, Frame::Fin).await
        };
        let (data, end, ()) = tokio::join!(r.push(0, 5, data(5)), late, drain(&r));
        assert!(data.is_err() || end.is_err(), "data came after the end");
    }

    #[tokio::test]
    async fn seqs_must_increase_on_each_connection() {
        let r = reorder(2, 1 << 20);
        r.push(0, 5, data(5)).await.unwrap();
        let err = r.push(0, 3, data(3)).await.unwrap_err().to_string();
        assert!(err.contains("out of order on connection 0"), "{err}");
        r.push(1, 3, data(3)).await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_no_connection_can_deliver_aborts_the_stream() {
        let r = reorder(2, 1 << 20);
        // Connection 0 is past frame 0; connection 1 may still bring it.
        r.push(0, 1, data(1)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), r.pop()).await.is_err(),
            "frame 0 may still come on connection 1"
        );
        r.conn_closed(1);
        let err = r.pop().await.unwrap_err().to_string();
        assert!(err.contains("aborted"), "{err}");
        // On one connection a skipped frame is final at once.
        let r = reorder(1, 1 << 20);
        r.push(0, 1, data(1)).await.unwrap();
        assert!(r.pop().await.is_err());
    }

    /// The peer fills the buffer with frames after a gap, then keeps
    /// sending: the reader waits for room, and the gap can never fill.
    /// The writer must notice, not wait on a reader that never reads EOF.
    #[tokio::test]
    async fn a_full_buffer_cannot_hide_a_gap() {
        let r = Arc::new(reorder(1, 8192));
        r.push(0, 1, data(1)).await.unwrap();
        r.push(0, 2, data(2)).await.unwrap();
        let stuck = tokio::spawn({
            let r = r.clone();
            async move { r.push(0, 3, data(3)).await }
        });
        let err = timeout(Duration::from_secs(2), r.pop())
            .await
            .expect("the writer must not wait forever")
            .unwrap_err();
        assert!(err.to_string().contains("aborted"), "{err}");
        stuck.abort();
    }

    #[tokio::test]
    async fn a_full_buffer_waits_but_always_takes_the_next_frame() {
        let r = Arc::new(reorder(2, 8192));
        r.push(0, 1, data(1)).await.unwrap();
        r.push(0, 2, data(2)).await.unwrap();
        // Full: frame 3 must wait for room.
        let waiting = tokio::spawn({
            let r = r.clone();
            async move { r.push(0, 3, data(3)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        // Frame 0 is next, so it goes in over the limit.
        timeout(Duration::from_secs(1), r.push(1, 0, data(0)))
            .await
            .unwrap()
            .unwrap();
        for seq in 0..4 {
            assert_eq!(r.pop().await.unwrap(), data(seq));
        }
        waiting.await.unwrap().unwrap();
    }

    /// Many frames striped over several connections through a buffer far
    /// too small to hold them, pushed concurrently while one task drains:
    /// every frame must arrive in order and the stream must never be
    /// mistaken for aborted while a needed frame waits for room. This is
    /// the race behind a false "peer aborted the stream".
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_needed_frame_waiting_for_room_is_not_mistaken_for_a_gap() {
        for _ in 0..20 {
            const K: usize = 4;
            const N: u64 = 4000;
            // Room for only a couple of frames, so most pushes wait.
            let r = Arc::new(reorder(K, 8192));
            let mut pushers = Vec::new();
            for c in 0..K {
                let r = r.clone();
                pushers.push(tokio::spawn(async move {
                    let mut seq = c as u64;
                    while seq < N {
                        r.push(c, seq, data(seq as u8)).await.unwrap();
                        seq += K as u64;
                    }
                }));
            }
            let popper = tokio::spawn({
                let r = r.clone();
                async move {
                    for seq in 0..N {
                        match r.pop().await.unwrap() {
                            Frame::Data(b) => assert_eq!(b, vec![seq as u8; 10]),
                            Frame::Fin => panic!("no fin was sent"),
                        }
                    }
                }
            });
            for p in pushers {
                p.await.unwrap();
            }
            timeout(Duration::from_secs(10), popper)
                .await
                .expect("the stream must not stall or abort")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn every_connection_ending_without_fin_is_an_abort() {
        let r = reorder(2, 1 << 20);
        r.push(0, 0, data(0)).await.unwrap();
        r.push(1, 2, data(2)).await.unwrap();
        r.conn_closed(0);
        r.conn_closed(1);
        assert_eq!(r.pop().await.unwrap(), data(0));
        let err = r.pop().await.unwrap_err();
        assert!(err.to_string().contains("aborted"), "{err}");
    }

    /// Two streams share the process budget: out-of-order frames of one
    /// wait while the other holds it all, but the frame a writer needs next
    /// never waits.
    #[tokio::test]
    async fn streams_share_the_process_budget() {
        let budget = Budget::new(2 * BUDGET_UNIT);
        let a = Arc::new(Reorder::new(2, 1 << 20, budget.clone()));
        let b = Arc::new(Reorder::new(2, 1 << 20, budget));
        a.push(0, 1, data(1)).await.unwrap();
        a.push(0, 2, data(2)).await.unwrap();
        let waiting = tokio::spawn({
            let b = b.clone();
            async move { b.push(0, 1, data(1)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "the budget is spent");
        timeout(Duration::from_secs(1), b.push(1, 0, data(0)))
            .await
            .expect("the next frame never waits for budget")
            .unwrap();
        // Draining stream A hands the budget on.
        a.push(1, 0, data(0)).await.unwrap();
        for seq in 0..3 {
            assert_eq!(a.pop().await.unwrap(), data(seq));
        }
        timeout(Duration::from_secs(1), waiting)
            .await
            .expect("freed budget wakes the waiter")
            .unwrap()
            .unwrap();
        assert_eq!(b.pop().await.unwrap(), data(0));
        assert_eq!(b.pop().await.unwrap(), data(1));
    }

    /// K connected socket pairs, as the two ends of a stream's connections.
    async fn socket_pairs(k: usize) -> (Vec<TcpStream>, Vec<TcpStream>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for _ in 0..k {
            let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
            a.push(c.unwrap());
            b.push(s.unwrap().0);
        }
        (a, b)
    }

    fn conns(sockets: Vec<TcpStream>) -> Vec<Conn> {
        sockets.into_iter().map(Conn::tcp).collect()
    }

    fn budget() -> Budget {
        Budget::new(BUFFER_BUDGET)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stream_striped_over_many_connections_arrives_intact_both_ways() {
        let keys = SessionKeys::derive(&[1u8; 32], &[2u8; 32]);
        for k in [1u32, 3, 8] {
            let (a, b) = socket_pairs(k as usize).await;
            let (app_a, pump_a) = tokio::io::duplex(1 << 16);
            let (app_b, pump_b) = tokio::io::duplex(1 << 16);
            let crypto_a = StreamCrypto::new(&keys, Cipher::Aes256Gcm, 9, k, true);
            let crypto_b = StreamCrypto::new(&keys, Cipher::Aes256Gcm, 9, k, false);
            let (ra, wa) = tokio::io::split(pump_a);
            let (rb, wb) = tokio::io::split(pump_b);
            let side_a = tokio::spawn(pump(ra, wa, conns(a), crypto_a, budget()));
            let side_b = tokio::spawn(pump(rb, wb, conns(b), crypto_b, budget()));
            let up: Vec<u8> = (0..(5 << 20) + 17)
                .map(|i: u32| (i * 7 % 251) as u8)
                .collect();
            let down: Vec<u8> = (0..(3 << 20) + 5)
                .map(|i: u32| (i * 13 % 241) as u8)
                .collect();
            let exchange = |app: tokio::io::DuplexStream, out: Vec<u8>| async move {
                let (mut r, mut w) = tokio::io::split(app);
                let writer = async move {
                    w.write_all(&out).await.unwrap();
                    w.shutdown().await.unwrap();
                };
                let reader = async move {
                    let mut got = Vec::new();
                    r.read_to_end(&mut got).await.unwrap();
                    got
                };
                tokio::join!(writer, reader).1
            };
            let (got_b, got_a) =
                tokio::join!(exchange(app_a, up.clone()), exchange(app_b, down.clone()));
            assert_eq!(got_a, up, "k = {k}");
            assert_eq!(got_b, down, "k = {k}");
            let ta = side_a.await.unwrap().unwrap();
            let tb = side_b.await.unwrap().unwrap();
            assert_eq!((ta.sent, ta.received), (up.len() as u64, down.len() as u64));
            assert_eq!((tb.sent, tb.received), (down.len() as u64, up.len() as u64));
        }
    }

    #[tokio::test]
    async fn a_peer_that_drops_its_connections_aborts_the_stream() {
        let keys = SessionKeys::derive(&[1u8; 32], &[2u8; 32]);
        let (a, b) = socket_pairs(2).await;
        let (app, pump_end) = tokio::io::duplex(1 << 16);
        let (r, w) = tokio::io::split(pump_end);
        let side = tokio::spawn(pump(
            r,
            w,
            conns(a),
            StreamCrypto::new(&keys, Cipher::Aes256Gcm, 1, 2, true),
            budget(),
        ));
        drop(b);
        let err = timeout(Duration::from_secs(5), side)
            .await
            .unwrap()
            .unwrap();
        assert!(err.is_err());
        drop(app);
    }

    /// One side finishes sending early and its peer half-closes at once,
    /// but the peer writes what it got to a slow local socket. The early
    /// side's pump must not return before the peer has written it all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_clean_end_waits_for_the_peer_to_deliver() {
        let keys = SessionKeys::derive(&[1u8; 32], &[2u8; 32]);
        let (a, b) = socket_pairs(2).await;
        let (app_a, pump_a) = tokio::io::duplex(1 << 16);
        let (mut app_b, pump_b) = tokio::io::duplex(1 << 16);
        let (ra, wa) = tokio::io::split(pump_a);
        let (rb, wb) = tokio::io::split(pump_b);
        let side_a = tokio::spawn(pump(
            ra,
            wa,
            conns(a),
            StreamCrypto::new(&keys, Cipher::Aes256Gcm, 1, 2, true),
            budget(),
        ));
        let side_b = tokio::spawn(pump(
            rb,
            wb,
            conns(b),
            StreamCrypto::new(&keys, Cipher::Aes256Gcm, 1, 2, false),
            budget(),
        ));
        let (mut ra, mut wa) = tokio::io::split(app_a);
        let up = vec![7u8; 4 << 20];
        wa.write_all(&up).await.unwrap();
        wa.shutdown().await.unwrap();
        // B's application says nothing and closes its write side at once,
        // then reads slowly.
        app_b.shutdown().await.unwrap();
        let mut got = Vec::new();
        ra.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
        let read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slow = tokio::spawn({
            let read = read.clone();
            async move {
                let mut buf = vec![0u8; 64 << 10];
                loop {
                    match app_b.read(&mut buf).await.unwrap() {
                        0 => break,
                        k => read.fetch_add(k, std::sync::atomic::Ordering::SeqCst),
                    };
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                read.load(std::sync::atomic::Ordering::SeqCst)
            }
        });
        let traffic = timeout(Duration::from_secs(30), side_a)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(traffic.sent, up.len() as u64);
        // Side B has written everything to its application's socket, whose
        // 64 KiB buffer is all that may still be unread.
        let at_end = read.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            at_end + (64 << 10) >= up.len(),
            "side A ended with {} of {} bytes still undelivered",
            up.len() - at_end,
            up.len()
        );
        assert_eq!(slow.await.unwrap(), up.len());
        side_b.await.unwrap().unwrap();
    }

    /// One frame as the peer's writer seals it.
    fn sealed(crypto: &StreamCrypto, k: u64, seq: u64, plaintext: &[u8]) -> Vec<u8> {
        let header = FrameHeader {
            seq,
            kind: FrameKind::Data,
            ct_len: (plaintext.len() + TAG_LEN) as u32,
        }
        .encode();
        let mut buf = [&header[..], plaintext, &[0u8; TAG_LEN]].concat();
        crypto.send[0]
            .seal(
                k,
                &frame_aad(&crypto.session_id, &header),
                &mut buf[FRAME_HEADER_LEN..],
            )
            .unwrap();
        buf
    }

    /// A pump whose peer sends 1 MiB and then drops its connection, so the
    /// pump aborts right after writing the last of it to the application.
    /// Returns what the application's read ended with.
    async fn abort_after_a_download() -> Result<std::io::Error, String> {
        let keys = SessionKeys::derive(&[1u8; 32], &[2u8; 32]);
        let (mut app, local) = {
            let (a, b) = socket_pairs(1).await;
            (a.into_iter().next().unwrap(), b.into_iter().next().unwrap())
        };
        let (ours, mut theirs) = socket_pairs(1).await;
        let guard = ResetGuard::new(&local);
        let crypto = StreamCrypto::new(&keys, Cipher::Aes256Gcm, 1, 1, true);
        let pumping = tokio::spawn(pump_tcp(local, guard, conns(ours), crypto, budget()));
        let peer = StreamCrypto::new(&keys, Cipher::Aes256Gcm, 1, 1, false);
        let sending = tokio::spawn(async move {
            for k in 0..16 {
                let frame = sealed(&peer, k, k, &vec![k as u8; FRAME_MAX]);
                theirs[0].write_all(&frame).await.unwrap();
            }
        });
        let mut got = Vec::new();
        let read = timeout(Duration::from_secs(10), app.read_to_end(&mut got)).await;
        sending.await.unwrap();
        let ended = match read {
            Err(_) => Err(format!("no reset after {} bytes", got.len())),
            Ok(Ok(n)) => Err(format!("a clean end after {n} bytes")),
            Ok(Err(e)) => Ok(e),
        };
        assert!(pumping.await.unwrap().is_err());
        ended
    }

    /// Streams that abort right after writing to their application, while
    /// its kernel may still owe an ACK for the last data, as when a target
    /// resets mid-download. Each application must see its reset rather
    /// than wait forever. Many run at once, since the reset is lost only
    /// when it reaches the application's kernel before that ACK goes out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_abort_right_after_data_still_resets_the_local_connection() {
        for round in 0..4 {
            let streams: Vec<_> = (0..32)
                .map(|_| tokio::spawn(abort_after_a_download()))
                .collect();
            for (i, s) in streams.into_iter().enumerate() {
                let err = s
                    .await
                    .unwrap()
                    .unwrap_or_else(|why| panic!("round {round}, stream {i}: {why}"));
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            }
        }
    }
}
