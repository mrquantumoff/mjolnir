//! Hides when a user types, and what the size of the traffic would say
//! about it. The pauses between keys tell a listener about the text and the
//! typist, and a password prompt shows by keys without an echo.
//!
//! While the user types, the client sends one frame per interval, all of
//! one size, with whatever was typed since the last or with nothing. It
//! goes on for a random while after the last key. The server answers each
//! such frame with exactly one of its own, also all of one size, a fixed
//! delay later, with whatever the program wrote by then or with nothing.
//! So a listener sees that somebody types, and for how long, but not which
//! frames carry a key or an echo.
//!
//! What is too large for this shows: it takes a larger frame, or, such as a
//! long paste or a redrawn screen, goes out at once.

use std::collections::VecDeque;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at, sleep_until};

use super::proto::{FRAME_HEADER_LEN, FRAME_MAX, FrameKind, PADDED_MAX};
use super::pump::{Done, Outgoing};
use crate::crypto::TAG_LEN;

/// Which side of a covered terminal a pump is, and the time between the
/// client's frames.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Cover {
    /// The client: its local side is what the user types.
    Typed(Duration),
    /// The server: its local side is what the program writes.
    #[cfg_attr(not(unix), allow(dead_code))]
    Echoed(Duration),
}

/// Plaintext sizes of a frame with keys and of one with an echo. A longer
/// one doubles in size until it fits.
const TYPED: usize = 64;
const ECHOED: usize = 256;
/// Most typed bytes that still count as typing.
const TYPED_MAX: usize = 256 - LEN;
const ECHOED_MAX: usize = PADDED_MAX - LEN;
/// The length in front of a padded frame's data.
const LEN: usize = 2;

/// How long the frames go on after the last key, plus up to `LINGER_MORE`.
const LINGER: Duration = Duration::from_millis(1024);
const LINGER_MORE: u16 = 2048;
/// How long the server gives the program to echo before it answers.
const ECHO_WAIT: Duration = Duration::from_millis(5);
/// Answers the server owes at most. A client that asks for more while its
/// connection takes nothing goes without.
pub(crate) const MAX_OWED: usize = 64;

/// `data` as the plaintext of a padded frame of at least `size` bytes.
fn pad(data: &[u8], mut size: usize) -> Vec<u8> {
    while size < LEN + data.len() {
        size *= 2;
    }
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + size + TAG_LEN);
    buf.resize(FRAME_HEADER_LEN, 0);
    buf.extend((data.len() as u16).to_be_bytes());
    buf.extend(data);
    buf.resize(FRAME_HEADER_LEN + size + TAG_LEN, 0);
    buf
}

/// The data in a padded frame's plaintext.
pub(crate) fn unpad(mut body: Vec<u8>) -> Result<Vec<u8>> {
    let (len, rest) = body.split_first_chunk().context("padded frame too short")?;
    let len = usize::from(u16::from_be_bytes(*len));
    ensure!(len <= rest.len(), "padded frame shorter than its data");
    body.truncate(LEN + len);
    body.drain(..LEN);
    Ok(body)
}

/// Numbers frames and queues them for the connections.
struct Out {
    tx: mpsc::Sender<Outgoing>,
    seq: u64,
    sent: u64,
}

impl Out {
    fn new(tx: mpsc::Sender<Outgoing>) -> Self {
        Out {
            tx,
            seq: 0,
            sent: 0,
        }
    }

    async fn send(&mut self, kind: FrameKind, buf: Vec<u8>, data: usize) -> Result<()> {
        let seq = self.seq;
        self.seq += 1;
        self.sent += data as u64;
        let sent = self.tx.send(Outgoing { seq, kind, buf }).await;
        sent.map_err(|_| anyhow!("every stream connection failed"))
    }

    /// Everything in `held`, which may be nothing, in one padded frame.
    async fn padded(&mut self, held: &mut Vec<u8>, size: usize) -> Result<()> {
        let frame = pad(held, size);
        let data = held.len();
        held.clear();
        self.send(FrameKind::Padded, frame, data).await
    }

    /// The `n` bytes read into `buf`, as they are.
    async fn plain(&mut self, buf: &mut Vec<u8>, n: usize) -> Result<()> {
        let mut full = std::mem::replace(buf, room());
        full.truncate(FRAME_HEADER_LEN + n + TAG_LEN);
        self.send(FrameKind::Data, full, n).await
    }

    async fn end(mut self) -> Result<Done> {
        let empty = vec![0; FRAME_HEADER_LEN + TAG_LEN];
        self.send(FrameKind::Fin, empty, 0).await?;
        Ok(Done::LocalRead(self.sent))
    }
}

/// Space for one frame of any size.
fn room() -> Vec<u8> {
    vec![0; FRAME_HEADER_LEN + FRAME_MAX + TAG_LEN]
}

async fn read(local: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> Result<usize> {
    local
        .read(&mut buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + FRAME_MAX])
        .await
        .context("reading the local connection")
}

/// Sends what the user types.
pub(crate) async fn read_typed(
    mut local: impl AsyncRead + Unpin,
    tx: mpsc::Sender<Outgoing>,
    every: Duration,
) -> Result<Done> {
    let mut out = Out::new(tx);
    let mut buf = room();
    let mut held = Vec::new();
    // The clock the frames go by while the user types, and until when.
    let mut typing: Option<(Interval, Instant)> = None;
    loop {
        let tick = async {
            match &mut typing {
                Some((ticks, _)) => ticks.tick().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            now = tick => {
                out.padded(&mut held, TYPED).await?;
                typing = typing.filter(|(_, until)| now < *until);
            }
            n = read(&mut local, &mut buf) => {
                let n = n?;
                if n == 0 {
                    if !held.is_empty() {
                        out.padded(&mut held, TYPED).await?;
                    }
                    return out.end().await;
                }
                if held.len() + n > TYPED_MAX {
                    if !held.is_empty() {
                        out.padded(&mut held, TYPED).await?;
                    }
                    out.plain(&mut buf, n).await?;
                    continue;
                }
                held.extend(&buf[FRAME_HEADER_LEN..][..n]);
                let now = Instant::now();
                let until = now + linger()?;
                match &mut typing {
                    Some((_, end)) => *end = until,
                    None => {
                        out.padded(&mut held, TYPED).await?;
                        let mut ticks = interval_at(now + every, every);
                        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
                        typing = Some((ticks, until));
                    }
                }
            }
        }
    }
}

fn linger() -> Result<Duration> {
    let mut random = [0; 2];
    getrandom::fill(&mut random).map_err(|e| anyhow!("OS random number generator: {e}"))?;
    let more = u16::from_ne_bytes(random) % LINGER_MORE;
    Ok(LINGER + Duration::from_millis(more.into()))
}

/// Sends what the program writes. `asked` brings the time each padded frame
/// of the client's arrived.
pub(crate) async fn read_echoed(
    mut local: impl AsyncRead + Unpin,
    tx: mpsc::Sender<Outgoing>,
    mut asked: mpsc::Receiver<Instant>,
    every: Duration,
) -> Result<Done> {
    // Without a frame for this long, the client stopped or the link stalls,
    // and output waits no longer.
    let lapse = every * 3 + Duration::from_millis(50);
    let mut out = Out::new(tx);
    let mut buf = room();
    let mut held = Vec::new();
    let mut owed = VecDeque::new();
    let mut until = Instant::now();
    loop {
        let answer = owed.front().copied();
        tokio::select! {
            // The key that caused an echo counts before the echo.
            biased;
            Some(at) = asked.recv(), if owed.len() < MAX_OWED => {
                owed.push_back(at + ECHO_WAIT);
                until = at + lapse;
            }
            () = sleep_until(answer.unwrap_or(until)), if answer.is_some() => {
                owed.pop_front();
                out.padded(&mut held, ECHOED).await?;
            }
            () = sleep_until(until), if answer.is_none() && !held.is_empty() => {
                out.padded(&mut held, ECHOED).await?;
            }
            n = read(&mut local, &mut buf) => {
                let n = n?;
                let end = n == 0;
                let covered = Instant::now() < until && held.len() + n <= ECHOED_MAX;
                if covered && !end {
                    held.extend(&buf[FRAME_HEADER_LEN..][..n]);
                    continue;
                }
                if !held.is_empty() {
                    out.padded(&mut held, ECHOED).await?;
                }
                if end {
                    return out.end().await;
                }
                out.plain(&mut buf, n).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, DuplexStream};
    use tokio::time::{sleep, timeout};

    use super::*;

    const EVERY: Duration = Duration::from_millis(20);

    /// What a listener sees of a frame, and the data it does not see.
    #[derive(Debug, PartialEq)]
    struct Seen {
        at: Duration,
        kind: FrameKind,
        size: usize,
        data: Vec<u8>,
    }

    /// Runs `act` on the local side and collects the frames, for 6 s.
    async fn frames<F: Future<Output = Result<Done>> + Send + 'static>(
        reader: impl FnOnce(DuplexStream, mpsc::Sender<Outgoing>) -> F,
        act: impl AsyncFnOnce(DuplexStream),
    ) -> Vec<Seen> {
        let (ours, local) = tokio::io::duplex(1 << 20);
        let (tx, mut rx) = mpsc::channel(8);
        let start = Instant::now();
        tokio::spawn(reader(local, tx));
        let mut seen = Vec::new();
        let collect = async {
            while let Some(Outgoing { kind, buf, .. }) = rx.recv().await {
                let plain = buf[FRAME_HEADER_LEN..buf.len() - TAG_LEN].to_vec();
                let size = plain.len();
                let data = match kind {
                    FrameKind::Padded => unpad(plain).unwrap(),
                    _ => plain,
                };
                let at = start.elapsed();
                seen.push(Seen {
                    at,
                    kind,
                    size,
                    data,
                });
            }
        };
        let _ = timeout(Duration::from_secs(6), async {
            tokio::join!(act(ours), collect)
        })
        .await;
        seen
    }

    fn data(seen: &[Seen]) -> Vec<u8> {
        seen.iter().flat_map(|s| s.data.clone()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn keys_do_not_show_among_the_frames() {
        let seen = frames(
            |local, tx| read_typed(local, tx, EVERY),
            async |mut keys| {
                for (key, pause) in [("p", 33), ("a", 71), ("\x1b[A", 5), ("s", 300), ("s", 0)] {
                    keys.write_all(key.as_bytes()).await.unwrap();
                    sleep(Duration::from_millis(pause)).await;
                }
                std::future::pending::<()>().await;
                drop(keys);
            },
        )
        .await;
        assert_eq!(data(&seen), b"pa\x1b[Ass");
        // At least a second after the last key, and not forever.
        assert!((70..200).contains(&seen.len()), "{}", seen.len());
        for (i, frame) in seen.iter().enumerate() {
            assert_eq!((frame.kind, frame.size), (FrameKind::Padded, TYPED));
            assert_eq!(frame.at, EVERY * i as u32, "frame {i}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_paste_goes_out_at_once() {
        let paste = vec![b'x'; 200_000];
        let sent = paste.clone();
        let seen = frames(
            |local, tx| read_typed(local, tx, EVERY),
            async |mut keys| {
                keys.write_all(b"i").await.unwrap();
                sleep(Duration::from_millis(1)).await;
                keys.write_all(b"j").await.unwrap();
                sleep(Duration::from_millis(1)).await;
                keys.write_all(&sent).await.unwrap();
            },
        )
        .await;
        assert_eq!(data(&seen), [b"ij", &paste[..]].concat());
        assert!(seen.last().unwrap().at < EVERY);
        assert_eq!(seen.last().unwrap().kind, FrameKind::Fin);
    }

    #[tokio::test(start_paused = true)]
    async fn every_frame_gets_one_answer_with_or_without_an_echo() {
        let (asks, asked) = mpsc::channel(MAX_OWED);
        let seen = frames(
            move |local, tx| read_echoed(local, tx, asked, EVERY),
            async |mut program| {
                for i in 0..20 {
                    asks.send(Instant::now()).await.unwrap();
                    // Some keys echo quickly, some late, and some never.
                    match i % 4 {
                        0 => program.write_all(b"fast").await.unwrap(),
                        1 => {
                            sleep(Duration::from_millis(9)).await;
                            program.write_all(b"late").await.unwrap();
                            sleep(Duration::from_millis(11)).await;
                            continue;
                        }
                        _ => {}
                    }
                    sleep(EVERY).await;
                }
                sleep(Duration::from_secs(1)).await;
            },
        )
        .await;
        assert_eq!(data(&seen), b"fastlate".repeat(5));
        assert_eq!(seen.last().unwrap().kind, FrameKind::Fin);
        assert_eq!(seen.len(), 21);
        for (i, frame) in seen.iter().take(20).enumerate() {
            assert_eq!((frame.kind, frame.size), (FrameKind::Padded, ECHOED));
            assert_eq!(frame.at, EVERY * i as u32 + ECHO_WAIT, "frame {i}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn output_waits_only_while_the_user_types() {
        let (asks, asked) = mpsc::channel(MAX_OWED);
        let seen = frames(
            move |local, tx| read_echoed(local, tx, asked, EVERY),
            async |mut program| {
                program.write_all(b"before").await.unwrap();
                sleep(Duration::from_millis(500)).await;
                asks.send(Instant::now()).await.unwrap();
                sleep(Duration::from_millis(10)).await;
                program.write_all(b"held").await.unwrap();
                sleep(Duration::from_millis(490)).await;
                asks.send(Instant::now()).await.unwrap();
                program.write_all(&[b'x'; 5000]).await.unwrap();
                sleep(Duration::from_millis(500)).await;
            },
        )
        .await;
        let ms = |s: &Seen| (s.at.as_millis(), s.data.len());
        assert_eq!(
            seen.iter().map(ms).collect::<Vec<_>>(),
            [
                (0, 6),
                (505, 0),
                (610, 4),
                (1000, 5000),
                (1005, 0),
                (1500, 0)
            ]
        );
    }

    #[test]
    fn padding_comes_off_and_bad_padding_is_refused() {
        for n in [0, 1, TYPED - LEN, TYPED - LEN + 1, ECHOED_MAX] {
            let data = vec![7; n];
            let frame = pad(&data, TYPED);
            let plain = frame[FRAME_HEADER_LEN..frame.len() - TAG_LEN].to_vec();
            assert!(plain.len().is_power_of_two() && plain.len() <= PADDED_MAX);
            assert_eq!(unpad(plain).unwrap(), data);
        }
        assert!(unpad(vec![0]).is_err());
        assert!(unpad(vec![0, 3, 1, 1]).is_err());
    }
}
