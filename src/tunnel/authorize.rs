//! Who may do what, asked at run time: the [`Authorize`] trait, and the
//! asker that bounds, times, and remembers the questions.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::{Instant, timeout};

use super::conn::Origin;
use super::spec::{Permits, Policy};
use crate::keys::PublicKey;

/// What a server asks its [`Authorize`].
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct Question {
    /// The client's key, which the answer is about.
    pub key: PublicKey,
    /// Where the connection that raised the question comes from. It is for
    /// logs and for limits on how often somebody asks: an answer counts for
    /// every connection with the key, and [`Questions`] may have it
    /// remembered for them.
    pub from: Origin,
}

impl Question {
    /// For calling an [`Authorize`] in its tests.
    pub fn new(key: PublicKey, from: impl Into<Origin>) -> Self {
        Question {
            key,
            from: from.into(),
        }
    }
}

/// Says what a client key may do on a [`TunnelServer`](super::TunnelServer).
///
/// The server asks in the handshake, before it sends anything, and about
/// live sessions as [`Questions`] and [`ServerHandle`](super::ServerHandle)
/// say. By then the client has proven neither that it is live nor that the
/// connection is new, so an answer must not have side effects.
///
/// - `Ok(Some(permits))`: the key may come in, and do that much.
/// - `Ok(None)`: it may not. Live sessions of the key end at once.
/// - `Err(_)`: nobody knows right now. Nobody new gets in, and live
///   sessions keep what they have for up to [`Questions::grace`].
///
/// [`Policy`] is the implementation for a fixed list. A list in memory that
/// changes:
///
/// ```
/// use std::collections::HashMap;
/// use std::sync::Mutex;
///
/// use mjolnir::PublicKey;
/// use mjolnir::tunnel::{Authorize, Permits, Question};
///
/// #[derive(Default)]
/// struct Guests(Mutex<HashMap<PublicKey, Permits>>);
///
/// impl Authorize for Guests {
///     async fn permits(&self, question: Question) -> anyhow::Result<Option<Permits>> {
///         Ok(self.0.lock().unwrap().get(&question.key).cloned())
///     }
/// }
/// ```
///
/// Answers from somewhere else, where asking can fail:
///
/// ```
/// use mjolnir::tunnel::{Authorize, Permits, Question};
///
/// struct Remote {
///     // An HTTP client, a base URL, a secret.
/// }
///
/// impl Remote {
///     /// The ports `key` may open.
///     async fn ports(&self, key: &str) -> anyhow::Result<Vec<u16>> {
/// #       let _ = key;
/// #       Ok(vec![4000])
///         // ...
///     }
/// }
///
/// impl Authorize for Remote {
///     async fn permits(&self, question: Question) -> anyhow::Result<Option<Permits>> {
///         let ports = self.ports(&question.key.to_string()).await?;
///         if ports.is_empty() {
///             return Ok(None);
///         }
///         let open = ports.iter().map(|port| format!("127.0.0.1:{port}").parse());
///         let mut permits = Permits::default();
///         permits.open = open.collect::<Result<_, _>>()?;
///         Ok(Some(permits))
///     }
/// }
/// ```
pub trait Authorize: Send + Sync + 'static {
    fn permits(&self, question: Question) -> impl Future<Output = Result<Option<Permits>>> + Send;
}

impl Authorize for Policy {
    async fn permits(&self, Question { key, .. }: Question) -> Result<Option<Permits>> {
        Ok(self.keys().contains(&key).then(|| self.for_key(&key)))
    }
}

/// So whoever changes the answers can keep a handle on them.
impl<A: Authorize> Authorize for Arc<A> {
    fn permits(&self, question: Question) -> impl Future<Output = Result<Option<Permits>>> + Send {
        A::permits(self, question)
    }
}

type Asked<'a> = Pin<Box<dyn Future<Output = Result<Option<Permits>>> + Send + 'a>>;

trait Erased: Send + Sync {
    fn permits(&self, question: Question) -> Asked<'_>;
}

impl<A: Authorize> Erased for A {
    fn permits(&self, question: Question) -> Asked<'_> {
        Box::pin(Authorize::permits(self, question))
    }
}

/// Any [`Authorize`], as [`ServerConfig`](super::ServerConfig) holds it.
#[derive(Clone)]
pub struct Authorizer(Arc<dyn Erased>);

impl Authorizer {
    pub fn new(authorize: impl Authorize) -> Self {
        Authorizer(Arc::new(authorize))
    }
}

/// When a server asks its [`Authorize`], and how long an answer counts.
///
/// The defaults suit answers from memory: every handshake asks, nothing is
/// remembered, and a live session is asked about only when
/// [`ServerHandle`](super::ServerHandle) says so. For answers over a
/// network:
///
/// ```
/// use std::time::Duration;
/// use mjolnir::tunnel::Questions;
///
/// let mut questions = Questions::default();
/// questions.keep_allowed = Duration::from_secs(15);
/// questions.keep_refused = Duration::from_secs(5);
/// questions.again = Some(Duration::from_secs(15));
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Questions {
    /// Questions open at once about keys that want in; more of them wait.
    /// Live sessions have as many of their own, so a flood of strangers
    /// does not hold up what ends a session.
    pub at_once: usize,
    /// A question without an answer by then has failed, the wait for its
    /// turn included. A handshake as a whole has 10 seconds.
    pub deadline: Duration,
    /// How long a handshake takes an earlier answer that let the key in.
    pub keep_allowed: Duration,
    /// How long a handshake takes an earlier answer that did not.
    pub keep_refused: Duration,
    /// Ask about the key of every live session this long after the last
    /// answer, at least 10 ms.
    pub again: Option<Duration>,
    /// How long a live session goes on once asking about it fails. It is
    /// asked about again every [`Questions::again`], or every 10 seconds if
    /// that is longer.
    pub grace: Duration,
}

impl Default for Questions {
    fn default() -> Self {
        Questions {
            at_once: 32,
            deadline: Duration::from_secs(5),
            keep_allowed: Duration::ZERO,
            keep_refused: Duration::ZERO,
            again: None,
            grace: Duration::from_secs(600),
        }
    }
}

/// The longest wait before a failed question about a live session is asked
/// again.
const RETRY: Duration = Duration::from_secs(10);
/// The shortest time between two questions about one live session.
const AGAIN_MIN: Duration = Duration::from_millis(10);
/// Answers remembered at once. A flood of unknown keys fills this, and then
/// each further answer serves only the one who asked.
const MAX_KEPT: usize = 4096;

impl Questions {
    /// When to ask about a live session next, after an answer to a question
    /// asked at `asked`.
    pub(super) fn next(&self, asked: Instant) -> Option<Instant> {
        asked.checked_add(self.again?.max(AGAIN_MIN))
    }

    /// The same after a question that failed just now, as all have since
    /// `failing`. `None` if the session has used up its grace.
    pub(super) fn retry(&self, failing: Instant) -> Option<Instant> {
        let now = Instant::now();
        let next = now
            + self
                .again
                .map_or(RETRY, |again| again.clamp(AGAIN_MIN, RETRY));
        match failing.checked_add(self.grace) {
            Some(until) if now >= until => None,
            Some(until) => Some(next.min(until)),
            None => Some(next),
        }
    }
}

/// An answer, and when its question was asked.
#[derive(Clone, Debug)]
pub(super) struct Answer {
    pub permits: Option<Permits>,
    pub asked: Instant,
}

/// A client key from the moment the server asks about it to the end of its
/// session, for a [`ServerHandle`](super::ServerHandle) and a refusal to
/// reach.
pub(super) struct Live {
    pub key: PublicKey,
    from: Origin,
    /// Signalled to ask again. Kept until the session is there to hear it.
    pub recheck: Notify,
    /// Signalled to end the session, likewise.
    pub end: Notify,
    /// Becomes true when any question about the key is answered with no.
    pub refused: watch::Sender<bool>,
}

impl Live {
    pub fn new(key: PublicKey, from: Origin) -> Self {
        Live {
            key,
            from,
            recheck: Notify::new(),
            end: Notify::new(),
            refused: watch::Sender::new(false),
        }
    }
}

#[derive(Default)]
struct Kept {
    answers: HashMap<PublicKey, Answer>,
    /// Counts what was forgotten, so an answer to a question from before
    /// that is not kept.
    forgotten: u64,
}

pub(super) struct Asker {
    authorizer: Authorizer,
    pub questions: Questions,
    strangers: Semaphore,
    live: Semaphore,
    kept: Mutex<Kept>,
    /// Every key that is being asked about or has a session. Locked after
    /// `kept` where both are.
    pub lives: Mutex<HashMap<u64, Arc<Live>>>,
}

impl Asker {
    pub fn new(authorizer: Authorizer, questions: Questions) -> Self {
        let at_once = questions.at_once.clamp(1, Semaphore::MAX_PERMITS);
        Asker {
            authorizer,
            questions,
            strangers: Semaphore::new(at_once),
            live: Semaphore::new(at_once),
            kept: Mutex::default(),
            lives: Mutex::default(),
        }
    }

    /// About a key that wants in. An answer may be one that was kept.
    pub async fn stranger(&self, live: &Live) -> Result<Answer> {
        if let Some(answer) = self.kept(&live.key) {
            return Ok(answer);
        }
        self.within_deadline(async {
            let _turn = self.strangers.acquire().await?;
            // Others with this key may have asked in the meantime.
            match self.kept(&live.key) {
                Some(answer) => Ok(answer),
                None => self.ask(live).await,
            }
        })
        .await
    }

    /// About the key of a live session.
    pub async fn live(&self, live: &Live) -> Result<Answer> {
        self.within_deadline(async {
            let _turn = self.live.acquire().await?;
            self.ask(live).await
        })
        .await
    }

    async fn within_deadline(&self, ask: impl Future<Output = Result<Answer>>) -> Result<Answer> {
        let deadline = self.questions.deadline;
        timeout(deadline, ask)
            .await
            .map_err(|_| anyhow!("no answer within {deadline:?}"))?
    }

    async fn ask(&self, live: &Live) -> Result<Answer> {
        let forgotten = self.kept.lock().unwrap().forgotten;
        let asked = Instant::now();
        let question = Question::new(live.key, live.from.clone());
        let permits = self.authorizer.0.permits(question).await?;
        Ok(self.settle(live, Answer { permits, asked }, forgotten))
    }

    fn counts(&self, answer: &Answer) -> bool {
        let keep = match answer.permits {
            Some(_) => self.questions.keep_allowed,
            None => self.questions.keep_refused,
        };
        answer.asked.elapsed() < keep
    }

    fn kept(&self, key: &PublicKey) -> Option<Answer> {
        let kept = self.kept.lock().unwrap();
        kept.answers.get(key).filter(|a| self.counts(a)).cloned()
    }

    /// Makes an answer count for everyone with the key, and returns what it
    /// comes to for the one who asked. A no takes back every yes that was
    /// asked for before it came, those still on their way included.
    fn settle(&self, live: &Live, answer: Answer, forgotten: u64) -> Answer {
        let key = live.key;
        // Held throughout, so nobody finds a kept yes after the no was told.
        let mut kept = self.kept.lock().unwrap();
        let newer = if answer.permits.is_none() {
            for other in self.lives.lock().unwrap().values() {
                if other.key == key {
                    other.refused.send_replace(true);
                }
            }
            kept.answers.remove(&key);
            false
        } else if *live.refused.borrow() {
            return Answer {
                permits: None,
                ..answer
            };
        } else {
            let other = kept.answers.get(&key);
            other.is_some_and(|other| other.asked > answer.asked)
        };
        if kept.forgotten != forgotten || newer {
            return answer;
        }
        // Whatever it says, it replaces an answer that said otherwise.
        kept.answers.remove(&key);
        if !self.counts(&answer) {
            return answer;
        }
        if kept.answers.len() >= MAX_KEPT {
            kept.answers.retain(|_, answer| self.counts(answer));
        }
        if kept.answers.len() < MAX_KEPT {
            kept.answers.insert(key, answer.clone());
        }
        answer
    }

    /// Drops what was answered about `key`, or about every key.
    pub fn forget(&self, key: Option<&PublicKey>) {
        let mut kept = self.kept.lock().unwrap();
        kept.forgotten += 1;
        match key {
            Some(key) => drop(kept.answers.remove(key)),
            None => kept.answers.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use tokio::time::{advance, sleep};

    /// Lets in the keys on its list, after a while, and counts.
    #[derive(Default)]
    struct Slow {
        allowed: Mutex<Vec<PublicKey>>,
        asked: AtomicUsize,
        open: AtomicUsize,
        most_open: AtomicUsize,
    }

    impl Authorize for Slow {
        async fn permits(&self, Question { key, .. }: Question) -> Result<Option<Permits>> {
            self.asked.fetch_add(1, Relaxed);
            let open = self.open.fetch_add(1, Relaxed) + 1;
            self.most_open.fetch_max(open, Relaxed);
            let allowed = self.allowed.lock().unwrap().contains(&key);
            sleep(Duration::from_millis(100)).await;
            self.open.fetch_sub(1, Relaxed);
            Ok(allowed.then(Permits::default))
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn from(key: PublicKey) -> Live {
        Live::new(key, Origin::named("test"))
    }

    fn key() -> PublicKey {
        PrivateKey::generate().public_key()
    }

    fn asker(questions: Questions) -> (Arc<Slow>, Arc<Asker>) {
        let slow = Arc::new(Slow::default());
        let asker = Asker::new(Authorizer::new(slow.clone()), questions);
        (slow, Arc::new(asker))
    }

    #[tokio::test(start_paused = true)]
    async fn answers_are_kept_as_long_as_their_kind_is() {
        let (slow, asker) = asker(Questions {
            keep_allowed: secs(15),
            keep_refused: secs(5),
            ..Questions::default()
        });
        let (friend, stranger) = (key(), key());
        slow.allowed.lock().unwrap().push(friend);
        for _ in 0..3 {
            assert!(
                asker
                    .stranger(&from(friend))
                    .await
                    .unwrap()
                    .permits
                    .is_some()
            );
            assert!(
                asker
                    .stranger(&from(stranger))
                    .await
                    .unwrap()
                    .permits
                    .is_none()
            );
        }
        assert_eq!(slow.asked.load(Relaxed), 2);
        advance(secs(6)).await;
        asker.stranger(&from(friend)).await.unwrap();
        assert_eq!(slow.asked.load(Relaxed), 2, "an allowed key is kept longer");
        asker.stranger(&from(stranger)).await.unwrap();
        assert_eq!(slow.asked.load(Relaxed), 3);
        // A question about a live session is a new one, and its answer
        // replaces the kept one.
        slow.allowed.lock().unwrap().clear();
        assert!(asker.live(&from(friend)).await.unwrap().permits.is_none());
        assert!(
            asker
                .stranger(&from(friend))
                .await
                .unwrap()
                .permits
                .is_none()
        );
        assert_eq!(slow.asked.load(Relaxed), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_from_before_it_was_forgotten_is_not_kept() {
        let (slow, asker) = asker(Questions {
            keep_allowed: secs(15),
            ..Questions::default()
        });
        let friend = key();
        slow.allowed.lock().unwrap().push(friend);
        let early = tokio::spawn({
            let asker = asker.clone();
            async move { asker.stranger(&from(friend)).await }
        });
        sleep(Duration::from_millis(50)).await;
        slow.allowed.lock().unwrap().clear();
        asker.forget(Some(&friend));
        assert!(early.await.unwrap().unwrap().permits.is_some());
        assert!(
            asker
                .stranger(&from(friend))
                .await
                .unwrap()
                .permits
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_no_reaches_everyone_with_the_key() {
        let (slow, asker) = asker(Questions {
            keep_allowed: secs(15),
            ..Questions::default()
        });
        let (guest, other) = (key(), key());
        slow.allowed.lock().unwrap().extend([guest, other]);
        let lives = [guest, guest, guest, other].map(|key| Arc::new(from(key)));
        for (id, live) in lives.iter().enumerate() {
            asker.lives.lock().unwrap().insert(id as u64, live.clone());
        }
        let [first, second, late, other] = lives;
        slow.allowed.lock().unwrap().clear();
        let refusing = tokio::spawn({
            let asker = asker.clone();
            async move { asker.live(&first).await }
        });
        sleep(Duration::from_millis(50)).await;
        // Its yes comes after that no, but was asked for before.
        slow.allowed.lock().unwrap().push(guest);
        let allowing = tokio::spawn({
            let asker = asker.clone();
            async move { asker.stranger(&late).await }
        });
        assert!(refusing.await.unwrap().unwrap().permits.is_none());
        assert!(*second.refused.borrow());
        assert!(!*other.refused.borrow());
        assert!(allowing.await.unwrap().unwrap().permits.is_none());
        // Nor was that yes kept for the next one.
        assert!(asker.kept(&guest).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_waits_its_turn_and_asks_once_per_key() {
        let (slow, asker) = asker(Questions {
            at_once: 2,
            keep_refused: secs(5),
            ..Questions::default()
        });
        let keys: Vec<_> = (0..10).map(|_| key()).collect();
        let flood: Vec<_> = (0..100)
            .map(|i| {
                let (asker, key) = (asker.clone(), keys[i / 10]);
                tokio::spawn(async move { asker.stranger(&from(key)).await })
            })
            .collect();
        // Live sessions don't queue behind it.
        let asked = Instant::now();
        asker.live(&from(key())).await.unwrap();
        assert!(asked.elapsed() < Duration::from_millis(150));
        for one in flood {
            assert!(one.await.unwrap().unwrap().permits.is_none());
        }
        assert!(slow.most_open.load(Relaxed) <= 3);
        // Two at once may ask about the same key before either knows.
        assert!(slow.asked.load(Relaxed) <= 21, "{:?}", slow.asked);
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_remembered_is_bounded() {
        let (_, asker) = asker(Questions {
            keep_refused: secs(5),
            ..Questions::default()
        });
        let answer = || Answer {
            permits: None,
            asked: Instant::now(),
        };
        for i in 0..MAX_KEPT as u32 + 10 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            asker.settle(&from(PublicKey(key)), answer(), 0);
        }
        assert_eq!(asker.kept.lock().unwrap().answers.len(), MAX_KEPT);
        advance(secs(6)).await;
        asker.settle(&from(key()), answer(), 0);
        assert_eq!(asker.kept.lock().unwrap().answers.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_has_a_deadline() {
        struct Silent;
        impl Authorize for Silent {
            async fn permits(&self, _: Question) -> Result<Option<Permits>> {
                std::future::pending().await
            }
        }
        let asker = Asker::new(Authorizer::new(Silent), Questions::default());
        let asked = Instant::now();
        let err = asker.stranger(&from(key())).await.unwrap_err();
        assert_eq!(err.to_string(), "no answer within 5s");
        assert_eq!(asked.elapsed(), secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_questions_are_retried_until_the_grace_is_over() {
        let questions = Questions {
            again: Some(secs(60)),
            grace: secs(25),
            ..Questions::default()
        };
        let failing = Instant::now();
        let mut asked = Vec::new();
        while let Some(next) = questions.retry(failing) {
            tokio::time::sleep_until(next).await;
            asked.push(failing.elapsed().as_secs());
        }
        assert_eq!(asked, [10, 20, 25]);
        let forever = Questions {
            grace: Duration::MAX,
            ..questions
        };
        assert!(forever.retry(failing).is_some());
    }
}
