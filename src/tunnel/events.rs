//! What a tunnel has to say while it runs.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use super::conn::Origin;
use super::error::ErrorKind;
use crate::keys::PublicKey;

/// Something a tunnel server or client reports. Its `Display` is the line
/// the CLI logs, without the program's name in front, and may name full
/// keys, addresses, and targets.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Server: a session is up.
    #[non_exhaustive]
    SessionUp { from: Origin, key: PublicKey },
    /// Server: it is over, with an error unless the client closed it.
    #[non_exhaustive]
    SessionEnded {
        from: Origin,
        key: PublicKey,
        error: Option<String>,
    },
    /// Server: a key got no session.
    #[non_exhaustive]
    Refused {
        from: Origin,
        key: PublicKey,
        why: Refusal,
    },
    /// Server: a connection failed before it came to anything else here.
    #[non_exhaustive]
    ConnectionFailed { from: Origin, error: String },
    /// Server: asking about the key of a live session failed, for the first
    /// time since the last answer. The session goes on for up to
    /// [`Questions::grace`](super::Questions::grace).
    #[non_exhaustive]
    Unanswered { key: PublicKey, error: String },

    /// Client: the session ended, and a new one is tried after `retry_in`.
    #[non_exhaustive]
    Disconnected {
        kind: ErrorKind,
        error: String,
        retry_in: Duration,
    },
    /// Client: that failed too.
    #[non_exhaustive]
    ReconnectFailed {
        kind: ErrorKind,
        error: String,
        retry_in: Duration,
    },
    /// Client: a new session is up, with all its forwards. Where the server
    /// listens for them may have changed: `remote_addrs` is what
    /// [`TunnelClient::remote_addrs`](super::TunnelClient::remote_addrs) was
    /// for the first session.
    #[non_exhaustive]
    Reconnected { remote_addrs: Vec<String> },
    /// Client: the server stopped listening for the `-R` forward `id`,
    /// counted from 0 in the order given. The rest of the session goes on.
    #[non_exhaustive]
    ListenerEnded { id: usize, error: String },

    /// A line about one stream or listener.
    Forward(String),
    /// Any other line.
    Note(String),
}

/// Why a key got no session.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// [`Authorize`](super::Authorize) said no. The client learns nothing.
    NotAuthorized,
    /// It gave no answer. The client learns nothing.
    Unanswered(String),
    /// The key is authorized, but there is no room, or the server cannot use
    /// the session's cipher. The client is told.
    Unable(String),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::SessionUp { from, key } => {
                write!(f, "tunnel session from {from} (key {key})")
            }
            Event::SessionEnded {
                from, error: None, ..
            } => write!(f, "tunnel session from {from} closed"),
            Event::SessionEnded {
                from,
                error: Some(error),
                ..
            } => write!(f, "tunnel session from {from} ended: {error}"),
            Event::Refused { from, key, why } => {
                write!(f, "tunnel connection from {from}: ")?;
                match why {
                    Refusal::NotAuthorized => write!(f, "sender key {key} is not authorized"),
                    Refusal::Unanswered(error) => {
                        write!(f, "cannot tell if key {key} is authorized: {error}")
                    }
                    Refusal::Unable(why) => {
                        write!(f, "session from {from} (key {key}) refused: {why}")
                    }
                }
            }
            Event::ConnectionFailed { from, error } => {
                write!(f, "tunnel connection from {from}: {error}")
            }
            Event::Unanswered { key, error } => {
                write!(f, "cannot tell if key {key} is still authorized: {error}")
            }
            Event::Disconnected {
                error, retry_in, ..
            } => {
                write!(f, "session ended: {error}; reconnecting in {retry_in:?}")
            }
            Event::ReconnectFailed {
                error, retry_in, ..
            } => {
                write!(f, "reconnecting failed: {error}; retrying in {retry_in:?}")
            }
            Event::Reconnected { .. } => f.write_str("tunnel up again"),
            Event::ListenerEnded { id, error } => {
                write!(f, "-R forward {id} ended: the server said: {error}")
            }
            Event::Forward(line) | Event::Note(line) => f.write_str(line),
        }
    }
}

/// Where a server's or client's [`Event`]s go. By default, nowhere.
///
/// The closure runs on the tunnel's own tasks, so it must not block.
///
/// ```
/// use mjolnir::tunnel::{Event, Events};
///
/// let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
/// let events = Events::new(move |event| match event {
///     Event::Forward(_) => {}
///     event => drop(tell.send(event)),
/// });
/// ```
#[derive(Clone, Default)]
pub struct Events(Option<Arc<dyn Fn(Event) + Send + Sync>>);

impl Events {
    pub fn new(tell: impl Fn(Event) + Send + Sync + 'static) -> Self {
        Events(Some(Arc::new(tell)))
    }

    /// One line on stderr each, as the CLI logs them.
    pub fn stderr() -> Self {
        Events::new(|event| eprintln!("mjolnir: {event}"))
    }

    pub(super) fn tell(&self, event: Event) {
        if let Some(tell) = &self.0 {
            tell(event);
        }
    }

    pub(super) fn forward(&self, line: impl fmt::Display) {
        if let Some(tell) = &self.0 {
            tell(Event::Forward(line.to_string()));
        }
    }

    pub(super) fn note(&self, line: impl fmt::Display) {
        if let Some(tell) = &self.0 {
            tell(Event::Note(line.to_string()));
        }
    }
}

impl fmt::Debug for Events {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Events(..)"
        } else {
            "Events(none)"
        })
    }
}
