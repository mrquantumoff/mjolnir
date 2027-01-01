//! What goes wrong with a tunnel, in a form that a program can act on.

use std::fmt;

/// Why a tunnel client or server failed.
///
/// [`Error::kind`] is for programs, and the text is for people: it may
/// change in any release. `{}` is the outermost cause and `{:#}` all of them.
///
/// ```
/// use mjolnir::tunnel::{Error, ErrorKind};
///
/// fn advice(error: &Error) -> &'static str {
///     match error.kind() {
///         ErrorKind::Resolve | ErrorKind::Unreachable if error.jump().is_some() => {
///             "the relay cannot be reached"
///         }
///         ErrorKind::Resolve | ErrorKind::Unreachable => "the server cannot be reached",
///         ErrorKind::NotAdmitted => "the server does not know this key (yet)",
///         _ => "something else went wrong",
///     }
/// }
/// ```
pub struct Error {
    kind: ErrorKind,
    jump: Option<usize>,
    cause: anyhow::Error,
}

/// What an [`Error`] is about.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The configuration cannot work, whoever the server is.
    Config,
    /// The server's name has no address.
    Resolve,
    /// No connection to the server came about. With jump hosts, that
    /// includes one that could not or would not connect to the next server.
    Unreachable,
    /// The server was reached, and ended the handshake or did not finish it.
    /// It does not say why to a client it has not let in. Most likely it does
    /// not know the client's key, or has another key than the one pinned.
    NotAdmitted,
    /// The server knows the key, and said why there is no session: it has as
    /// many as it takes, for one.
    Refused,
    /// The server does not listen for the `-R` forward with this index in
    /// [`ClientConfig::remote`](super::ClientConfig::remote).
    Listen(usize),
    /// A local address could not be listened on.
    Bind,
    /// The session was up, and ended.
    Ended,
    /// A single stream or shell failed, or the server refused it.
    Stream,
    /// The other side does not keep to the protocol. It may be another
    /// version of mjolnir.
    Protocol,
}

impl Error {
    pub(super) fn new(kind: ErrorKind, cause: anyhow::Error) -> Self {
        Error {
            kind,
            jump: None,
            cause,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The index in [`ClientConfig::jumps`](super::ClientConfig::jumps) of
    /// the jump host that this is about. `None` if it is about the server
    /// itself, or about this side.
    pub fn jump(&self) -> Option<usize> {
        self.jump
    }

    /// The first cause that is an `E`, for one the operating system's
    /// [`std::io::Error`]. Which there are may change in any release.
    pub fn find<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.cause.chain().find_map(|cause| cause.downcast_ref())
    }

    pub(super) fn at_jump(self, index: usize, name: &str) -> Self {
        Error {
            jump: Some(index),
            cause: self.cause.context(format!("jump host {name}")),
            ..self
        }
    }

    pub(super) fn context(self, context: &'static str) -> Self {
        Error {
            cause: self.cause.context(context),
            ..self
        }
    }
}

/// Says what kind of failure a result's error is.
pub(super) trait Kind<T> {
    fn kind(self, kind: ErrorKind) -> Result<T, Error>;
}

impl<T, E: Into<anyhow::Error>> Kind<T> for Result<T, E> {
    fn kind(self, kind: ErrorKind) -> Result<T, Error> {
        self.map_err(|e| Error::new(kind, e.into()))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.fmt(f)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.kind)?;
        if let Some(jump) = self.jump {
            write!(f, " at jump host {jump}")?;
        }
        write!(f, ": {:?}", self.cause)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.source()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_the_same_whether_or_not_it_passes_through_anyhow() {
        let cause = anyhow::anyhow!("refused").context("connecting");
        let error = Error::new(ErrorKind::Unreachable, cause).at_jump(1, "relay:1");
        let text = "jump host relay:1: connecting: refused";
        assert_eq!(format!("{error:#}"), text);
        assert_eq!(error.to_string(), "jump host relay:1");
        let passed = anyhow::Error::from(error);
        assert_eq!(format!("{passed:#}"), text);
        let error = passed.context("more").downcast::<Error>().unwrap();
        assert_eq!(
            (error.kind(), error.jump()),
            (ErrorKind::Unreachable, Some(1))
        );
    }
}
