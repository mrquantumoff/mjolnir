//! One connection to a tunnel server, whatever carries it, and how a client
//! makes them.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::prepare;

/// A connection between a tunnel client and a server: any two-way stream of
/// bytes that arrive whole and in order.
///
/// mjolnir authenticates and encrypts what passes, so the stream need not.
/// What it relies on:
///
/// - Shutting down the writer ends that direction alone. What was written
///   before still arrives, and then the peer reads an end of stream.
/// - Once the peer is gone, reads and writes fail within a minute or so.
///   mjolnir sends nothing on an idle session and has no timeout for one.
///   [`Conn::tcp`] turns on TCP keepalive for this; nothing is set on a socket
///   inside of a stream given to [`Conn::new`].
/// - A connection that broke is an error to the reader, not an end of stream.
/// - Writes wait once a bounded amount is on its way. Otherwise what a slow
///   peer does not read piles up in memory.
pub struct Conn(Carrier);

enum Carrier {
    /// Kept whole until it is used: which options suit a socket depends on
    /// what for.
    Tcp(TcpStream),
    Halves(Reader, Writer),
}

pub(super) type Reader = Box<dyn AsyncRead + Unpin + Send>;
pub(super) type Writer = Box<dyn AsyncWrite + Unpin + Send>;

impl Conn {
    /// For a [`TcpStream`], use [`Conn::tcp`].
    pub fn new(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (r, w) = tokio::io::split(stream);
        Conn::from_halves(r, w)
    }

    pub fn from_halves(
        reader: impl AsyncRead + Unpin + Send + 'static,
        writer: impl AsyncWrite + Unpin + Send + 'static,
    ) -> Self {
        Conn(Carrier::Halves(Box::new(reader), Box::new(writer)))
    }

    /// Sets the options that mjolnir's own connections have: no delay of
    /// small packets, and keepalive.
    pub fn tcp(socket: TcpStream) -> Self {
        prepare(&socket);
        Conn(Carrier::Tcp(socket))
    }

    pub(super) fn socket(&self) -> Option<&TcpStream> {
        match &self.0 {
            Carrier::Tcp(socket) => Some(socket),
            Carrier::Halves(..) => None,
        }
    }

    pub(super) fn into_halves(self) -> (Reader, Writer) {
        match self.0 {
            Carrier::Tcp(socket) => {
                let (r, w) = socket.into_split();
                (Box::new(r), Box::new(w))
            }
            Carrier::Halves(r, w) => (r, w),
        }
    }
}

impl From<TcpStream> for Conn {
    fn from(socket: TcpStream) -> Self {
        Conn::tcp(socket)
    }
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Conn(..)")
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            Carrier::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Carrier::Halves(r, _) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            Carrier::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Carrier::Halves(_, w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            Carrier::Tcp(s) => Pin::new(s).poll_flush(cx),
            Carrier::Halves(_, w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            Carrier::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Carrier::Halves(_, w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

/// Where a connection to a server comes from. Its `Display` is what the
/// server's events say of it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    Addr(SocketAddr),
    /// What a program calls the peer of a [`Conn`] that it hands over. When
    /// too many connections are in their handshake, the server closes one of
    /// the origin that has the most. So give each peer a name of its own, and
    /// one that it cannot change at will, such as its IP address.
    Named(Arc<str>),
}

impl Origin {
    pub fn named(name: impl Into<Arc<str>>) -> Self {
        Origin::Named(name.into())
    }

    /// Who the connections in their handshake are counted by.
    pub(super) fn source(&self) -> Source {
        match self {
            Origin::Addr(addr) => Source::ip(addr.ip()),
            Origin::Named(name) => Source::Named(name.clone()),
        }
    }
}

impl From<SocketAddr> for Origin {
    fn from(addr: SocketAddr) -> Self {
        Origin::Addr(addr)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Addr(addr) => addr.fmt(f),
            Origin::Named(name) => f.write_str(name),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Source {
    Ip(IpAddr),
    Named(Arc<str>),
    /// A connection whose peer has authenticated on it before, by its id.
    #[cfg(feature = "iroh")]
    Known(usize),
}

impl Source {
    /// One network for IPv6, where each host has the addresses of a whole
    /// /64 to itself.
    pub(super) fn ip(addr: IpAddr) -> Self {
        Source::Ip(match addr.to_canonical() {
            IpAddr::V6(addr) => Ipv6Addr::from_bits(addr.to_bits() >> 64 << 64).into(),
            addr => addr,
        })
    }
}

/// Makes a client's connections to a server.
///
/// A session takes one connection for itself and [`ClientConfig::conns`]
/// more for each stream, so this is called often, also several times at
/// once. Every call needs a connection of its own. A call may take 10
/// seconds.
///
/// ```
/// use anyhow::Result;
/// use mjolnir::tunnel::{ClientConfig, Conn, Dial, Dialer};
/// use tokio::net::TcpStream;
///
/// /// Goes through an HTTP proxy.
/// struct Proxy(String);
///
/// impl Dial for Proxy {
///     async fn dial(&self, addr: &str) -> Result<Conn> {
///         let stream = TcpStream::connect(&self.0).await?;
///         // ... `CONNECT {addr}`
/// #       let _ = addr;
///         Ok(Conn::tcp(stream))
///     }
/// }
///
/// # fn example(key: mjolnir::PrivateKey, server: mjolnir::PublicKey) {
/// let mut config = ClientConfig::new("server.example:7778", key, server);
/// config.dialer = Dialer::new(Proxy("proxy.example:3128".into()));
/// # }
/// ```
///
/// [`ClientConfig::conns`]: super::ClientConfig::conns
pub trait Dial: Send + Sync + 'static {
    /// Connects to the first server on the way. `addr` is the address of the
    /// first of [`ClientConfig::jumps`](super::ClientConfig::jumps), or else
    /// [`ClientConfig::addr`](super::ClientConfig::addr).
    fn dial(&self, addr: &str) -> impl Future<Output = Result<Conn>> + Send;
}

/// So a program can keep a handle on it.
impl<D: Dial> Dial for Arc<D> {
    fn dial(&self, addr: &str) -> impl Future<Output = Result<Conn>> + Send {
        D::dial(self, addr)
    }
}

type Dialing<'a> = Pin<Box<dyn Future<Output = Result<Conn>> + Send + 'a>>;

pub(super) trait Erased: Send + Sync {
    fn dial<'a>(&'a self, addr: &'a str) -> Dialing<'a>;
}

impl<D: Dial> Erased for D {
    fn dial<'a>(&'a self, addr: &'a str) -> Dialing<'a> {
        Box::pin(Dial::dial(self, addr))
    }
}

/// How a client connects, as [`ClientConfig`](super::ClientConfig) holds it:
/// over TCP by default, or through any [`Dial`].
#[derive(Clone, Default)]
pub struct Dialer(pub(super) Option<Arc<dyn Erased>>);

impl Dialer {
    pub fn new(dial: impl Dial) -> Self {
        Dialer(Some(Arc::new(dial)))
    }

    pub fn tcp() -> Self {
        Dialer(None)
    }
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            None => "Dialer(tcp)",
            Some(_) => "Dialer(..)",
        })
    }
}
