//! One connection to a tunnel server, whatever carries it.

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::net::TcpStream;

/// A connection's two halves: a TCP socket's, or those of an in-process
/// pipe whose far end a jump host's stream carries on.
pub(crate) struct Conn {
    pub r: Box<dyn AsyncRead + Unpin + Send>,
    pub w: Box<dyn AsyncWrite + Unpin + Send>,
}

impl From<TcpStream> for Conn {
    fn from(socket: TcpStream) -> Self {
        let _ = socket.set_nodelay(true);
        let (r, w) = socket.into_split();
        Conn {
            r: Box::new(r),
            w: Box::new(w),
        }
    }
}

impl From<DuplexStream> for Conn {
    fn from(pipe: DuplexStream) -> Self {
        let (r, w) = tokio::io::split(pipe);
        Conn {
            r: Box::new(r),
            w: Box::new(w),
        }
    }
}
