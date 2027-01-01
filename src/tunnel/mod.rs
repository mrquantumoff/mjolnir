//! Tunnels: TCP port forwarding over mjolnir's authenticated sessions.
//!
//! A client ([`TunnelClient`]) holds one control connection to a server
//! ([`TunnelServer`]), authenticated with the same Noise IK handshake and
//! pinned keys as a file transfer. Every forwarded TCP connection becomes a
//! *stream* carried by its own K connections to the server: K = 1 is plain
//! `ssh -L`/`ssh -R` style forwarding, and K > 1 stripes one stream across
//! K connections, frame by frame, for long fat or per-connection throttled
//! links. The client always opens the connections, so only the server
//! needs to be reachable. The protocol is specified in `docs/TUNNEL.md`.
//!
//! Everything here runs on tokio; the CLI starts a runtime for the tunnel
//! commands only.
//!
//! # Inside another program
//!
//! Nothing is printed unless asked for: [`Events`] says what happens, to a
//! closure or to stderr. Dropping a server's or a client's `run` future ends
//! its sessions, resets the connections they carried, and frees the ports.
//!
//! A server whose clients come and go while it runs implements
//! [`Authorize`], and uses a [`ServerHandle`] to say when something changed:
//!
//! ```
//! use std::collections::HashMap;
//! use std::sync::{Arc, Mutex};
//!
//! use mjolnir::tunnel::{
//!     Authorize, ClientConfig, Permits, Question, ServerConfig, TunnelClient, TunnelServer,
//! };
//! use mjolnir::{PrivateKey, PublicKey};
//!
//! #[derive(Default)]
//! struct Guests(Mutex<HashMap<PublicKey, Permits>>);
//!
//! impl Authorize for Guests {
//!     async fn permits(&self, question: Question) -> anyhow::Result<Option<Permits>> {
//!         Ok(self.0.lock().unwrap().get(&question.key).cloned())
//!     }
//! }
//!
//! # #[tokio::main]
//! # async fn main() -> anyhow::Result<()> {
//! let guests = Arc::new(Guests::default());
//! let config = ServerConfig::new(PrivateKey::generate(), guests.clone());
//! let server = TunnelServer::bind("127.0.0.1:0".parse()?, config).await?;
//! let addr = server.local_addr().expect("it listens");
//! let server_key = server.public_key();
//! let handle = server.handle();
//! let serving = tokio::spawn(server.run());
//!
//! // Somebody is let in, and may open one address.
//! let guest = PrivateKey::generate();
//! let mut permits = Permits::default();
//! permits.open = vec!["127.0.0.1:25565".parse()?];
//! guests.0.lock().unwrap().insert(guest.public_key(), permits);
//! let mut config = ClientConfig::new(addr.to_string(), guest.clone(), server_key);
//! config.local = vec!["127.0.0.1:0:127.0.0.1:25565".parse()?];
//! let client = TunnelClient::connect(config).await?;
//! println!("connect to {}", client.local_addrs()[0]);
//! let session = tokio::spawn(client.run());
//!
//! // And out again: the list first, then the sessions that came by it.
//! guests.0.lock().unwrap().remove(&guest.public_key());
//! handle.recheck(&guest.public_key());
//! assert!(session.await?.is_err());
//!
//! serving.abort();
//! # Ok(())
//! # }
//! ```

mod authorize;
mod client;
mod conn;
mod cover;
mod error;
mod events;
#[cfg(feature = "iroh")]
pub mod iroh;
mod pace;
mod proto;
mod pump;
mod server;
mod shell;
mod spec;
#[cfg(test)]
mod tests;

pub use authorize::{Authorize, Authorizer, Question, Questions};
pub use client::{Backoff, ClientConfig, Jump, TunnelClient};
pub use conn::{Conn, Dial, Dialer, Origin};
pub use error::{Error, ErrorKind};
pub use events::{Event, Events, Refusal};
pub use pace::Rate;
pub use pump::Traffic;
pub use server::{Limits, ServerConfig, ServerHandle, TunnelServer};
pub use shell::{MAX_COMMAND_LEN, ShellRequest, WindowSize, env_allowed};
pub use spec::{DEFAULT_BIND, ForwardSpec, HostPort, Pattern, Permits, Policy};

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

/// The default port of `mjolnir tunnel-server`.
pub const DEFAULT_PORT: u16 = 7778;
/// Most connections one stream may use.
pub const MAX_CONNS: u32 = 32;
/// Stream ids the server picks (for `-R`) have this bit set; the client's
/// do not.
const SERVER_STREAM: u32 = 1 << 31;
/// A connection's whole handshake, from accept to the client's `Hello` or
/// to a stream hello's MAC check, must finish within this.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Connecting to a server, a forward target, or a `-R` destination.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a new stream waits for all of its connections.
const GATHER_WAIT: Duration = Duration::from_secs(15);

/// No Nagle delay (tunnels carry interactive traffic), and TCP keepalive so
/// a vanished peer is noticed even on an idle stream.
fn prepare(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// For a control connection: gives up on it when what was sent stays
/// unacknowledged for as long as keepalive takes on an idle one. Keepalive
/// pauses while data is in flight, and Linux would resend for 15 minutes.
///
/// Not for streams: it also ends a connection whose peer is there but has
/// not read for that long, which a slow target or application may do.
fn prepare_control(stream: &TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = SockRef::from(stream).set_tcp_user_timeout(Some(Duration::from_secs(60)));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
}

/// Connects to the first of `addrs` that answers.
async fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream> {
    let mut last = anyhow!("no addresses to connect to");
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                prepare(&s);
                return Ok(s);
            }
            Ok(Err(e)) => last = anyhow!(e).context(format!("connecting to {addr}")),
            Err(_) => last = anyhow!("connecting to {addr} timed out"),
        }
    }
    Err(last)
}

/// Connects to a forward's target by name, resolving it here.
async fn connect_target(target: &HostPort) -> Result<TcpStream> {
    let s = tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| anyhow!("connecting to {target} timed out"))?
    .with_context(|| format!("connecting to {target}"))?;
    prepare(&s);
    Ok(s)
}

/// Short form of a byte count for log lines.
fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

fn connections(k: u32) -> String {
    if k == 1 {
        "1 connection".into()
    } else {
        format!("{k} connections")
    }
}
