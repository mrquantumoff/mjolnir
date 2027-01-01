//! Mjolnir: move large files over N parallel TCP connections, each chunk
//! sealed on its own with an AEAD, peers authenticated by static keys with
//! Noise IK. The protocol is specified in `docs/PROTOCOL.md`.
//!
//! [`send()`] and [`Receiver::run`] block until the transfer ends; run them
//! on a thread and watch the shared [`Progress`]. [`tunnel`] forwards TCP
//! ports over the same authenticated sessions and runs on tokio.
//!
//! # As a dependency
//!
//! ```toml
//! mjolnir = { git = "https://github.com/mrquantumoff/mjolnir", default-features = false }
//! ```
//!
//! The default features are for the `mjolnir` command: `cli`, and
//! `self-update` for `mjolnir update`.
//! `iroh` adds `tunnel::iroh`, which carries tunnels over QUIC and through
//! NATs.
//!
//! On 64-bit ARM, AES-256-GCM is slow unless the program sets the compiler
//! flags that `docs/LIBRARY.md` gives, and [`Cipher::default`] is the other one.
//!
//! What this documentation shows is the library's interface, and it follows
//! semantic versioning. Modules it does not show are there for the command
//! and for tests, and change in any release. `docs/LIBRARY.md` has the
//! details.

mod benchmode;
#[doc(hidden)]
pub mod bitset;
#[doc(hidden)]
pub mod crypto;
#[doc(hidden)]
pub mod filemap;
mod fsops;
#[doc(hidden)]
pub mod keys;
#[doc(hidden)]
pub mod manifest;
#[doc(hidden)]
pub mod names;
mod net;
mod pool;
#[doc(hidden)]
pub mod posio;
#[doc(hidden)]
pub mod printable;
mod progress;
#[doc(hidden)]
pub mod recv;
mod schedule;
mod send;
#[cfg(all(windows, feature = "cli"))]
#[doc(hidden)]
pub mod service;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod shutdown;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod terminal;
pub mod tunnel;
#[cfg(feature = "self-update")]
#[doc(hidden)]
pub mod update;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod web;
// Some of it is only for the service.
#[cfg(windows)]
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
mod winacl;
#[doc(hidden)]
pub mod wire;

pub use crypto::Cipher;
pub use filemap::{ApplyPolicy, Preserve};
pub use keys::{
    AuthorizedKey, KeyOption, PrivateKey, PublicKey, default_key_path, load_authorized_entries,
    load_authorized_keys, parse_authorized_entries, parse_authorized_keys, transfer_keys,
};
pub use manifest::parse_size;
pub use progress::{Cancelled, Phase, PhaseTimes, Progress, ProgressSnapshot};
pub use recv::{Receiver, RecvConfig, RecvReport, recv};
pub use send::{SendConfig, SendReport, send};
