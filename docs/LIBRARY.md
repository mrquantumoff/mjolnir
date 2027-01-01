# Mjolnir as a library

The `mjolnir` crate is the library that the command is made of. This page
says how to depend on it and what stays the same between versions. What the
items do, with examples, is in their documentation:

```sh
cargo doc --open --no-deps --no-default-features --features iroh
```

## Adding it

```toml
[dependencies]
mjolnir = { git = "https://github.com/mrquantumoff/mjolnir", tag = "v1.0.0", default-features = false }
```

| Feature | Default | Adds |
|---|---|---|
| `cli` | yes | the `mjolnir` command, its web UI, and the Windows service. A program has no use for it |
| `self-update` | yes | `mjolnir update`, and with it `cli` |
| `iroh` | no | `mjolnir::tunnel::iroh`: [tunnels through NATs](#without-a-port-to-reach) |

Tunnels need a tokio runtime with its I/O and time enabled. Transfers block
the thread they are called on and start threads of their own.

### On 64-bit ARM

AES-256-GCM uses the CPU's instructions only in a build with these flags.
Cargo reads them from the program's own `.cargo/config.toml`, not from a
dependency's:

```toml
[target.'cfg(target_arch = "aarch64")']
rustflags = ["--cfg", "aes_armv8", "--cfg", "polyval_armv8"]

[target.aarch64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+aes"]
```

Without them, `Cipher::default()` is ChaCha20-Poly1305 there, which is fast
without such instructions. AES-256-GCM still works, and so do peers that
choose it, but many times slower.

## What there is

| | |
|---|---|
| `PrivateKey`, `PublicKey` | who somebody is, in transfers and in tunnels |
| `send`, `SendConfig` | send files and directories |
| `Receiver`, `RecvConfig` | receive them |
| `Progress` | watch a transfer from another thread, or cancel it |
| `tunnel::TunnelServer`, `ServerConfig`, `Authorize` | let clients in, and decide what each may do |
| `tunnel::TunnelClient`, `ClientConfig` | forward ports, or run a program on the server |
| `tunnel::ServerHandle` | change one's mind about a client, or hand the server a connection |

Configs are made with `new`, which takes what has no default. The rest is
public fields to set:

```rust
use mjolnir::tunnel::{ClientConfig, ErrorKind, TunnelClient};

let mut config = ClientConfig::new("server.example:7778", key, server);
config.local = vec!["127.0.0.1:0:127.0.0.1:25565".parse()?];
match TunnelClient::connect(config).await {
    Ok(client) => {
        println!("connect to {}", client.local_addrs()[0]);
        client.run().await?;
    }
    Err(e) if e.kind() == ErrorKind::NotAdmitted => println!("ask to be let in first"),
    Err(e) => println!("{e:#}"),
}
```

Tunnels print nothing. Set `events` in a config to hear what happens.
Transfers write their warnings to stderr.

## Without a port to reach

A tunnel needs a stream of bytes each way, and TCP is only the default.

- `ClientConfig::dialer` takes a `Dialer`, made from any `Dial`: a function
  that connects to the server. `ServerHandle::serve` takes the other end of
  such a connection. A server made with `TunnelServer::new` has no port at
  all. `Conn` says what the stream has to do; for a TCP stream, use
  `Conn::tcp`.
- The `iroh` feature has both for [iroh](https://docs.rs/iroh), which is QUIC
  that finds a direct way through NATs or uses a relay server. The program
  brings the server's address to the client, and chooses whether the two may
  learn each other's IP addresses. They can as soon as they are connected,
  and mjolnir authenticates only after that. `Paths::RelayOnly` keeps them
  hidden, and connects through no relay but those that the program gave.

mjolnir authenticates and encrypts on top of whatever carries it, with the
same keys.

## What stays the same

The library follows [semantic versioning](https://semver.org). Within 1.x, a
program that compiles goes on to compile and to mean the same.

Covered is what the generated documentation shows. Not covered are:

- modules the documentation does not show, such as `mjolnir::wire`. They are
  public for the command and for tests.
- the text of errors and events, and which causes an error has. Use
  `Error::kind`, and the variants and fields of `Event`.
- the `cli` and `self-update` features, and the `_iroh-test-relay` feature.
- defaults in `Limits`, `Questions` and `Backoff` that only bound resources or
  set waits.

Structs and enums that may grow are `#[non_exhaustive]`, and get new fields
and variants in minor versions. So build configs as above, and have a `_` arm
when matching.

Some types of other crates are part of the interface: those of `anyhow` 1,
`tokio` 1, `serde` 1, and `iroh` 1. A new major version of one of them is a new major
version here.

CI builds with the Rust release named in
[`ci.yml`](../.github/workflows/ci.yml). Needing a newer one is not a breaking
change.

### Talking to other versions

Within 1.x, clients and servers of different versions work with each other,
and with those of 0.6. New abilities need them on both sides. The rules the
protocol follows for this are in [TUNNEL.md](TUNNEL.md#versions).

## Moving from 0.6

- `TunnelServer::bind` takes the address to listen on, and `ServerConfig` has
  none. `TunnelServer::local_addr` returns an `Option`.
- `ServerConfig::policy` is gone. `ServerConfig::new` takes the `Policy`, or any
  other `Authorize`. A policy without any key is no longer an error: such a
  server lets nobody in.
- Tunnels no longer log to stderr. Set `events` to `Events::stderr()` for the
  lines there were, or take them as `Event`s.
- `TunnelClient` and `TunnelServer` return `tunnel::Error`. `?` turns it into an
  `anyhow::Error` as before.
- A `match` on `Cipher`, `KeyOption`, `Phase` or `Cancelled` needs a `_` arm.
- Configs, reports, `Preserve`, `ApplyPolicy`, `Permits`, `Limits`, `Questions`, `Backoff` and `ShellRequest` cannot be
  written as struct literals. Start from `new` or `default` and set fields.
- `mjolnir::progress`, `mjolnir::send` and `mjolnir::fsops` are no longer
  modules. `mjolnir::keys`, `recv`, `filemap`, `crypto` and `manifest` are not
  part of the interface. What a program needs of them is at the top of the
  crate, such as `mjolnir::PrivateKey` and `mjolnir::RecvConfig`.
- `mjolnir::web`, `shutdown`, `terminal` and `service` need the `cli` feature.
- Depend on it with `default-features = false`.
