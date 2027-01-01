# Mjolnir tunnels

`mjolnir tunnel` forwards TCP ports through a `mjolnir tunnel-server`, the
way `ssh -L` and `ssh -R` do, using the same pinned X25519 keys and Noise IK
handshake as a file transfer. Each forwarded TCP connection is a **stream**.
A stream travels over its own K TCP connections to the server:

- **K = 1** (the default) is plain port forwarding. Streams are independent,
  so a slow or stalled stream never holds up another, unlike forwarding
  over one multiplexed SSH connection.
- **K > 1** (`-n K`) stripes each stream across K connections, frame by
  frame. This helps on long high-latency links, where one TCP connection's
  window caps throughput, and on paths that throttle each connection.

The client always opens every connection, so only the server has to be
reachable, and `-R` works from behind NAT.

`mjolnir shell` runs a [shell](#shells) on the same server, as a stream
whose far end is a program instead of a TCP connection.

## Quick start

On the server host, allow the client's key and say what it may reach:

```sh
mjolnir tunnel-server --key server.key --allow <CLIENT_PUBLIC_KEY> \
    --permit-open db.internal:5432 --permit-listen 127.0.0.1:8080
```

On the client, pin the server's key and forward:

```sh
# localhost:15432 on the client reaches db.internal:5432 from the server.
mjolnir tunnel server.example:7778 --key client.key --peer <SERVER_PUBLIC_KEY> \
    -L 15432:db.internal:5432

# 127.0.0.1:8080 on the server reaches localhost:3000 on the client.
mjolnir tunnel server.example:7778 --key client.key --peer <SERVER_PUBLIC_KEY> \
    -R 8080:localhost:3000

# One bulk stream striped over 8 connections.
mjolnir tunnel server.example:7778 --key client.key --peer <SERVER_PUBLIC_KEY> \
    -n 8 -L 9000:backup.internal:9000

# Through a relay that can reach the server.
mjolnir tunnel inner.example:7778 --key client.key --peer <SERVER_PUBLIC_KEY> \
    -J <RELAY_PUBLIC_KEY>@relay.example:7778 -L 15432:db.internal:5432

# As an ssh ProxyCommand: stdin and stdout become one stream.
ssh -o ProxyCommand="mjolnir tunnel relay:7778 --key client.key --peer <KEY> -W %h:%p" host
```

## Commands and flags

`mjolnir tunnel <HOST:PORT>` connects to a tunnel server:

| Flag | Default | Meaning |
|---|---|---|
| `--key PATH` | required | this host's private key |
| `--peer KEY` | required | the server's public key |
| `-L, --local SPEC` | | `[BIND:]PORT:HOST:HOSTPORT`: listen on `BIND:PORT` here; each connection reaches `HOST:HOSTPORT` from the server; repeatable |
| `-R, --remote SPEC` | | `[BIND:]PORT:HOST:HOSTPORT`: the server listens on `BIND:PORT`; each connection reaches `HOST:HOSTPORT` from here; repeatable |
| `-W, --stdio HOST:PORT` | | carry one stream over stdin and stdout to `HOST:PORT` from the server; exits 0 once both directions have ended and the server has written everything to the target, and closes stdout as soon as the target's end arrives |
| `-J, --jump KEY@HOST:PORT` | | reach the server through this tunnel server, as described under [Jump hosts](#jump-hosts); repeatable, first hop first |
| `-n, --connections N` | `1` | connections per stream, 1 to 32 |
| `--cipher NAME` | `aes256gcm` | `aes256gcm` or `chacha20poly1305`, for stream frames; the default is `chacha20poly1305` on a Windows ARM64 CPU without the Cryptography Extension |
| `--reconnect` | off | when a session ends, set up a new one, as described below; not with `-W` |
| `-v, --verbose` | off | log every stream |

`BIND` defaults to `127.0.0.1`; an empty `BIND` or `*` means every
interface (`0.0.0.0`). IPv6 addresses go in brackets: `[::1]:8080:web:80`.
The client sets up every `-R` listener and binds every `-L` listener before
it reports `tunnel up`, and exits with an error if any of them fails. It
also exits with an error when the session ends, unless run with
`--reconnect`.

With `--reconnect`, the first session must still succeed, so a wrong key,
a refused permission, or a bad spec fails at once. After that, the client
sets up a new session whenever one ends, and retries every attempt that
fails, until Ctrl-C or a service stop. It waits 1 second before the first attempt and
doubles the wait after each failed one, up to 60 seconds. A session that
stayed up for 60 seconds starts the waits over at 1 second. It logs one
line when a session ends, one per failed attempt, and `tunnel up again`
when a new session is up. Each new session asks for every `-R` listener
again. The `-L` listeners stay bound on the same ports throughout, and
while no session is up they reset every connection at once.

A client that loses the network without closing its session leaves that
session on the server, with its `-R` listeners and one of the key's 8
session places, until TCP gives up on it, about a minute later. (On systems
other than Linux it can take longer if something was on its way to the
client.) Until then, a reconnect can fail with the `-R` port in use or the
key's session limit reached, and the client keeps retrying.

`mjolnir tunnel-server` accepts clients:

| Flag | Default | Meaning |
|---|---|---|
| `--key PATH` | required | this host's private key |
| `--authorized FILE` | | allowed client keys, one `[options] <base64> [comment]` per line |
| `--allow KEY` | | allow one client key; repeatable |
| `--listen ADDR` | `0.0.0.0:7778` | address to listen on |
| `--permit-open HOST:PORT` | none | targets clients may reach with `-L` and `-W`; repeatable |
| `--permit-listen HOST:PORT` | none | addresses clients may listen on with `-R`; repeatable |
| `--permit-shell` | off | let clients run shells and commands as the user the server runs as; Linux and macOS only |
| `-v, --verbose` | off | log every stream |

The server runs until stopped and serves up to 256 sessions at once, at
most 8 per client key; a session's place is freed once it and its streams
are gone. On Windows a `-R` listener is refused when any socket already
holds its port, even on another address, since Windows would otherwise let
`127.0.0.1:P` take the loopback traffic of a service on `0.0.0.0:P`.

Either side can run as a Windows service or a systemd unit; see [Running
as a Windows service](SERVICE.md).

## Shells

```sh
# On the server, as the user the shells are for:
mjolnir tunnel-server --key server.key --allow <CLIENT_PUBLIC_KEY> --permit-shell

# A login shell on a terminal.
mjolnir shell -i client.key --peer <SERVER_PUBLIC_KEY> server.example

# A command. In a pipeline its output passes through unchanged.
mjolnir shell -i client.key --peer <SERVER_PUBLIC_KEY> server.example \
    'tar -C /srv -c data' | tar -x
```

`mjolnir shell [OPTIONS] [USER@]HOST[:PORT] [COMMAND...]` takes ssh's
options where they apply, with ssh's meaning:

| Flag | Default | Meaning |
|---|---|---|
| `-i, --key PATH` | `mjolnir.key` in the config directory | this host's private key |
| `--peer KEY` | from `known_hosts` | the server's public key |
| `-p, --port PORT` | `7778` | the server's port, if `HOST` does not name one |
| `-l, --login USER` | | same as `USER@`; the server refuses a user other than the one it runs as |
| `-J, --jump HOP,...` | | [jump hosts](#jump-hosts), as `[KEY@]HOST[:PORT]`; the key comes from `known_hosts` if left out |
| `-t` | | run a command on a terminal, if stdin is one; `-tt` even if not |
| `-T` | | run without a terminal |
| `-n` | | read nothing from stdin |
| `-N` | | run nothing, for use with `-L` and `-R` |
| `-L`, `-R`, `-W` | | forward as `mjolnir tunnel` does, beside the shell for `-L` and `-R` |
| `-e CHAR` | `~` | escape character, `^X` for a control character, or `none` |
| `-c, --cipher NAME` | as for `tunnel` | also takes ssh's names, such as `aes256-gcm@openssh.com` |
| `-s` | | the command is a subsystem; only `sftp`, where the server has OpenSSH's `sftp-server` |
| `-o KEY=VALUE` | | `Port`, `User`, `IdentityFile`, `UserKnownHostsFile`, `ProxyJump`, `RequestTTY`, `EscapeChar`, `Ciphers`, `ConnectTimeout`, `ObscureKeystrokeTiming`, `ClearAllForwardings` |
| `-v` | off | log every stream |
| `--connections N` | `1` | connections per stream, 1 to 32; `-n` in `tunnel` |

An option given twice counts as it does for ssh, the first value mostly.
`-l` and `-o User` win over `USER@`. Only one private key is offered, so
naming two is an error. A command must be UTF-8.

`-q`, `-C`, `-x`, `-a`, `-k`, and `-o` options that change nothing here,
such as `BatchMode` and `ServerAliveInterval`, are taken and ignored.
mjolnir does not compress. Anything else fails, `-A`, `-X`, and `-D`
included, rather than being dropped silently. `~/.ssh/config` is not read.

The config directory is `~/.config/mjolnir` on Linux,
`~/Library/Application Support/mjolnir` on macOS, and `%APPDATA%\mjolnir`
on Windows. Its `known_hosts` file pins one server per line, by the name you
type and its port:

```
server.example 7rS1...=
relay.example:7779 q3Vd...=
```

mjolnir never adds to the file and never offers to. A server without a line
or a `--peer` is refused.

Programs that run ssh can run `mjolnir shell` instead:

```sh
rsync -a -e 'mjolnir shell' server.example:/srv/data/ data/
GIT_SSH_COMMAND='mjolnir shell' git clone server.example:repo.git
```

scp and sftp take a single program for `-S`, so give them a script that
runs `exec mjolnir shell "$@"`.

The first word that is not an option after `HOST` starts the command, and
everything from there on belongs to it. Its words are joined with spaces
and given to the user's shell with `-c`, as ssh does, so quote what that
shell should not split. Without a command, the user's shell starts as a
login shell, on a terminal if stdin is one. It runs in the home directory
with the server's environment, less what describes the terminal or service
the server itself runs in, plus `TERM`, `COLORTERM`, `LANG`, `LANGUAGE`,
and `LC_*` from the client. The server takes no other variables.

`mjolnir shell` exits with the command's status, or 128 plus the signal
number if a signal ended it. It exits with 255 when mjolnir itself fails.

On a terminal, every key goes to the program, Ctrl-C included. `~.` at the
start of a line disconnects, for when the server no longer answers, and
`~~` there types one `~`. The program sees the terminal's size and every
change to it. Its stderr shares the terminal. Without a terminal, stderr
arrives as stderr.

The pauses between keys can tell a listener on the network about what is
typed. So while you type in a terminal, the client sends one frame every
20 ms, with or without a key in it, until 1 to 3 seconds after the last
key, and the server answers each with one of its own, with or without an
echo. Frames with keys and small echoes have the same size as those with
nothing, and a password prompt looks like any other typing. That there is
typing, and for how long, still shows, and so does anything larger: more
than 62 bytes typed or 254 bytes of output within one interval, as with a
paste or a command's output, take a larger frame, and more than 254 or 1022
go out at once. A key waits up to 20 ms for its frame and an echo 5 ms more.
`-o ObscureKeystrokeTiming=no` turns this off, and `interval:MS` sets the
time between frames, as with ssh.

Leave out `-t` for piped input. A terminal has no end of input, so there
the end is only typed, as Ctrl-D, and a program that is still starting or
that reads single keys misses it. A script for a shell on a terminal must
end with `exit`.

A shell on a terminal ends when its program exits, even if something it
left in the background still holds the terminal. A command without one
ends once its output is closed too, as with ssh. When the client goes
away, the server sends the program SIGHUP. A session does not survive
that; run `tmux` or `screen` in the shell for one that does.

Output moves as fast as the terminal and the link take it. On Linux the
server keeps no more than 128 KiB of a terminal's output waiting in each
connection's socket, so what is still on its way when you press Ctrl-C
stays small. With a program flooding a 2 MB/s link with a 40 ms round trip,
Ctrl-C took 0.3 s to show, and 2.3 to 3.1 s without that limit. Through a
jump host more is on its way: Ctrl-C took 0.4 to 0.8 s there, and 3 to 5 s
with `--connections 4`, so leave that at 1 for a terminal behind `-J`.

The client runs on Windows too. The server's side needs Linux or macOS.

## Jump hosts

`-J KEY@HOST:PORT` on `tunnel` and `shell` reaches the server through
another tunnel server. `KEY` is that server's public key, which `shell`
also finds in `known_hosts`. Each `-J` is one hop, in order, and the last hop
connects to the address the command names, so names resolve there and not on
the client.

A jump host needs nothing but permission for the next address, for the same
client key:

```
permitopen="inner.example:7778" AAAA...= laptop
```

The session with the server behind it runs end to end, sealed under that
server's own keys. The jump host carries its connections as ordinary
streams, and can neither read them nor pose as the server. With K
connections per stream, each of them becomes a stream over the jump host.

## Permissions

A tunnel server that forwards to anywhere would hand every authorized key
the server's network position. So nothing is permitted by default: a key
may only open connections to targets matching a `permitopen` pattern, and
only listen on addresses matching a `permitlisten` pattern.

A pattern is `HOST:PORT`, where either side may be `*`, and `*` alone
matches everything. Hosts compare as the client wrote them, ignoring ASCII
case, before any name resolution: `localhost:22` does not permit
`127.0.0.1:22`, and a permitted name that resolves to a new address still
reaches it.

`--permit-open` and `--permit-listen` set the defaults for every key. A
line in the `--authorized` file can carry its own options, as in SSH's
`authorized_keys`, and a key with any `permitopen`, `permitlisten`, or
`shell` option gets exactly those instead of the defaults:

```
# Can reach the database, nothing else, and cannot send files.
permitopen="db.internal:5432" AAAA...= laptop
# Can publish one port on the server's loopback, reach nothing, and send files.
permitlisten="127.0.0.1:8080",transfer BBBB...= ci-runner
# Can open shells, and so do whatever the server's user can.
shell DDDD...= desktop
# Gets the --permit-* defaults, and can send files.
CCCC...= admin
```

Options are comma-separated `name=value` pairs with no spaces outside double
quotes; `shell` and `transfer` stand alone. A line with options grants only what they
name, so one authorized-keys file can serve both `mjolnir recv` and
`mjolnir tunnel-server`: `recv` takes files only from lines without options
and from lines that say `transfer`, and at startup names each key it leaves
out for being tunnel-only. The tunnel server ignores `transfer`, except
that `--permit-shell` does not reach a key whose line says it.

A shell is not confined by `permitopen` and `permitlisten`: the programs it
runs can connect and listen wherever the server's user can. It can also
read the server's private key and change its authorized-keys file.

Which side may start streams follows from the forward's direction. For
`-L`, the client asks and the server checks `permitopen`. For `-R`, the
server only ever reports a connection on a listener the client asked for,
and the client connects to the target it configured itself; the server
never names a destination, so it cannot steer the client anywhere.

## In another program

`mjolnir::tunnel` is the library behind these commands. [LIBRARY.md](LIBRARY.md)
says how to depend on it, and the documentation of its items has examples.
Beyond what the commands do, a program can:

- decide who may come in, and do what, while the server runs. It implements
  `Authorize`, which the server asks in the handshake before it answers the
  client. `Questions` sets how many questions are open at once, how long
  one may take, and how long answers are remembered. A client that is
  refused sees what it would see from a fixed list.
- take that back. The server asks about live sessions again at an interval,
  or when told to through a `ServerHandle`, which can also end every session
  of a key. Streams and listeners that the new permits do not cover end, and
  the rest goes on. An answer that a key may not come in ends all of its
  sessions, whoever it was for. If asking fails, sessions go on for
  `Questions::grace`, and nobody new gets in.
- set the server's `Limits`, among them a byte rate for each session. Each
  direction has the whole rate, and a key can have its own. What is over
  the rate waits, so TCP slows the sender down and nothing is lost.
- receive what the commands log as `Event`s. Without that, the library
  prints nothing.
- tell failures apart by `Error::kind`, and by the jump host they happened
  at.
- carry a tunnel over something else than TCP, among others over QUIC
  [through NATs](LIBRARY.md#without-a-port-to-reach).

Dropping the future of a running server or client ends its sessions and
resets the connections they carried.

## Protocol

Tunnels reuse the building blocks of [PROTOCOL.md](PROTOCOL.md): the
connection preamble, the Noise IK handshake and key schedule, and the
control channel framing. Fixed-layout fields are big-endian; control
messages are postcard-encoded.

### Versions

Versions from 0.6 on work with each other. What may change is therefore
limited:

- A control message may get fields at its end. A reader ignores bytes after
  the fields that it knows, and takes a message from an older peer that ends
  before the new ones, which postcard does not do by itself. Only `Hello`
  cannot grow, because of its fixed length.
- A tag is never used for anything else. A side that gets a tag it does not
  know ends the session, so a new message is sent only to a peer that is known
  to take it. The server can say what it takes in new fields of `Welcome`.
- Everything else, such as frames and key derivation, changes only with the
  version in the preamble.

### Connections

Connections are TCP connections, unless a program brings others. Every
connection needs to deliver its bytes whole and in order, and to end in each
direction on its own. Over iroh, each is a bidirectional QUIC stream that the
client opens, in connections with the ALPN `mjolnir/tunnel/2`.

Every connection starts with the preamble `"MJLN" | version u8 = 2 | kind
u8`, with kind 2 for the tunnel control connection and kind 3 for a stream
connection. A `recv` that gets kind 2 or 3, or a `tunnel-server` that gets
kind 0 or 1, logs the mistake and closes the connection.

### Handshake and keys

The control connection runs `Noise_IK_25519_ChaChaPoly_SHA256` with the
ML-KEM-768 exchange exactly as a transfer does, with the client as
initiator, but with the prologue `mjolnir tunnel v2`. A handshake made for a transfer therefore never opens a
tunnel session, nor the reverse. The server rejects unknown keys silently.

A connection's whole handshake has one deadline: 10 seconds from accept to
the client's `Hello`, or to a stream connection's hello and MAC check. At
most 256 connections may be in their handshake at once. When one more
arrives, the server does not refuse it: it closes the oldest connection of
the address that holds the most of them, so idle connections cannot lock
out new sessions or new streams, one source cannot push everyone else's
handshakes out, and a burst from one client is never refused while the
pool has room. A stream connection leaves the pool as soon as its MAC
verifies.

Keys come from the same `PRK` as a transfer's (`E(l)` is HKDF-Expand of the
label `l`), plus:

| Name | Derivation | Use |
|---|---|---|
| `k_ctrl_s2r`, `k_ctrl_r2s` | `E("ctrl s2r")`, `E("ctrl r2s")` | control messages client to server, server to client |
| `k_hello` | `E("hello")` | stream connection admission MAC |
| `session_id` | first 16 bytes of `E("session id")` | bound into every frame's AAD |
| `route` | first 16 bytes of `E("tunnel route")` | names the session in stream hellos |
| `k_stream(s,i,d)` | `E("tunnel" \| s u32 \| i u32 \| d u8)` | connection `i` of stream `s`, direction `d` (0 client to server, 1 server to client) |

### Control channel

Control messages are framed and sealed as in a transfer (`u32 len |
ChaCha20-Poly1305(k, nonce = 0u32 | counter u64, postcard(msg))`), at most
64 KiB each. The postcard enum tags are:

| Tag | Message | Direction | Meaning |
|---|---|---|---|
| 0 | `Hello { cipher }` | C to S | first message; proves the client is live and picks the frame cipher |
| 1 | `Welcome { max_conns }` | S to C | the session is up |
| 2 | `Open { stream, host, port, conns }` | C to S | start `-L` stream `stream` to `host:port` over `conns` connections |
| 3 | `Listen { id, host, port, conns }` | C to S | listen on `host:port` for `-R` |
| 4 | `Listening { id, addr }` | S to C | listener `id` is bound to `addr` |
| 5 | `ListenFailed { id, message }` | S to C | listener `id` was refused |
| 6 | `Incoming { listener, stream, from }` | S to C | listener `listener` accepted `from`; it travels as stream `stream` |
| 7 | `Close { stream, message }` | both | stream `stream` failed to start |
| 8 | `Error { message }` | both | the sender is ending the session |
| 9 | `Shell { stream, conns, user, command, env, tty, obscure }` | C to S | run a program as stream `stream` over `conns` connections, refused if `user` names another user than the server's; `tty` is its terminal's size (`cols, rows, xpixel, ypixel`, each u16), if it gets one, and `obscure` (u16) the milliseconds between [padded frames](#typing) |
| 10 | `Resize { stream, size }` | C to S | the terminal of shell `stream` has a new size |
| 11 | `Exited { stream, status }` | S to C | the program of shell `stream` exited; its output may still be on the way |

Tags 9 to 11 are newer than mjolnir 0.5, which ends a session that uses
them as malformed.

Noise message 1 can be replayed, so the server keeps a connection out of
the session until its `Hello` decrypts, within the handshake deadline.
`Hello` seals to a fixed 18 bytes, and the server reads exactly that many
straight from the socket, so a peer that only replayed message 1 can make
it buffer at most 22 bytes, the same standard as a transfer's `Confirm`.
Only then does it register the session under its `route` and answer
`Welcome`; the session is registered before `Welcome` goes out, so a
stream connection opened on seeing it always finds the session. A session
that would exceed the server's or its key's limit is answered with `Error`
instead, as is a `Hello` naming AES-256-GCM to a Windows ARM64 server whose
CPU lacks the ARMv8 Cryptography Extension.

The server queues at most 64 control messages for a client. A client that
stops reading its control connection is not read either once that queue
fills, and a control write that stalls for 10 seconds ends the session.
Host names in `Open` and `Listen` are at most 255 bytes, the DNS limit;
longer ones are a protocol error.

Client stream ids are 1, 2, 3, ... in the order of their `Open`s; server
stream ids (for `-R`) are `0x80000000`, `0x80000001`, ..., the top bit set
over a counter from 0. Each
side refuses an id from the other that is not above every earlier one,
which lets the server tell a stream that is still to come from one that
is over, and keeps an id, and so its keys and frame counters, from being
used twice. A session that has used all 2^31 server ids takes no further
`-R` connections; a new session starts the ids afresh.

A server inside [another program](#in-another-program) may change what a
key is permitted while its session is up. A stream that is no longer
covered ends, and the server sends `Close` for it. A listener that is no
longer covered ends with its streams, and the server sends `ListenFailed`
for it, on which mjolnir 0.6 and older end their session. A key that is no
longer authorized gets `Error`, and its session ends.

### Shells

A `Shell` with a terminal takes one stream. One without takes two, `stream`
and `stream + 1`: the first carries stdin and stdout, and the second, over
one connection, stderr. The client's direction of the second ends at once.

The server starts the program once all connections have arrived, and only
then admits them. If it cannot, it sends `Close` for `stream`. When the
program exits, the server sends `Exited`, and drops any input that still
comes. The client then ends its input, and the shell is over when every
stream has ended. The server ends a terminal's output when nothing holds
the terminal, or, once the program has exited, when it has been silent for
100 ms or has sent 1 MiB more. It writes the end of the client's input to a
terminal as Ctrl-D, twice in the middle of a line. A `Resize` for a shell
that has ended is ignored.

A shell whose streams fail, or whose control connection closes, is hung up
on: the server closes its terminal and sends SIGHUP and SIGCONT to the
program's process group.

### Typing

A shell with a terminal and `obscure` set hides its user's typing. The
first key goes out at once in a padded frame, and from then on the client
sends one every `obscure` ms with what was typed since the last. It stops
1 to 3 seconds after the last key, at random. The server answers each padded
frame with exactly one, 5 ms after it came, with what the program wrote by
then. It holds output for the next answer while such frames come, and until
`3 * obscure + 50` ms after the last. The client's frames hold 64 bytes of
plaintext and the server's 256, or the next power of two that fits. Input
over 254 bytes and output over 1022 go out at once as data frames. A server
that owes 64 answers skips further ones.

### Stream connections

For each stream, the client opens `conns` connections, in parallel, right
after sending `Open` (for `-L`) or on `Incoming` (for `-R`):

```
C -> S : preamble (kind 3)
S -> C : challenge (32 random bytes)
C -> S : route[16] | stream u32 | conn u32 | HMAC-SHA256(k_hello, challenge | stream | conn)
         ... the server connects to the target and gathers all conns connections ...
S -> C : 0x01 (admitted)
```

The server finds the session by `route` and checks the MAC in constant
time. A connection can arrive before its stream's `Open` is read, since
they travel on different TCP connections; one naming a client id above the
highest seen waits up to 15 seconds for it. Each connection index is taken
once. Once all `conns` connections are in and (for `-L`) the target
connection is up, the server writes the admission byte on every one of
them and the stream starts. If the target is refused or not permitted, or
the connections do not all arrive within 15 seconds, the server sends
`Close` with the reason and drops the connections. For `-R`, the client
connects to its target while its connections are admitted, and sends
`Close` if that fails.

### Frames

After admission, each connection carries frames both ways:

```
header = seq u64 | kind u32 (0 = data, 1 = fin, 2 = padded) | ct_len u32
frame  = header | AEAD(k_stream(s, i, d), nonce = 0u32 | k u64,
                       aad = session_id | header, plaintext)
```

`k` counts frames per connection and direction from 0, so a frame cannot
be replayed, dropped, or reordered within a connection without failing to
open. `seq` numbers the frames of one direction of the stream across all
its connections, and each connection carries increasing `seq`s, which the
receiver enforces. A data frame holds 1 to 65536 plaintext bytes; a fin
frame holds none and ends that direction, like a TCP half-close. A padded
frame holds `len u16 | data | zeros`, at most 1024 bytes, and stands for
its data, which may be empty.

The sender reads its local socket, numbers each read as a frame, and hands
frames to whichever connection's writer is free, in order. The receiver
puts frames back in `seq` order in a buffer of at most `(K + 1) * 2` MiB (up
to 64 MiB) per stream, and all streams of one process (a server or a
client) share 256 MiB for out-of-order frames on top of that; the frame
the receiver needs next is always accepted, whatever the buffers hold.
The receiver stops reading the connections that are ahead, and TCP flow
control slows the sender. Because each connection's `seq`s increase, the
receiver knows which connections can still deliver the frame it needs
next; once none can, because they have all passed it or closed, the stream
aborts rather than waiting. A peer that sends frames out of order on one
connection, or that skips a frame, therefore aborts its own stream and
nothing else.

Each side shuts down its connections' write halves only once it has
written everything the peer sent to its local socket, and a stream ends
cleanly once both directions have delivered their fin and every connection
has been shut down by its peer. A clean end on one side therefore means
the other side wrote all of its data out to its socket; what happens to
those bytes afterwards is the application's TCP connection, as ever. A
stream aborts on any error: a frame that fails to open, a connection that
fails, or every connection closing before the peer's fin. An aborted
stream closes its connections, which the peer sees as the connections
ending without a fin, and resets its local TCP connection (`SO_LINGER` 0),
so an application sees a failure rather than an end of stream that would
pass a cut-off download as complete. On macOS the reset waits, up to a
second, until the application's side has acknowledged everything written
to it: macOS takes a reset only at the sequence number it last
acknowledged, and would otherwise miss one that follows fresh data. A
stream whose setup fails resets the application's connection the same
way. One failed connection aborts its
whole stream: frames on it are lost, and there is no retransmission above
TCP.

When the control connection closes cleanly, the session takes no new
streams and drops its listeners, but its running streams finish on their
own terms. When it ends any other way, with an error, an `Error` message,
or the server stopping, every stream of the session ends with it, and so
do its streams' local connections, with a reset. Ctrl-C or a service
stop on either side resets the connections that side's streams carried before it exits. No
stream carries over to a client's next session: stream ids start again
at 1, under the new session's keys.

### Limits

These are the limits of `mjolnir tunnel-server`. A program that runs the
server itself can set others for the sessions, for the streams of one session
and their connections, for connections per stream (up to 32), and for what
all streams together may buffer.

| Limit | Value |
|---|---|
| Connections per stream | 32 |
| Streams per session, starting or running | 256 |
| Stream connections per session, over all its streams | 512 |
| `-R` listeners per session | 64 |
| Sessions on the server | 256, at most 8 per key |
| `-L` streams per client, starting or running | 256; the listener accepts only while one is free |
| Connections in their handshake at once | 256; a full pool closes the oldest connection of the address with the most |
| A connection's handshake, from accept | 10 s |
| Control messages queued for a client | 64; a write that stalls 10 s ends the session |
| Host name in `Open` and `Listen` | 255 bytes |
| Out-of-order frames buffered | `(K + 1) * 2` MiB per stream, up to 64 MiB; 256 MiB per process over all streams, plus one frame per stream |
| Connecting to a target | 10 s |
| Gathering a stream's connections | 15 s |

Over iroh, a QUIC connection on which no client has authenticated has 10
seconds, 4 streams and a window of 64 KiB. At most 256 of them are kept, and
one more closes the oldest from where the most come. One without a session is
closed after 30 seconds.
