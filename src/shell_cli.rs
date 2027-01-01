//! `mjolnir shell`: ssh's command line on a mjolnir session. The options
//! that make sense here mean what they mean to ssh, so scripts and programs
//! that run ssh, such as rsync and git, can run this instead.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{ArgAction, Args};

use mjolnir::keys::{default_key_path, default_known_hosts_path, known_host_key};
use mjolnir::printable::escape;
use mjolnir::tunnel::{self, Events, ForwardSpec, HostPort, Jump, ShellRequest, TunnelClient};
use mjolnir::{Cipher, PrivateKey, PublicKey, terminal};

/// How `mjolnir shell` exits when it fails itself, as ssh does.
pub const FAILED: i32 = 255;

/// A program that runs ssh and the script it runs in ssh's place may both
/// give an option. As with ssh, the first value counts, so these are lists;
/// of `-e` and `-c` it is the last, ahead of what `-o` says.
#[derive(Args)]
pub struct ShellArgs {
    /// Private key file [default: mjolnir.key in the config directory]
    #[arg(short = 'i', long = "key", value_name = "PATH", action = ArgAction::Append)]
    key: Vec<PathBuf>,
    /// The server's public key [default: its line in known_hosts in the
    /// config directory]
    #[arg(long, value_name = "KEY")]
    peer: Option<PublicKey>,
    /// Port of the server [default: 7778]
    #[arg(short = 'p', long, action = ArgAction::Append)]
    port: Vec<u16>,
    /// User to run as. The server refuses any but its own.
    #[arg(short = 'l', long = "login", value_name = "USER", action = ArgAction::Append)]
    user: Vec<String>,
    /// Go through other tunnel servers: [KEY@]HOST[:PORT], separated by
    /// commas or repeated, first hop first.
    #[arg(short = 'J', long = "jump", value_name = "HOP", value_delimiter = ',')]
    jumps: Vec<String>,
    /// Run a command on a terminal; twice, even if stdin is not one.
    #[arg(short = 't', action = ArgAction::Count, overrides_with = "no_tty")]
    tty: u8,
    /// Run without a terminal.
    #[arg(short = 'T', overrides_with = "tty")]
    no_tty: bool,
    /// Read nothing from stdin.
    #[arg(short = 'n')]
    no_stdin: bool,
    /// Run nothing, only forward ports.
    #[arg(short = 'N', conflicts_with_all = ["command", "subsystem"])]
    no_command: bool,
    /// Forward a port here to the server's side: [BIND:]PORT:HOST:HOSTPORT
    /// (repeatable).
    #[arg(short = 'L', value_name = "SPEC")]
    local: Vec<ForwardSpec>,
    /// Forward a port on the server to this side: [BIND:]PORT:HOST:HOSTPORT
    /// (repeatable).
    #[arg(short = 'R', value_name = "SPEC")]
    remote: Vec<ForwardSpec>,
    /// Connect stdin and stdout to HOST:PORT from the server, and run
    /// nothing.
    #[arg(short = 'W', value_name = "HOST:PORT", conflicts_with_all = ["command", "subsystem", "no_command"])]
    stdio: Option<HostPort>,
    /// Character that, typed at the start of a line, makes `.` disconnect;
    /// `none` for no such character [default: ~]
    #[arg(short = 'e', value_name = "CHAR", action = ArgAction::Set)]
    escape: Vec<EscapeChar>,
    /// `aes256gcm`, `chacha20poly1305`, or ssh's names for them.
    #[arg(short = 'c', long, value_parser = parse_cipher, action = ArgAction::Set)]
    cipher: Vec<Cipher>,
    /// Connections to stripe each stream across.
    #[arg(long, default_value_t = 1)]
    connections: u32,
    /// An ssh option by name, KEY=VALUE (repeatable).
    #[arg(short = 'o', value_name = "OPTION")]
    options: Vec<String>,
    /// Log every stream.
    #[arg(short = 'v', long, action = ArgAction::Count)]
    verbose: u8,
    /// COMMAND names a subsystem. Only `sftp` is known.
    #[arg(short = 's')]
    subsystem: bool,
    /// Print the settings this command line comes to, and exit. git asks
    /// for this to find out whether it runs ssh.
    #[arg(short = 'G', hide = true)]
    print_config: bool,
    /// Taken for ssh's sake, and true of every session: quiet, and without
    /// compression, X11, agent, or credential forwarding.
    #[arg(short = 'q', hide = true, action = ArgAction::Count)]
    quiet: u8,
    #[arg(short = 'C', hide = true)]
    compress: bool,
    #[arg(short = 'x', hide = true)]
    no_x11: bool,
    #[arg(short = 'a', hide = true)]
    no_agent: bool,
    #[arg(short = 'k', hide = true)]
    no_credentials: bool,
    /// [USER@]HOST or [USER@]HOST:PORT
    #[arg(value_name = "DESTINATION")]
    destination: String,
    /// Command for the remote user's shell, its words joined with spaces;
    /// a login shell without one.
    #[arg(trailing_var_arg = true, value_name = "COMMAND")]
    command: Vec<String>,
}

/// What `-e` takes: a character, `^` and a letter, or `none`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EscapeChar(Option<u8>);

impl FromStr for EscapeChar {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(EscapeChar(match *s.as_bytes() {
            [c] if c.is_ascii() => Some(c),
            [b'^', c @ b'@'..=b'_' | c @ b'a'..=b'z'] => Some(c & 0x1f),
            _ if s == "none" => None,
            _ => bail!("{s:?} is not a character, ^ and a letter, or none"),
        }))
    }
}

/// The first cipher of a comma-separated list, as ssh takes, that mjolnir
/// has.
fn parse_cipher(list: &str) -> Result<Cipher> {
    list.split(',')
        .find_map(|name| match name {
            "aes256gcm" | "aes256-gcm@openssh.com" => Some(Cipher::Aes256Gcm),
            "chacha20poly1305" | "chacha20-poly1305@openssh.com" => Some(Cipher::ChaCha20Poly1305),
            _ => None,
        })
        .with_context(|| format!("no known cipher in {list:?} (aes256gcm, chacha20poly1305)"))
}

/// ssh options that ask for what always holds here, or for something whose
/// absence changes nothing a caller could rely on.
const IGNORED_OPTIONS: &[&str] = &[
    "addkeystoagent",
    "batchmode",
    "checkhostip",
    "compression",
    "connectionattempts",
    "controlmaster",
    "controlpath",
    "controlpersist",
    // A forward that cannot be set up always ends the client.
    "exitonforwardfailure",
    "forwardagent",
    "forwardx11",
    "hostkeyalgorithms",
    "identitiesonly",
    "kexalgorithms",
    "loglevel",
    "macs",
    "numberofpasswordprompts",
    "passwordauthentication",
    "preferredauthentications",
    "pubkeyauthentication",
    "sendenv",
    "serveralivecountmax",
    "serveraliveinterval",
    // The key is always checked, so asking for less changes nothing.
    "stricthostkeychecking",
    "tcpkeepalive",
    "updatehostkeys",
    "visualhostkey",
];

/// What only `-o` can say.
#[derive(Default)]
struct Named {
    known_hosts: Option<PathBuf>,
    connect_timeout: Option<Duration>,
    obscure: Option<Obscure>,
}

/// `ObscureKeystrokeTiming`: `yes`, `no`, or `interval:MILLISECONDS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Obscure(Option<Duration>);

impl Default for Obscure {
    /// ssh's interval too.
    fn default() -> Self {
        Obscure(Some(Duration::from_millis(20)))
    }
}

impl FromStr for Obscure {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let s = s.to_ascii_lowercase();
        Ok(match s.as_str() {
            "yes" | "true" => Obscure::default(),
            "no" | "false" => Obscure(None),
            _ => {
                let ms = s.strip_prefix("interval:").and_then(|ms| ms.parse().ok());
                let ms = ms.filter(|ms| (1..=1000).contains(ms));
                let ms = ms.context("not yes, no, or interval:MS with 1 to 1000 ms")?;
                Obscure(Some(Duration::from_millis(ms)))
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TtyWish {
    /// For a login shell, if stdin is a terminal.
    Auto,
    No,
    /// If stdin is a terminal.
    Yes,
    Force,
}

/// `[USER@]HOST[:PORT]`. An IPv6 address with a port needs brackets.
fn parse_destination(s: &str) -> Result<(Option<&str>, String, Option<u16>)> {
    let (user, host) = match s.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, s),
    };
    ensure!(!host.is_empty(), "{s:?} names no host");
    ensure!(user != Some(""), "{s:?} names no user");
    if host.starts_with('[') || host.matches(':').count() == 1 {
        if let Some(bare) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            return Ok((user, bare.into(), None));
        }
        let HostPort { host, port } = host.parse()?;
        return Ok((user, host, Some(port)));
    }
    Ok((user, host.into(), None))
}

impl ShellArgs {
    /// Fills in what `-o` options say and the command line does not.
    /// Returns the options that have no letter.
    fn apply_options(&mut self) -> Result<Named> {
        let mut named = Named::default();
        let (mut tty, mut clear) = (None, None);
        for option in std::mem::take(&mut self.options) {
            // NAME=VALUE, NAME VALUE, or NAME = VALUE.
            let (name, value) = option
                .trim()
                .split_once(|c: char| c == '=' || c.is_whitespace())
                .with_context(|| format!("-o {option}: not KEY=VALUE"))?;
            let (name, value) = (name.to_ascii_lowercase(), value.trim_start());
            let value = value.strip_prefix('=').unwrap_or(value).trim();
            let bad = || format!("-o {option}");
            let off = matches!(value.to_ascii_lowercase().as_str(), "no" | "none" | "false");
            match name.as_str() {
                "port" => self.port.push(value.parse().with_context(bad)?),
                "user" => self.user.push(value.into()),
                "identityfile" => self.key.push(expand_home(value)?),
                "escapechar" => self.escape.push(value.parse().with_context(bad)?),
                "ciphers" => self.cipher.push(parse_cipher(value).with_context(bad)?),
                "userknownhostsfile" if named.known_hosts.is_none() => {
                    named.known_hosts = Some(expand_home(value)?);
                }
                "connecttimeout" if named.connect_timeout.is_none() && !off => {
                    named.connect_timeout = Some(parse_time(value).with_context(bad)?);
                }
                "obscurekeystroketiming" if named.obscure.is_none() => {
                    named.obscure = Some(value.parse().with_context(bad)?);
                }
                // `none` stays in the list, so that a later one is not first.
                "proxyjump" if self.jumps.is_empty() => {
                    self.jumps = value.split(',').map(String::from).collect();
                }
                "requesttty" if tty.is_none() => {
                    tty = Some(match value.to_ascii_lowercase().as_str() {
                        "auto" => TtyWish::Auto,
                        "no" => TtyWish::No,
                        "yes" => TtyWish::Yes,
                        "force" => TtyWish::Force,
                        _ => bail!("-o {option}: not auto, no, yes, or force"),
                    });
                }
                "userknownhostsfile"
                | "connecttimeout"
                | "obscurekeystroketiming"
                | "proxyjump"
                | "requesttty" => {}
                // Turning on something mjolnir lacks must not pass silently.
                "forwardagent" | "forwardx11" if !off => {
                    bail!("-o {option}: mjolnir does not forward this")
                }
                "clearallforwardings" => {
                    if *clear.get_or_insert(!off) {
                        self.local.clear();
                        self.remote.clear();
                    }
                }
                "permitlocalcommand" | "remotecommand" | "tunnel" | "proxycommand" if off => {}
                name if IGNORED_OPTIONS.contains(&name) => {}
                _ => bail!("-o {option}: mjolnir shell does not have this option"),
            }
        }
        if self.tty == 0 && !self.no_tty {
            match tty {
                Some(TtyWish::No) => self.no_tty = true,
                Some(TtyWish::Yes) => self.tty = 1,
                Some(TtyWish::Force) => self.tty = 2,
                Some(TtyWish::Auto) | None => {}
            }
        }
        Ok(named)
    }

    /// The private key. mjolnir offers one, where ssh tries each in turn.
    fn load_key(&self) -> Result<PrivateKey> {
        let Some(path) = self.key.first() else {
            let path = default_key_path()?;
            return PrivateKey::load(&path).context("no -i, and the default key does not load");
        };
        ensure!(
            self.key.iter().all(|other| other == path),
            "mjolnir offers one key, and -i and IdentityFile name several"
        );
        PrivateKey::load(path)
    }

    fn wants_tty(&self) -> TtyWish {
        match self.tty {
            _ if self.no_tty => TtyWish::No,
            0 => TtyWish::Auto,
            1 => TtyWish::Yes,
            _ => TtyWish::Force,
        }
    }
}

/// A time as ssh takes it: seconds, or numbers with units, as in `1m30s`.
fn parse_time(s: &str) -> Result<Duration> {
    let bad = || format!("{s:?} is not a time such as 90 or 1m30s");
    let (mut total, mut rest) = (0u64, s);
    ensure!(!s.is_empty(), bad());
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit());
        let (number, unit) = rest.split_at(digits.unwrap_or(rest.len()));
        let mut unit = unit.chars();
        let seconds = match unit.next().map(|c| c.to_ascii_lowercase()) {
            None | Some('s') => 1,
            Some('m') => 60,
            Some('h') => 60 * 60,
            Some('d') => 24 * 60 * 60,
            Some('w') => 7 * 24 * 60 * 60,
            Some(_) => bail!(bad()),
        };
        let number: u64 = number.parse().with_context(bad)?;
        total = number
            .checked_mul(seconds)
            .and_then(|more| total.checked_add(more))
            .with_context(bad)?;
        rest = unit.as_str();
    }
    Ok(Duration::from_secs(total))
}

/// `~/` as a path, which nobody expands inside an `-o` value.
fn expand_home(path: &str) -> Result<PathBuf> {
    match path.strip_prefix("~/") {
        Some(rest) => {
            let home = std::env::home_dir().context("the home directory is not known")?;
            Ok(home.join(rest))
        }
        None => Ok(path.into()),
    }
}

/// The key pinned for `addr` in the known-hosts file. `or` is the other way
/// to give it.
fn pinned(known_hosts: Option<&Path>, addr: &HostPort, or: &str) -> Result<PublicKey> {
    let path = match known_hosts {
        Some(path) => path.to_path_buf(),
        None => default_known_hosts_path()?,
    };
    known_host_key(&path, addr)?.with_context(|| {
        format!(
            "the public key of {addr} is not known: get it from the server, not over this \
             network, and add the line \"{addr} PUBLIC_KEY\" to {}, or {or}",
            path.display()
        )
    })
}

/// `[KEY@]HOST[:PORT]`, or with a user name, which a hop has no use for.
fn parse_jump(s: &str, known_hosts: Option<&Path>) -> Result<Jump> {
    let (before, host, port) = parse_destination(s).with_context(|| format!("-J {s}"))?;
    let addr = HostPort {
        host,
        port: port.unwrap_or(tunnel::DEFAULT_PORT),
    };
    let peer = match before.map(PublicKey::from_str) {
        Some(Ok(key)) => key,
        // A mistyped key, which must not turn into a user nobody asked for.
        Some(Err(e)) if before.is_some_and(|b| b.len() > 32 || b.contains(['=', '+', '/'])) => {
            return Err(e).with_context(|| format!("-J {s}"));
        }
        _ => pinned(known_hosts, &addr, &format!("write -J KEY@{addr}"))
            .with_context(|| format!("-J {s}"))?,
    };
    Ok(Jump { addr, peer })
}

/// Runs a known subsystem, wherever the server's system keeps it.
fn subsystem(command: &[String]) -> Result<String> {
    match command {
        [name] if name == "sftp" => Ok("exec sh -c 'for p in /usr/lib/openssh/sftp-server \
             /usr/lib/ssh/sftp-server /usr/libexec/openssh/sftp-server \
             /usr/libexec/sftp-server; do [ -x $p ] && exec $p; done; \
             echo no sftp-server on this server >&2; exit 127'"
            .into()),
        _ => bail!("the only subsystem is sftp"),
    }
}

/// Runs what the command line asks for, and returns the status to exit
/// with.
pub async fn run(mut args: ShellArgs, stopped: impl Future<Output = ()>) -> Result<i32> {
    let named = args.apply_options()?;
    let known_hosts = named.known_hosts.as_deref();
    let (user, host, port) = parse_destination(&args.destination)?;
    ensure!(
        port.is_none() || args.port.is_empty() || port.as_ref() == args.port.first(),
        "{} and -p name different ports",
        args.destination
    );
    let addr = HostPort {
        host,
        port: port
            .or(args.port.first().copied())
            .unwrap_or(tunnel::DEFAULT_PORT),
    };
    let user = args.user.first().cloned().or(user.map(String::from));
    if args.print_config {
        if let Some(user) = user {
            println!("user {user}");
        }
        println!("hostname {}\nport {}", addr.host, addr.port);
        return Ok(0);
    }
    let key = args.load_key()?;
    let peer = match args.peer {
        Some(peer) => peer,
        None => pinned(known_hosts, &addr, "pass --peer")?,
    };
    let jumps = args
        .jumps
        .iter()
        .filter(|hop| !hop.eq_ignore_ascii_case("none"));
    let mut cfg = tunnel::ClientConfig::new(addr.to_string(), key, peer);
    cfg.jumps = jumps
        .map(|hop| parse_jump(hop, known_hosts))
        .collect::<Result<_>>()?;
    cfg.cipher = args.cipher.first().copied().unwrap_or_default();
    cfg.conns = args.connections;
    cfg.local = std::mem::take(&mut args.local);
    cfg.remote = std::mem::take(&mut args.remote);
    cfg.events = Events::stderr();
    cfg.verbose = args.verbose > 0;
    let work = async {
        let picked: Vec<_> = cfg
            .remote
            .iter()
            .map(|spec| spec.listen.port == 0)
            .collect();
        let connecting = TunnelClient::connect(cfg);
        let client = match named.connect_timeout {
            // Zero is no limit.
            Some(limit) if !limit.is_zero() => tokio::time::timeout(limit, connecting)
                .await
                .map_err(|_| anyhow!("no connection within {limit:?}"))??,
            _ => connecting.await?,
        };
        // Nobody else can say which port the server picked.
        for (addr, _) in client.remote_addrs().iter().zip(picked).filter(|(_, p)| *p) {
            if args.quiet == 0 && args.verbose == 0 {
                eprintln!("mjolnir: the server listens on {}", escape(addr));
            }
        }
        if let Some(target) = args.stdio.clone() {
            if args.no_stdin {
                let (input, output) = (tokio::io::empty(), terminal::output());
                client.carry(target, input, output).await?;
                return Ok(0);
            }
            client.stdio(target).await?;
            return Ok(0);
        }
        if args.no_command {
            client.run().await?;
            return Ok(0);
        }
        let obscure = named.obscure.unwrap_or_default();
        shell(client, &args, user, obscure).await
    };
    tokio::select! {
        status = work => status,
        () = stopped => Err(anyhow!("interrupted")),
        signal = terminal::terminated() => Err(anyhow!("stopped by {signal}")),
    }
}

async fn shell(
    client: TunnelClient,
    args: &ShellArgs,
    user: Option<String>,
    Obscure(obscure): Obscure,
) -> Result<i32> {
    let command = match args.command.as_slice() {
        [] if args.subsystem => bail!("-s needs the name of a subsystem"),
        [] => None,
        words if args.subsystem => Some(subsystem(words)?),
        words => Some(words.join(" ")),
    };
    let on_terminal = terminal::stdin_is_terminal() && !args.no_stdin;
    let wish = args.wants_tty();
    let wanted = wish == TtyWish::Yes || wish == TtyWish::Auto && command.is_none();
    ensure!(
        !wanted || args.no_stdin || !terminal::stdin_is_stand_in(),
        "this window is not a Windows console; run `winpty mjolnir ...`, or pass -T for no terminal"
    );
    let tty = match wish {
        TtyWish::No => false,
        TtyWish::Auto => command.is_none() && on_terminal,
        TtyWish::Yes if !on_terminal => {
            eprintln!("mjolnir: no terminal, since stdin is not one; -tt asks for one anyway");
            false
        }
        TtyWish::Yes | TtyWish::Force => true,
    };
    let size = terminal::sizes()?;
    let mut request = ShellRequest::default();
    request.user = user;
    request.command = command;
    request.env = terminal::environment(tty);
    request.tty = tty.then(|| *size.borrow());
    request.obscure = obscure;
    // Raw until this function's future ends, however it ends.
    let raw = OnceCell::new();
    let started = || {
        if tty && on_terminal {
            let _ = raw.set(terminal::RawMode::enter()?);
        }
        Ok(())
    };
    let (out, err) = (terminal::output(), terminal::errors());
    if args.no_stdin {
        let input = tokio::io::empty();
        let status = client.shell(request, input, out, err, size, started);
        return Ok(status.await?);
    }
    // As with ssh, only a terminal has the escape.
    let escape = args.escape.first().map_or(Some(b'~'), |c| c.0);
    let escape = escape.filter(|_| tty && on_terminal);
    let input = terminal::Escape::new(terminal::input(tty && on_terminal), escape);
    let status = client.shell(request, input, out, err, size, started);
    Ok(status.await?)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    // As `Cmd::Shell` has it.
    #[derive(Parser)]
    #[command(args_override_self = true)]
    struct Line {
        #[command(flatten)]
        args: ShellArgs,
    }

    fn parse(line: &[&str]) -> ShellArgs {
        let mut args = Line::try_parse_from([&["shell"], line].concat())
            .unwrap_or_else(|e| panic!("{line:?}: {e}"))
            .args;
        args.apply_options().unwrap();
        args
    }

    #[test]
    fn destinations_are_sshs_plus_a_port() {
        let ok = |s, user, host: &str, port| {
            assert_eq!(
                parse_destination(s).unwrap(),
                (user, host.into(), port),
                "{s}"
            );
        };
        ok("vps", None, "vps", None);
        ok("me@vps", Some("me"), "vps", None);
        ok("me@corp@vps:22", Some("me@corp"), "vps", Some(22));
        ok("fe80::1", None, "fe80::1", None);
        ok("[fe80::1]", None, "fe80::1", None);
        ok("me@[fe80::1]:22", Some("me"), "fe80::1", Some(22));
        for bad in ["", "me@", "@vps", "vps:x", "[fe80::1"] {
            assert!(parse_destination(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn options_end_where_the_command_starts() {
        let args = parse(&["-p", "9", "vps", "-v", "ls", "-la", "-p", "--", "x"]);
        assert_eq!((&args.port[..], args.verbose), (&[9][..], 1));
        assert_eq!(args.command, ["ls", "-la", "-p", "--", "x"]);
        assert_eq!(parse(&["-tt", "vps"]).wants_tty(), TtyWish::Force);
        assert_eq!(parse(&["-t", "vps", "top"]).wants_tty(), TtyWish::Yes);
        assert_eq!(parse(&["-J", "a,b:1", "vps"]).jumps, ["a", "b:1"]);
    }

    /// The command lines rsync, git, and scp run, as captured from them.
    #[test]
    fn programs_that_run_ssh_are_understood() {
        let args = parse(&[
            "-l",
            "user",
            "host",
            "rsync",
            "--server",
            "--sender",
            "-e.LsfxCIvu",
            ".",
            "/x",
        ]);
        assert_eq!(args.user, ["user"]);
        assert_eq!(
            args.command.join(" "),
            "rsync --server --sender -e.LsfxCIvu . /x"
        );

        let args = parse(&["-G", "-o", "SendEnv=GIT_PROTOCOL", "-p", "99", "user@host"]);
        assert!(args.print_config);
        let args = parse(&[
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "user@host",
            "git-upload-pack 'x'",
        ]);
        assert_eq!(args.command, ["git-upload-pack 'x'"]);

        let args = parse(&[
            "-x",
            "-oPermitLocalCommand=no",
            "-oClearAllForwardings=yes",
            "-oRemoteCommand=none",
            "-oRequestTTY=no",
            "-oControlMaster=no",
            "-oForwardAgent=no",
            "-l",
            "user",
            "-s",
            "--",
            "host",
            "sftp",
        ]);
        assert!(args.subsystem);
        assert_eq!(args.wants_tty(), TtyWish::No);
        assert_eq!(
            (args.destination.as_str(), args.command.join(" ")),
            ("host", "sftp".into())
        );
    }

    #[test]
    fn named_options_yield_to_flags_and_unknown_ones_fail() {
        let args = parse(&[
            "-p",
            "1",
            "-oPort=2",
            "-oUser=a",
            "-oUser=b",
            "-o",
            "ProxyJump j",
            "h",
        ]);
        assert_eq!((args.port[0], &args.user[0][..]), (1, "a"));
        assert_eq!(args.jumps, ["j"]);
        assert_eq!(
            parse(&["-oRequestTTY=force", "h"]).wants_tty(),
            TtyWish::Force
        );
        assert_eq!(
            parse(&["-T", "-oRequestTTY=force", "h"]).wants_tty(),
            TtyWish::No
        );
        let args = parse(&["-oProxyJump = none", "-oProxyJump=j", "h"]);
        assert_eq!(args.jumps, ["none"]);
        let args = parse(&[
            "-L",
            "1:h:1",
            "-oClearAllForwardings = no",
            "-oPort = 5",
            "h",
        ]);
        assert_eq!((args.local.len(), args.port[0]), (1, 5));
        let args = parse(&["-oCiphers=chacha20-poly1305@openssh.com", "h"]);
        assert_eq!(args.cipher, [Cipher::ChaCha20Poly1305]);
        for bad in [
            "ForwardAgent=yes",
            "ForwardAgent = yes",
            "ProxyCommand=nc h 1",
            "Ciphers=rot13",
            "Bogus=1",
            "Port",
        ] {
            let mut args = Line::try_parse_from(["shell", "-o", bad, "h"])
                .unwrap()
                .args;
            assert!(args.apply_options().is_err(), "{bad}");
        }
    }

    /// As when both a script and the program that runs it give an option.
    #[test]
    fn repeated_options_are_taken_as_ssh_takes_them() {
        let args = parse(&[
            "-p", "1", "-p", "2", "-l", "a", "-l", "b", "-x", "-x", "-n", "-n", "-C", "-C", "h",
        ]);
        assert_eq!((args.port[0], &args.user[0][..]), (1, "a"));
        assert!(args.no_stdin);
        let wish = |line: &[&str]| parse(line).wants_tty();
        assert_eq!(wish(&["-T", "-t", "h"]), TtyWish::Yes);
        assert_eq!(wish(&["-t", "-T", "h"]), TtyWish::No);
        assert_eq!(wish(&["-t", "-t", "h"]), TtyWish::Force);
        assert!(parse(&["-i", "a", "-i", "b", "h"]).load_key().is_err());
        let args = parse(&["-e", "a", "-oEscapeChar=c", "-e", "b", "h"]);
        assert_eq!(args.escape[0], EscapeChar(Some(b'b')));
        let args = parse(&["-c", "aes256gcm", "-c", "chacha20poly1305", "h"]);
        assert_eq!(args.cipher, [Cipher::ChaCha20Poly1305]);
        let clear = |first: &str, then: &str| {
            let option = |value| format!("-oClearAllForwardings={value}");
            parse(&["-L", "1:h:1", &option(first), &option(then), "h"])
                .local
                .is_empty()
        };
        assert!(clear("yes", "no") && !clear("no", "yes"));
    }

    #[test]
    fn times_are_sshs() {
        let seconds = |s| parse_time(s).ok().map(|time| time.as_secs());
        for (s, want) in [
            ("0", 0),
            ("30", 30),
            ("30s", 30),
            ("1m30s", 90),
            ("1H", 3600),
            ("1w1", 604801),
        ] {
            assert_eq!(seconds(s), Some(want), "{s}");
        }
        for bad in ["", "m", "-1", "1y", "1.5", "99999999999999999w"] {
            assert_eq!(seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn keystroke_timing_is_obscured_as_asked() {
        let ms = |s: &str| {
            let obscure = s.parse::<Obscure>().ok()?.0;
            Some(obscure.map_or(0, |every| every.as_millis()))
        };
        assert_eq!(ms("yes"), Some(20));
        assert_eq!(ms("No"), Some(0));
        assert_eq!(ms("interval:80"), Some(80));
        for bad in ["", "80", "interval:0", "interval:1001", "interval:x"] {
            assert_eq!(ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_mistyped_jump_key_is_no_user() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let key = PrivateKey::generate().public_key();
        std::fs::write(&known_hosts, format!("hop {key}\n")).unwrap();
        let jump = |s: &str| parse_jump(s, Some(&known_hosts)).map(|jump| jump.peer);
        assert_eq!(jump("hop").unwrap(), key);
        assert_eq!(jump("me@hop").unwrap(), key);
        assert_eq!(jump(&format!("{key}@other")).unwrap(), key);
        let cut = &key.to_string()[1..];
        assert!(jump(&format!("{cut}@hop")).is_err());
        assert!(jump("other").is_err());
    }

    #[test]
    fn escape_characters() {
        let parse = |s: &str| s.parse::<EscapeChar>().ok().map(|c| c.0);
        assert_eq!(parse("~"), Some(Some(b'~')));
        assert_eq!(parse("^]"), Some(Some(0x1d)));
        assert_eq!(parse("^a"), Some(Some(1)));
        assert_eq!(parse("none"), Some(None));
        assert_eq!(parse("ab"), None);
        assert_eq!(parse(""), None);
    }
}
