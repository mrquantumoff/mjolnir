//! `mjolnir shell`: ssh's command line on a mjolnir session. The options
//! that make sense here mean what they mean to ssh, so scripts and programs
//! that run ssh, such as rsync and git, can run this instead.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{ArgAction, Args};

use mjolnir::keys::{default_key_path, default_known_hosts_path, known_host_key};
use mjolnir::tunnel::{self, ForwardSpec, HostPort, Jump, ShellRequest, TunnelClient};
use mjolnir::{Cipher, PrivateKey, PublicKey, terminal};

/// How `mjolnir shell` exits when it fails itself, as ssh does.
pub const FAILED: i32 = 255;

#[derive(Args)]
pub struct ShellArgs {
    /// Private key file [default: mjolnir.key in the config directory]
    #[arg(short = 'i', long = "key", value_name = "PATH")]
    key: Option<PathBuf>,
    /// The server's public key [default: its line in known_hosts in the
    /// config directory]
    #[arg(long, value_name = "KEY")]
    peer: Option<PublicKey>,
    /// Port of the server [default: 7778]
    #[arg(short = 'p', long)]
    port: Option<u16>,
    /// User to run as. The server refuses any but its own.
    #[arg(short = 'l', long = "login", value_name = "USER")]
    user: Option<String>,
    /// Go through other tunnel servers: [KEY@]HOST[:PORT], separated by
    /// commas or repeated, first hop first.
    #[arg(short = 'J', long = "jump", value_name = "HOP", value_delimiter = ',')]
    jumps: Vec<String>,
    /// Run a command on a terminal; twice, even if stdin is not one.
    #[arg(short = 't', action = ArgAction::Count)]
    tty: u8,
    /// Run without a terminal.
    #[arg(short = 'T', conflicts_with = "tty")]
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
    #[arg(short = 'e', value_name = "CHAR")]
    escape: Option<EscapeChar>,
    /// `aes256gcm`, `chacha20poly1305`, or ssh's names for them.
    #[arg(short = 'c', long, value_parser = parse_cipher)]
    cipher: Option<Cipher>,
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
    "ciphers",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "controlmaster",
    "controlpath",
    "controlpersist",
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
    fn apply_options(&mut self) -> Result<Option<PathBuf>> {
        let mut known_hosts = None;
        let mut tty = None;
        for option in std::mem::take(&mut self.options) {
            let (name, value) = option
                .split_once(['=', ' '])
                .with_context(|| format!("-o {option}: not KEY=VALUE"))?;
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            let bad = || format!("-o {option}");
            let off = matches!(value.to_ascii_lowercase().as_str(), "no" | "none" | "false");
            match name.as_str() {
                "port" if self.port.is_none() => {
                    self.port = Some(value.parse().with_context(bad)?);
                }
                "user" if self.user.is_none() => self.user = Some(value.into()),
                "identityfile" if self.key.is_none() => self.key = Some(expand_home(value)?),
                "userknownhostsfile" if known_hosts.is_none() => {
                    known_hosts = Some(expand_home(value)?);
                }
                "proxyjump" if self.jumps.is_empty() && !off => {
                    self.jumps = value.split(',').map(String::from).collect();
                }
                "escapechar" if self.escape.is_none() => {
                    self.escape = Some(value.parse().with_context(bad)?);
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
                // The first value counts, as with ssh.
                "port" | "user" | "identityfile" | "userknownhostsfile" | "proxyjump"
                | "escapechar" | "requesttty" => {}
                // Turning on something mjolnir lacks must not pass silently.
                "forwardagent" | "forwardx11" if !off => {
                    bail!("-o {option}: mjolnir does not forward this")
                }
                "clearallforwardings" if !off => {
                    self.local.clear();
                    self.remote.clear();
                }
                "clearallforwardings"
                | "permitlocalcommand"
                | "remotecommand"
                | "tunnel"
                | "proxycommand"
                    if off => {}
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
        Ok(known_hosts)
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

/// The key pinned for `host:port` in the known-hosts file.
fn pinned(known_hosts: &Path, addr: &HostPort) -> Result<PublicKey> {
    known_host_key(known_hosts, addr)?.with_context(|| {
        format!(
            "the public key of {addr} is not known. Get it from the server, not over this \
             network, then add the line\n    {addr} PUBLIC_KEY\nto {}, or pass --peer",
            known_hosts.display()
        )
    })
}

/// `[KEY@]HOST[:PORT]`, or with a user name, which a hop has no use for.
fn parse_jump(s: &str, known_hosts: &Path) -> Result<Jump> {
    let (before, host, port) = parse_destination(s).with_context(|| format!("-J {s}"))?;
    let addr = HostPort {
        host,
        port: port.unwrap_or(tunnel::DEFAULT_PORT),
    };
    let peer = match before.map(PublicKey::from_str) {
        Some(Ok(key)) => key,
        _ => pinned(known_hosts, &addr).with_context(|| format!("-J {s}"))?,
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
    let known_hosts = match args.apply_options()? {
        Some(path) => path,
        None => default_known_hosts_path()?,
    };
    let (user, host, port) = parse_destination(&args.destination)?;
    ensure!(
        port.is_none() || args.port.is_none() || port == args.port,
        "{} and -p name different ports",
        args.destination
    );
    let addr = HostPort {
        host,
        port: port.or(args.port).unwrap_or(tunnel::DEFAULT_PORT),
    };
    let user = args.user.clone().or(user.map(String::from));
    if args.print_config {
        if let Some(user) = user {
            println!("user {user}");
        }
        println!("hostname {}\nport {}", addr.host, addr.port);
        return Ok(0);
    }
    let key = match &args.key {
        Some(path) => PrivateKey::load(path)?,
        None => {
            let path = default_key_path()?;
            PrivateKey::load(&path).context("no -i, and the default key does not load")?
        }
    };
    let peer = match args.peer {
        Some(peer) => peer,
        None => pinned(&known_hosts, &addr)?,
    };
    let jumps = args.jumps.iter().filter(|hop| *hop != "none");
    let cfg = tunnel::ClientConfig {
        addr: addr.to_string(),
        key,
        peer,
        jumps: jumps
            .map(|hop| parse_jump(hop, &known_hosts))
            .collect::<Result<_>>()?,
        cipher: args.cipher.unwrap_or_default(),
        conns: args.connections,
        local: std::mem::take(&mut args.local),
        remote: std::mem::take(&mut args.remote),
        verbose: args.verbose > 0,
    };
    let work = async {
        let client = TunnelClient::connect(cfg).await?;
        if let Some(target) = args.stdio.clone() {
            return client.stdio(target).await.map(|_| 0);
        }
        if args.no_command {
            return client.run().await.map(|()| 0);
        }
        shell(client, &args, user).await
    };
    tokio::select! {
        status = work => status,
        () = stopped => Err(anyhow!("interrupted")),
        signal = terminal::terminated() => Err(anyhow!("stopped by {signal}")),
    }
}

async fn shell(client: TunnelClient, args: &ShellArgs, user: Option<String>) -> Result<i32> {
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
    let request = ShellRequest {
        user,
        command,
        env: terminal::environment(tty),
        tty: tty.then(|| *size.borrow()),
    };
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
        return client.shell(request, input, out, err, size, started).await;
    }
    // As with ssh, only a terminal has the escape.
    let escape = args.escape.unwrap_or(EscapeChar(Some(b'~'))).0;
    let escape = escape.filter(|_| tty && on_terminal);
    let input = terminal::Escape::new(terminal::input(tty && on_terminal), escape);
    client.shell(request, input, out, err, size, started).await
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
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
        assert_eq!((args.port, args.verbose), (Some(9), 1));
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
        assert_eq!(args.user.as_deref(), Some("user"));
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
        assert_eq!((args.port, args.user.as_deref()), (Some(1), Some("a")));
        assert_eq!(args.jumps, ["j"]);
        assert_eq!(
            parse(&["-oRequestTTY=force", "h"]).wants_tty(),
            TtyWish::Force
        );
        assert_eq!(
            parse(&["-T", "-oRequestTTY=force", "h"]).wants_tty(),
            TtyWish::No
        );
        for bad in ["ForwardAgent=yes", "ProxyCommand=nc h 1", "Bogus=1", "Port"] {
            let mut args = Line::try_parse_from(["shell", "-o", bad, "h"])
                .unwrap()
                .args;
            assert!(args.apply_options().is_err(), "{bad}");
        }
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
