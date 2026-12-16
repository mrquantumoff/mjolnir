//! Runs a copy of the built binary's `update` against a local server laid
//! out like GitHub's release URLs.
#![cfg(feature = "self-update")]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mjolnir::update::ASSET;
use ml_dsa::pkcs8::EncodePublicKey;
use ml_dsa::{MlDsa65, SignatureEncoding};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

const BIN: &str = if cfg!(windows) {
    "mjolnir.exe"
} else {
    "mjolnir"
};

/// Signs the test releases in place of the real release key, which
/// `MJOLNIR_RELEASE_KEY` replaces.
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32].into()).unwrap()
}

/// The test key's public half as base64 SubjectPublicKeyInfo DER.
fn public_key() -> String {
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let point = signing_key().verifying_key().to_sec1_point(false);
    B64.encode([&P256_SPKI_PREFIX[..], point.as_bytes()].concat())
}

/// Signs the test releases in place of the real ML-DSA release key, which
/// `MJOLNIR_RELEASE_KEY_ML_DSA` replaces.
fn ml_dsa_key() -> ml_dsa::SigningKey<MlDsa65> {
    ml_dsa::SigningKey::from_seed(&[0x43; 32].into())
}

fn ml_dsa_public_key() -> String {
    use ml_dsa::Keypair;
    let der = ml_dsa_key().verifying_key().to_public_key_der().unwrap();
    B64.encode(der.as_bytes())
}

/// A release's `SHA256SUMS.sig` and `SHA256SUMS.mldsa.sig`; `None` is
/// served as missing.
#[derive(Clone)]
struct Sigs {
    p256: Option<Vec<u8>>,
    ml_dsa: Option<Vec<u8>>,
}

/// Both signatures of `sums`: P-256 as DER, as `openssl dgst -sha256 -sign`
/// writes it, and raw ML-DSA-65.
fn sign(sums: &str) -> Sigs {
    let signature: Signature = signing_key().sign(sums.as_bytes());
    let ml_dsa: ml_dsa::Signature<MlDsa65> = ml_dsa_key().sign(sums.as_bytes());
    Sigs {
        p256: Some(signature.to_der().as_bytes().to_vec()),
        ml_dsa: Some(ml_dsa.to_bytes().to_vec()),
    }
}

/// Serves `tag` as the latest release with `archive` as this platform's
/// asset, `sums` as its SHA256SUMS, and `sigs`; returns the releases base
/// URL.
fn serve(tag: &str, archive: Vec<u8>, sums: String, sigs: Sigs) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/releases", listener.local_addr().unwrap());
    let latest = format!("{base}/tag/{tag}");
    let asset_path = format!("/releases/download/{tag}/{}", ASSET.unwrap_or_default());
    let sums_path = format!("/releases/download/{tag}/SHA256SUMS");
    let sig_path = format!("/releases/download/{tag}/SHA256SUMS.sig");
    let ml_dsa_path = format!("/releases/download/{tag}/SHA256SUMS.mldsa.sig");
    let tag_path = format!("/releases/tag/{tag}");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let mut parts = request.split_whitespace();
            let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
            let (status, extra, body): (&str, String, &[u8]) = match path {
                "/releases/latest" => ("302 Found", format!("Location: {latest}\r\n"), b""),
                p if p == tag_path => ("200 OK", String::new(), b""),
                p if p == asset_path => ("200 OK", String::new(), &archive),
                p if p == sums_path => ("200 OK", String::new(), sums.as_bytes()),
                p if p == sig_path && sigs.p256.is_some() => {
                    ("200 OK", String::new(), sigs.p256.as_deref().unwrap())
                }
                p if p == ml_dsa_path && sigs.ml_dsa.is_some() => {
                    ("200 OK", String::new(), sigs.ml_dsa.as_deref().unwrap())
                }
                _ => ("404 Not Found", String::new(), b""),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            if method != "HEAD" {
                stream.write_all(body).unwrap();
            }
        }
    });
    base
}

fn tar() -> PathBuf {
    if cfg!(windows) {
        Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\tar.exe")
    } else {
        "tar".into()
    }
}

/// An install directory holding a copy of the built binary, and a release
/// archive. The archive holds another copy, or with `reporting`, a binary
/// that only prints `mjolnir VERSION`, since altering the built binary would
/// stop a signed macOS binary from running.
struct Fixture {
    _dir: tempfile::TempDir,
    installed: PathBuf,
    archive: Vec<u8>,
}

fn fixture(reporting: Option<&str>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let installed = dir.path().join("install").join(BIN);
    std::fs::create_dir(installed.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_mjolnir"), &installed).unwrap();

    let staging = dir.path().join("staging");
    std::fs::create_dir(&staging).unwrap();
    match reporting {
        Some(version) => {
            let src = dir.path().join("release.rs");
            let main = format!(r#"fn main() {{ println!("mjolnir {version}"); }}"#);
            std::fs::write(&src, main).unwrap();
            let status = Command::new("rustc")
                .arg(&src)
                .arg("-o")
                .arg(staging.join(BIN))
                .status()
                .unwrap();
            assert!(status.success(), "rustc failed");
        }
        None => {
            std::fs::copy(env!("CARGO_BIN_EXE_mjolnir"), staging.join(BIN)).unwrap();
        }
    }
    let archive_path = dir.path().join(ASSET.unwrap());
    let flags = if cfg!(windows) { "-a -cf" } else { "-czf" };
    let status = Command::new(tar())
        .args(flags.split(' '))
        .arg(&archive_path)
        .arg("-C")
        .arg(&staging)
        .arg(BIN)
        .status()
        .unwrap();
    assert!(status.success(), "tar failed");
    let archive = std::fs::read(&archive_path).unwrap();
    Fixture {
        _dir: dir,
        installed,
        archive,
    }
}

fn sums_for(archive: &[u8]) -> String {
    let hash: String = Sha256::digest(archive)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{hash}  {}\n", ASSET.unwrap())
}

fn update(bin: &Path, base: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .arg("update")
        .args(args)
        .env("MJOLNIR_RELEASES_URL", base)
        .env("MJOLNIR_RELEASE_KEY", public_key())
        .env("MJOLNIR_RELEASE_KEY_ML_DSA", ml_dsa_public_key())
        .output()
        .unwrap()
}

/// Changes when the file at `path` is replaced.
#[cfg(unix)]
fn file_id(path: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap())
}

/// Not observable here; the `.old` file shows the swap on Windows instead.
#[cfg(windows)]
fn file_id(_: &Path) -> u64 {
    0
}

fn others_in_install_dir(installed: &Path) -> Vec<std::ffi::OsString> {
    std::fs::read_dir(installed.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name != BIN)
        .collect()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn update_installs_a_newer_release() {
    if ASSET.is_none() {
        return;
    }
    let f = fixture(Some("99.0.0"));
    let sums = sums_for(&f.archive);
    let sigs = sign(&sums);
    let base = serve("v99.0.0", f.archive.clone(), sums, sigs);
    let before = file_id(&f.installed);

    let out = update(&f.installed, &base, &["--check"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("v99.0.0 is available"),
        "{}",
        text(&out)
    );
    assert_eq!(file_id(&f.installed), before);
    assert!(others_in_install_dir(&f.installed).is_empty());

    let out = update(&f.installed, &base, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("installed mjolnir 99.0.0"),
        "{}",
        text(&out)
    );
    let version = Command::new(&f.installed)
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(text(&version).trim(), "mjolnir 99.0.0");
    let leftovers = others_in_install_dir(&f.installed);
    if cfg!(windows) {
        assert_eq!(leftovers, ["mjolnir.exe.old"]);
        // The stand-in release cannot clean up after itself; a real build can.
        std::fs::copy(env!("CARGO_BIN_EXE_mjolnir"), &f.installed).unwrap();
        let out = Command::new(&f.installed)
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(
            !f.installed.with_extension("exe.old").exists(),
            "the next run removes the old binary"
        );
    } else {
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}

/// Offers `f`'s install a release of `sums` and `sigs`, and checks that the
/// update fails with `error` and leaves the installed binary in place.
fn assert_refused(f: &Fixture, sums: String, sigs: Sigs, error: &str) {
    let before = file_id(&f.installed);
    let base = serve("v99.0.0", f.archive.clone(), sums, sigs);
    let out = update(&f.installed, &base, &[]);
    assert!(!out.status.success());
    assert!(text(&out).contains(error), "{}", text(&out));
    assert_eq!(file_id(&f.installed), before);
    assert!(others_in_install_dir(&f.installed).is_empty());
}

#[test]
fn update_refuses_an_archive_that_fails_its_checksum() {
    if ASSET.is_none() {
        return;
    }
    let sums = sums_for(b"something else");
    let sigs = sign(&sums);
    assert_refused(&fixture(None), sums, sigs, "checksum mismatch");
}

#[test]
fn update_refuses_sums_that_fail_their_signature() {
    if ASSET.is_none() {
        return;
    }
    let f = fixture(None);
    let sums = sums_for(&f.archive);
    let (good, other) = (sign(&sums), sign(&sums_for(b"something else")));
    let error = "SHA256SUMS does not match its signature";
    for p256 in [other.p256.clone(), Some(b"not DER".to_vec())] {
        let sigs = Sigs {
            p256,
            ..good.clone()
        };
        assert_refused(&f, sums.clone(), sigs, error);
    }
    let error = "SHA256SUMS does not match its ML-DSA signature";
    for ml_dsa in [other.ml_dsa, Some(b"short".to_vec())] {
        let sigs = Sigs {
            ml_dsa,
            ..good.clone()
        };
        assert_refused(&f, sums.clone(), sigs, error);
    }
}

#[test]
fn update_refuses_a_release_without_a_signature() {
    if ASSET.is_none() {
        return;
    }
    let f = fixture(None);
    let sums = sums_for(&f.archive);
    let good = sign(&sums);
    let sigs = Sigs {
        p256: None,
        ..good.clone()
    };
    assert_refused(&f, sums.clone(), sigs, "SHA256SUMS.sig");
    let sigs = Sigs {
        ml_dsa: None,
        ..good
    };
    assert_refused(&f, sums, sigs, "SHA256SUMS.mldsa.sig");
}

/// An older release's signed files, served under a newer tag.
#[test]
fn update_refuses_a_binary_older_than_its_tag() {
    if ASSET.is_none() {
        return;
    }
    let f = fixture(None);
    let sums = sums_for(&f.archive);
    let sigs = sign(&sums);
    let error = format!(
        "the release's binary reports version {}, not 99.0.0",
        env!("CARGO_PKG_VERSION")
    );
    assert_refused(&f, sums, sigs, &error);
}

#[test]
fn update_leaves_the_current_version_alone() {
    let dir = tempfile::tempdir().unwrap();
    let installed = dir.path().join(BIN);
    std::fs::copy(env!("CARGO_BIN_EXE_mjolnir"), &installed).unwrap();
    let before = std::fs::read(&installed).unwrap();
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let none = Sigs {
        p256: None,
        ml_dsa: None,
    };
    let base = serve(&tag, Vec::new(), String::new(), none);
    let out = update(&installed, &base, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("is up to date"), "{}", text(&out));
    assert_eq!(std::fs::read(&installed).unwrap(), before);
}
