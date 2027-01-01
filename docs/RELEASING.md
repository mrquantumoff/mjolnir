# Installing, updating, and releasing

## What the install scripts check

Each release holds a `SHA256SUMS` file and two signatures of it:
`SHA256SUMS.sig` by an ECDSA P-256 key, and `SHA256SUMS.mldsa.sig` by an
ML-DSA-65 (FIPS 204) key. A quantum computer could forge the first but is
not known to forge the second. Both public keys are written into both
scripts and into the binary. The scripts refuse the release if either
signature file is missing or the P-256 signature does not verify. They
check the ML-DSA signature too, and refuse the release if it does not
verify, wherever the system can: `install.sh` with OpenSSL 3.5 or later,
and `install.ps1` with .NET 10 on Windows 11 24H2 or later. Elsewhere, as
with the LibreSSL that macOS ships, they print a note that only the P-256
signature was checked. Then they check the archive against its
`SHA256SUMS` line. They resolve `latest` through GitHub's
`releases/latest` redirect and download every file from that tag. The new
binary is staged in the install directory and moved into place only after
its `--version` reports the tag's version, so an older signed release served
under a newer tag is refused and leaves the installed binary as it was.
`install.ps1` verifies the signature with .NET and `install.sh` with
`openssl`, which it requires; install `openssl` first on a minimal system
that lacks it. Releases up
to v0.2.0 carry no signature, and releases up to v0.4.0 no ML-DSA
signature, so the scripts refuse to install them.

Both scripts read `MJOLNIR_VERSION` to install a specific tag instead of
the latest, and `MJOLNIR_INSTALL_DIR` to install somewhere else.
`MJOLNIR_REPO` downloads from a fork instead, and `MJOLNIR_RELEASE_KEY` then
replaces the release key with the fork's; the scripts ignore it for the
default repository, and `MJOLNIR_RELEASE_KEY_ML_DSA` replaces the ML-DSA key
the same way. From a checkout, run either script directly;
`install.ps1` also takes `-Version`, `-InstallDir`, and `-Repo`.

## Updating

`mjolnir update` replaces the running binary with the latest release, and
`mjolnir update --check` only reports whether one exists. It reads the
latest tag from GitHub's `releases/latest` redirect and downloads
`SHA256SUMS`, `SHA256SUMS.sig`, and `SHA256SUMS.mldsa.sig` from the public
release URLs with the system's `curl`. It refuses the release unless both
are valid signatures of `SHA256SUMS` by the release keys built into the
binary, whatever the platform. Then it
downloads this platform's archive, refuses it if it does not match its
`SHA256SUMS` line, unpacks it with the system's `tar`, and swaps the new
binary in only after its `--version` reports the tag's version, so an
older signed release served under a newer tag is refused. Windows 10 and
later ship both tools; on Windows the old binary is moved to
`mjolnir.exe.old` and deleted on the next run. It never downgrades, and it
refuses on platforms that have
no release build. A running Windows service keeps the old binary until it
restarts, so restart the service after `mjolnir update`, which needs an
elevated terminal when mjolnir lives under Program Files.

`MJOLNIR_RELEASES_URL` points it at a fork or mirror with the same layout.
A mirror of the official releases needs nothing else. A fork that signs its
own releases also sets `MJOLNIR_RELEASE_KEY` and `MJOLNIR_RELEASE_KEY_ML_DSA`
to its public keys, in the format of `RELEASE_KEY` and `RELEASE_KEY_ML_DSA`
in [`src/update.rs`](../src/update.rs). The binary ignores both unless
`MJOLNIR_RELEASES_URL` is set.

The updater is the `self-update` Cargo feature, on by default. Packagers who
ship mjolnir through a package manager should build without it, which
removes the `update` command:

```sh
cargo build --release --no-default-features --features cli
```

## CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) builds release
binaries for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `aarch64-apple-darwin`,
and `x86_64-apple-darwin`. It runs the tests on x86_64 Linux, x86_64
Windows, and Apple silicon macOS (on APFS). The other targets cross-compile,
the aarch64 Linux and Windows ones on x86_64 runners and Intel macOS on the
Apple silicon runner, so their tests do not run. It runs only for tags that start with
`v`, or when started by hand from the Actions tab, which builds without
publishing anything. Every action it uses is pinned to a commit SHA, and
the toolchain to an exact Rust release.

[`.github/workflows/audit.yml`](../.github/workflows/audit.yml) runs
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) with
[`deny.toml`](../deny.toml). It fails on a dependency with a known
vulnerability or an unsound advisory, an unmaintained direct dependency, a
license outside the allow-list, or a source other than crates.io. It runs
on pushes to `master`, on pull requests, and weekly, since advisories
appear without any change here. The release job waits for it, so a tag with
a flagged dependency publishes nothing.

When the audit fails on `master`,
[`.github/workflows/audit-fix.yml`](../.github/workflows/audit-fix.yml) runs
[`scripts/audit-fix.sh`](../scripts/audit-fix.sh) and opens a pull request
from an `audit-fix/v<version>` branch. The script runs `cargo update`, raises
the requirement of each flagged direct dependency to its latest compatible
version, and, if an advisory remains, moves those still flagged to their
latest incompatible version. It commits only after `cargo deny`, the tests,
the tests of the `iroh` feature, and the builds without `self-update`
and without `cli` pass: one commit lists the advisories,
and a second bumps the version in `Cargo.toml`, `Cargo.lock`, this file,
[`prior-art.md`](prior-art.md), and [`LIBRARY.md`](LIBRARY.md): the patch
version, the minor version after an incompatible upgrade, or the major version
when that was of a dependency whose types are in the library's interface. When no update clears the advisories, the
workflow fails and the fix is manual. Pull requests opened with the
workflow's token start no other workflow, which is why the script runs the
checks itself. The workflow needs "Allow GitHub Actions to create and approve
pull requests" turned on under Settings, Actions, General. After merging,
push the tag as below. The script runs the same way from a clean local
checkout with `cargo-deny`, `cargo-edit`, and `jq` installed.

Pushing a `v` tag builds and publishes a release from that tag:

```sh
git tag v0.6.0
git push origin v0.6.0
```

The release holds `mjolnir-<target>.tar.gz` for Linux and macOS,
`mjolnir-<target>.zip` for Windows, a `SHA256SUMS` file covering them,
`SHA256SUMS.sig`, and `SHA256SUMS.mldsa.sig`, which is the layout the install scripts and
`mjolnir update` expect.

The release job signs `SHA256SUMS` with the ECDSA P-256 private key in the
repository secret `RELEASE_SIGNING_KEY`, a PEM file such as
`openssl ecparam -name prime256v1 -genkey -noout` writes. It writes the key
to a file only the runner's user can read, signs, and deletes the file.
Then it checks the signature against the public key in
[`scripts/install.sh`](../scripts/install.sh), so a secret that does not match
the key users have fails the release. Without the secret the job fails and
nothing is published. The public key appears in `scripts/install.sh`,
`scripts/install.ps1`, and `RELEASE_KEY` in [`src/update.rs`](../src/update.rs),
and a unit test fails if the three differ. To rotate the key, generate a new
one, put its base64 SubjectPublicKeyInfo DER
(`openssl pkey -in key.pem -pubout -outform DER | openssl base64 -A`) in all
three places, and
replace the secret. Binaries released before the rotation trust only the old
key, so `mjolnir update` refuses later releases until reinstalled with the
scripts.

The job then signs `SHA256SUMS` with the ML-DSA-65 key in the repository
secret `RELEASE_SIGNING_KEY_ML_DSA`, which holds base64 of the key's 32-byte
FIPS 204 seed. It runs
[`examples/sign_release.rs`](../examples/sign_release.rs), which refuses a
secret whose public key is not `RELEASE_KEY_ML_DSA` in `src/update.rs`, and
checks the signature before writing `SHA256SUMS.mldsa.sig`. Without the
secret the job fails and nothing is published. The same unit test fails if
the ML-DSA key in the two scripts differs from `RELEASE_KEY_ML_DSA`. To make
a new key, run

```sh
cargo run --example sign_release -- keygen ml-dsa-65.seed
```

which writes the seed to a new file only its owner can read and prints the
public key. Put that in `src/update.rs`, `scripts/install.sh`, and
`scripts/install.ps1`, and set the secret with
`gh secret set RELEASE_SIGNING_KEY_ML_DSA < ml-dsa-65.seed`. OpenSSL 3.5 or
later checks a signature by hand:
`openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa.sig`,
where `key.pem` wraps the public key in `BEGIN PUBLIC KEY` lines.
