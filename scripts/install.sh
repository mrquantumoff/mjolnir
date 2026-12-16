#!/usr/bin/env bash
# Install a mjolnir release binary on Linux or macOS (x86_64 or aarch64).
#
# Downloads from the release's public URLs, so it needs no GitHub login or
# token. The release's SHA256SUMS must carry a valid signature by the release
# key below, checked with openssl, the archive must match SHA256SUMS, and the
# binary must report the version of the release's tag, before anything is
# installed.
#
# usage: scripts/install.sh
#   MJOLNIR_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   MJOLNIR_INSTALL_DIR  where the binary goes (default: ~/.local/bin)
#   MJOLNIR_REPO         owner/name to download from (default: mrquantumoff/mjolnir)
#   MJOLNIR_RELEASE_KEY  the release key of MJOLNIR_REPO, if that is not the default
#   MJOLNIR_RELEASE_KEY_ML_DSA  its ML-DSA release key, likewise
set -euo pipefail

repo="${MJOLNIR_REPO:-mrquantumoff/mjolnir}"
version="${MJOLNIR_VERSION:-latest}"
install_dir="${MJOLNIR_INSTALL_DIR:-$HOME/.local/bin}"
# Base64 of the SubjectPublicKeyInfo DER of the ECDSA P-256 key that signs
# SHA256SUMS; the same string as RELEASE_KEY in src/update.rs.
release_key="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfCWNtshHxuxy4XyVXfa/O62yS79tJXqzlChtlVlBGHkHoF470qqwhXnhR/tVxC2a6H/M7miFldxmAlr8R/G1BA=="
# The same for the ML-DSA-65 key that also signs it, into SHA256SUMS.mldsa.sig;
# the same string as RELEASE_KEY_ML_DSA in src/update.rs.
release_key_ml_dsa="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"
if [ "$repo" != mrquantumoff/mjolnir ] && [ -n "${MJOLNIR_RELEASE_KEY:-}" ]; then
  release_key="$MJOLNIR_RELEASE_KEY"
fi
if [ "$repo" != mrquantumoff/mjolnir ] && [ -n "${MJOLNIR_RELEASE_KEY_ML_DSA:-}" ]; then
  release_key_ml_dsa="$MJOLNIR_RELEASE_KEY_ML_DSA"
fi

die() { echo "install: $*" >&2; exit 1; }

# Writes the base64 SubjectPublicKeyInfo $1 as a PEM file $2.
write_pem() {
  {
    echo "-----BEGIN PUBLIC KEY-----"
    echo "$1" | fold -w 64
    echo "-----END PUBLIC KEY-----"
  } > "$2"
}

# Succeeds if $1.sig is a signature of $1 by $release_key.
verify_signature() {
  write_pem "$release_key" "$1.pem"
  openssl dgst -sha256 -verify "$1.pem" -signature "$1.sig" "$1" >/dev/null 2>&1
}

# Succeeds if $1.mldsa.sig is a signature of $1 by $release_key_ml_dsa.
verify_ml_dsa_signature() {
  write_pem "$release_key_ml_dsa" "$1.mldsa.pem"
  openssl pkeyutl -verify -pubin -inkey "$1.mldsa.pem" -rawin -in "$1" \
    -sigfile "$1.mldsa.sig" >/dev/null 2>&1
}

# Dies unless the binary $1 reports the version of tag $2.
check_version() {
  local got
  got="$("$1" --version 2>/dev/null)" || die "the release's binary does not run"
  [ "$got" = "mjolnir ${2#v}" ] ||
    die "the release's binary reports version ${got#mjolnir }, not ${2#v}"
}

case "$(uname -s)" in
  Linux) os=unknown-linux-gnu ;;
  Darwin) os=apple-darwin ;;
  *) die "no build for $(uname -s); use scripts/install.ps1 on Windows" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "no build for architecture $(uname -m)" ;;
esac
asset="mjolnir-$arch-$os.tar.gz"
# macOS ships shasum, and may lack sha256sum.
if command -v sha256sum >/dev/null; then sha256=(sha256sum); else sha256=(shasum -a 256); fi

command -v curl >/dev/null || die "curl is required"
command -v openssl >/dev/null || die "openssl is required to check the release signature"
# Every file comes from the tag `latest` redirects to, so they cannot come
# from different releases, and the binary's version can be checked against it.
if [ "$version" = latest ]; then
  latest="$(curl -fsSLI --proto '=https' --retry 2 -o /dev/null -w '%{url_effective}' \
    "https://github.com/$repo/releases/latest")" || die "cannot find the latest release of $repo"
  case "$latest" in
    */releases/tag/?*) version="${latest##*/releases/tag/}" ;;
    *) die "$repo has no latest release" ;;
  esac
fi
base="https://github.com/$repo/releases/download/$version"

tmp="$(mktemp -d)"
staged="$install_dir/mjolnir.new"
trap 'rm -rf "$tmp"; rm -f "$staged"' EXIT

for name in SHA256SUMS SHA256SUMS.sig SHA256SUMS.mldsa.sig "$asset"; do
  curl -fsSL --proto '=https' --retry 2 -o "$tmp/$name" "$base/$name" ||
    die "cannot download $name from $repo ($version)"
done

verify_signature "$tmp/SHA256SUMS" ||
  die "SHA256SUMS does not match its signature SHA256SUMS.sig"
# OpenSSL 3.5 and later verify ML-DSA. LibreSSL, which macOS ships, and
# older OpenSSL do not, and then only the P-256 signature is checked.
# Read whole rather than piped to grep -q, which under pipefail could make a
# capable openssl look incapable.
algorithms="$(openssl list -signature-algorithms 2>/dev/null || true)"
case "$algorithms" in
  *ML-DSA-65*)
    verify_ml_dsa_signature "$tmp/SHA256SUMS" ||
      die "SHA256SUMS does not match its ML-DSA signature SHA256SUMS.mldsa.sig" ;;
  *) echo "note: this openssl cannot check ML-DSA; checked the P-256 signature only" >&2 ;;
esac

(cd "$tmp" && grep -F "  $asset" SHA256SUMS | "${sha256[@]}" -c --status -) ||
  die "checksum mismatch for $asset"
tar -xzf "$tmp/$asset" -C "$tmp" mjolnir
mkdir -p "$install_dir"
# Staged beside its destination rather than in the temp directory, which
# may be mounted noexec.
install -m 755 "$tmp/mjolnir" "$staged"
check_version "$staged" "$version"
mv -f "$staged" "$install_dir/mjolnir"

echo "installed $("$install_dir/mjolnir" --version) to $install_dir/mjolnir"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) echo "note: $install_dir is not on PATH" ;;
esac
