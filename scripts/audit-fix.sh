#!/usr/bin/env bash
# Updates dependencies past the advisories `cargo deny` flags, then bumps
# the version, in two commits. .github/workflows/audit-fix.yml runs it when
# the audit fails; it also runs from a clean checkout.
#
# 1. `cargo update` moves the lockfile to the latest compatible versions.
# 2. Each flagged direct dependency gets its requirement raised to the
#    latest compatible version, so builds without the lockfile get the fix.
# 3. A direct dependency still flagged moves to its latest incompatible
#    version, and the version bump is then minor instead of patch, or major
#    when the library's interface has types of that dependency.
#
# The tests, the no-self-update build, and the library alone must pass before anything is
# committed. It exits 0 without changes when the check already passes, and
# 1 without committing when an advisory remains or a check fails.
#
# Needs cargo-deny, cargo-edit (cargo upgrade, cargo set-version), and jq.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
    echo "audit-fix: the working tree has changes; commit or stash them first" >&2
    exit 1
fi

deny_ok() {
    cargo deny --locked check >/dev/null 2>&1
}

# One line per flagged advisory: id, package, title, tab-separated.
flagged() {
    { cargo deny --locked --format json check advisories 2>&1 >/dev/null || true; } |
        jq -r 'select(.type == "diagnostic" and .fields.severity == "error"
                      and .fields.advisory != null)
               | .fields.advisory | [.id, .package, .title] | @tsv' |
        sort -u
}

# Of the package names on stdin, the ones Cargo.toml names directly.
direct() {
    comm -12 \
        <(sort -u) \
        <(cargo metadata --no-deps --format-version 1 |
            jq -r '.packages[0].dependencies[].name' | sort -u)
}

# Raises the requirements of the given packages; mode is compatible or
# incompatible.
upgrade() {
    local mode="$1" args=() pkg
    shift
    for pkg in "$@"; do args+=(-p "$pkg"); done
    [ "${#args[@]}" -gt 0 ] || return 0
    cargo upgrade --"$mode" allow "${args[@]}"
}

if deny_ok; then
    echo "audit-fix: cargo deny passes; nothing to do"
    exit 0
fi

old="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')"
re="v${old//./\\.}"
holds() {
    grep -q "$2" "$1" || {
        echo "audit-fix: $1 does not hold v$old where expected, so it cannot be bumped" >&2
        exit 1
    }
}
holds docs/RELEASING.md "$re\$"
holds docs/prior-art.md "| $re ("
holds docs/LIBRARY.md "tag = \"$re\""

advisories="$(flagged)"
if [ -z "$advisories" ]; then
    echo "audit-fix: cargo deny fails, but not on an advisory:" >&2
    cargo deny --locked check >&2 || true
    exit 1
fi
echo "audit-fix: flagged advisories:"
echo "$advisories"

# docs/LIBRARY.md promises these within a major version.
public='^(anyhow|iroh|serde|tokio)$'

bump=patch
cargo update
upgrade compatible $(cut -f2 <<<"$advisories" | direct)
if ! deny_ok; then
    incompatible="$(flagged | cut -f2 | direct)"
    upgrade incompatible $incompatible
    bump=minor
    if grep -qE "$public" <<<"$incompatible"; then bump=major; fi
fi
if ! deny_ok; then
    echo "audit-fix: no update clears these:" >&2
    cargo deny --locked check >&2 || true
    git checkout -- Cargo.toml Cargo.lock
    exit 1
fi

if ! cargo test --locked ||
    ! cargo test --locked --features _iroh-test-relay --test iroh ||
    ! cargo check --locked --no-default-features --features cli --all-targets ||
    ! cargo check --locked --no-default-features --all-targets; then
    echo "audit-fix: the updated dependencies fail the build or tests" >&2
    git checkout -- Cargo.toml Cargo.lock
    exit 1
fi

ids=($(cut -f1 <<<"$advisories"))
if [ "${#ids[@]}" -eq 1 ]; then
    subject="Update dependencies past ${ids[0]}"
else
    subject="Update dependencies past ${#ids[@]} RustSec advisories"
fi
body="$(printf 'cargo deny flagged:\n\n'
        while IFS=$'\t' read -r id pkg title; do
            printf -- '- %s (%s): %s\n' "$id" "$pkg" "$title"
        done <<<"$advisories"
        printf '\nThe rest of the lockfile moves to the latest semver-compatible versions.\n')"
git commit -q -m "$subject" -m "$body" -- Cargo.toml Cargo.lock

cargo set-version --bump "$bump"
new="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')"
sed -i "s/$re\$/v$new/" docs/RELEASING.md
sed -i "s/| $re ([A-Z][a-z]* [0-9]*) |/| v$new ($(LC_ALL=C date -u '+%b %Y')) |/" docs/prior-art.md
sed -i "s/tag = \"$re\"/tag = \"v$new\"/" docs/LIBRARY.md
git commit -q -m "Bump the version to $new" -- \
    Cargo.toml Cargo.lock docs/RELEASING.md docs/prior-art.md docs/LIBRARY.md

echo "audit-fix: updated past ${ids[*]} and bumped $old to $new"
