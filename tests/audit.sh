#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/db/crates" "$fixture/blocked/.package-cache" "$fixture/empty"

check_failure() {
  local cargo_home=$1 diagnostic=$2 log="$fixture/audit.log"
  if CARGO_HOME="$cargo_home" bash .github/scripts/audit.sh \
    --db "$fixture/db" --no-fetch --color=always >"$log" 2>&1; then
    cat "$log"
    echo "Expected the dependency audit to fail." >&2
    return 1
  fi

  if ! grep -Fq "$diagnostic" "$log" ||
    ! grep -Fxq 'Yank check incomplete for cli/Cargo.lock.' "$log" ||
    ! grep -Fxq 'Yank check incomplete for relay/Cargo.lock.' "$log"; then
    cat "$log"
    echo "Expected an incomplete yank check for both lockfiles." >&2
    return 1
  fi
}

# A directory in place of the Cargo package lock prevents the index from opening.
check_failure "$fixture/blocked" "couldn't open crates.io index"
# An empty Cargo home opens successfully, but has no cached entries to check.
check_failure "$fixture/empty" "couldn't check if the package is yanked"
echo "Missing index and missing crate entries both fail the audit."
