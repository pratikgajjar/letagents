#!/usr/bin/env bash
# Audit all Rust lockfiles. Fail on vulnerabilities, yanked crates, or an incomplete yank check.
# Extra arguments (for example --db ... --no-fetch) are passed to cargo audit.
# The yank check requires regular terminal output and must stay enabled.
set -u
cd "$(dirname "$0")/../.." || exit 1

for arg in "$@"; do
  if [ "$arg" = --no-yanked ]; then
    echo "The dependency audit requires yank checks. Remove --no-yanked." >&2
    exit 1
  fi
done

# cargo-audit loads the project's audit.toml first, then falls back to Cargo home.
python3 - <<'PY' || exit 1
import os, sys, tomllib
from pathlib import Path

cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
for path in (Path(".cargo/audit.toml"), cargo_home / "audit.toml"):
    if path.exists():
        with path.open("rb") as config:
            if tomllib.load(config).get("yanked", {}).get("enabled") is False:
                sys.exit(f"The dependency audit requires yank checks. Enable them in {path}.")
        break
PY

diagnostics=$(mktemp) || exit 1
trap 'rm -f "$diagnostics"' EXIT
status=0
for lock in cli/Cargo.lock core/Cargo.lock relay/Cargo.lock wasm/Cargo.lock; do
  echo "== $lock"
  args=()
  # RUSTSEC-2026-0620 lists only >=5.1.0 as patched, but upstream backported the same fix to
  # curve25519-dalek 4.1.4 (see its CHANGELOG.md). Ignore this one advisory only when every locked
  # copy contains a fix. Remove this exception once the advisory database lists 4.1.4 as patched.
  fixed=$(python3 - "$lock" <<'PY'
import re, sys, tomllib
with open(sys.argv[1], "rb") as f:
    packages = tomllib.load(f)["package"]
versions = [p["version"] for p in packages if p["name"] == "curve25519-dalek"]
def fixed(v):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v):
        return False
    n = tuple(map(int, v.split(".")))
    return (4, 1, 4) <= n < (5, 0, 0) or n >= (5, 1, 0)
print("yes" if versions and all(fixed(v) for v in versions) else "no")
PY
  ) || { status=1; continue; }
  if [ "$fixed" = yes ]; then
    echo "curve25519-dalek: locked versions include the fix for RUSTSEC-2026-0620 (see .github/scripts/audit.sh)"
    args+=(--ignore RUSTSEC-2026-0620)
  fi
  audit_status=0
  cargo audit --file "$lock" --deny yanked "${args[@]}" "$@" 2>"$diagnostics" || audit_status=$?
  cat "$diagnostics" >&2 || exit 1

  # cargo-audit 0.23.0 reports index failures on stderr without failing the command.
  if grep -Eq "couldn't (open|update) crates\.io index:|couldn't check if the package is yanked:" "$diagnostics"; then
    echo "Yank check incomplete for $lock." >&2
    status=1
  elif [ "$audit_status" -ne 0 ]; then
    status=1
  elif ! grep -Fq " $lock for vulnerabilities (" "$diagnostics"; then
    # Quiet, JSON, and SARIF output suppress index warnings as well as the scan status.
    echo "Could not verify the audit of $lock. Use terminal output with quiet mode disabled." >&2
    status=1
  fi
done
exit "$status"
