#!/usr/bin/env bash
# Audit both lockfiles. Fails on vulnerabilities and yanked crates; unmaintained crates are warnings.
# Extra arguments (for example --db ... --no-fetch) are passed to cargo audit.
set -u
cd "$(dirname "$0")/../.." || exit 1

status=0
for lock in cli/Cargo.lock relay/Cargo.lock; do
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
  cargo audit --file "$lock" --deny yanked "${args[@]}" "$@" || status=1
done
exit "$status"
