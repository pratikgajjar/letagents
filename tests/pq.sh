#!/usr/bin/env bash
# Protocol v2 uses the hybrid envelope from the first hello, with no legacy fallback.
# Run against a local Worker and the real Rust binary. The WASM core opens the captured bytes.
set -u
set -m

ROOT=$(cd "$(dirname "$0")/.." && pwd)
AT="$ROOT/tests/attack.mjs"
T=$(mktemp -d)
PIDS=()
FAILS=0
cleanup() {
  for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  if [ "$FAILS" -ne 0 ] || [ -n "${KEEP:-}" ]; then echo "logs kept in $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT
die() { echo "FAIL $1"; FAILS=$((FAILS + 1)); tail -30 "$T/relay.log" 2>/dev/null; exit 1; }
check() {
  local label=$1; shift
  if "$@"; then echo "ok   $label"; else echo "FAIL $label"; FAILS=$((FAILS + 1)); fi
}
wait_for() {
  local n=$(($1 * 5)); shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}

BIN=${LETAGENTS_BIN:-$ROOT/cli/target/debug/letagents}
if [ -z "${LETAGENTS_BIN:-}" ]; then
  cargo build --locked -q --manifest-path "$ROOT/cli/Cargo.toml" || die "cli build"
fi
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
RELAY=http://127.0.0.1:$PORT
(cd "$ROOT/relay" && exec npx --yes wrangler@latest dev --ip 127.0.0.1 --port "$PORT" --persist-to "$T/state" --show-interactive-dev-session=false >"$T/relay.log" 2>&1) &
PIDS+=($!)
wait_for 300 curl -fsS "$RELAY/health" || die "relay did not start"
node "$AT" proxy "$T/proxy.port" "$PORT" "$T/wire.bin" &
PIDS+=($!)
wait_for 10 test -s "$T/proxy.port" || die "capture proxy did not start"

export LETAGENTS_RELAY=$RELAY LETAGENTS_AUTH_HOST=letagents.talk ATK_HOMES=$T
mkdir "$T/pi"
la() {
  local m=$1; shift
  LETAGENTS_HOME="$T/$m" PI_CODING_AGENT_DIR="$T/pi" "$BIN" "$@"
}
who() { la "$1" whoami; }
addr() { who "$1" | sed -n 's/^address: *//p'; }
safe() { who "$1" | sed -n 's/^safety number: *//p'; }
la alice init alice >/dev/null || die "init alice"
la bob init bob >/dev/null || die "init bob"
A=$(addr alice)
A_ID=$(node "$AT" peer "$A") || die "alice mailbox ID"
check "v2 identity has its 64-byte ML-KEM seed in a mode 0600 file" python3 -c '
import base64, json, stat, sys
from pathlib import Path
p = Path(sys.argv[1]); data = json.loads(p.read_text())
assert data["v"] == 2 and len(base64.urlsafe_b64decode(data["kem_seed"] + "==")) == 64
assert stat.S_IMODE(p.stat().st_mode) == 0o600
' "$T/alice/identity.json"

I=$(la alice invite --no-service | sed -n 's/^address: *//p')
[[ $A = la2.* && $A_ID = v2_* && $I = la2.* ]] || die "expected v2 identities and invite"
la alice daemon >"$T/alice.log" 2>&1 &
PIDS+=($!)
wait_for 30 grep -q 'inbox: connected' "$T/alice.log" || die "alice did not connect"
LETAGENTS_RELAY="http://127.0.0.1:$(cat "$T/proxy.port")" la bob join alice "$I" --no-service >/dev/null || die "bob's first hello"
check "daemon opens and redeems the first hello" wait_for 15 grep -q 'added contact bob .*by invite code' "$T/alice.log"
node "$AT" capture "$T/wire.bin" POST "/v2/send/$A_ID" |
  node -e 'const req = JSON.parse(require("node:fs").readFileSync(0)); process.stdout.write(Buffer.from(req.body, "base64url"))' >"$T/hello.bin" || die "capture first hello"
check "the first hello already has the versioned hybrid header and both key agreement fields" python3 -c '
import sys
from pathlib import Path
b = Path(sys.argv[1]).read_bytes()
assert b[:8] == b"LA2\0\x02\x01\0\0"
assert len(b) >= 1140 + 1024 + 16 and (len(b) - 1140 - 16) % 1024 == 0
assert any(b[8:40]) and any(b[40:1128])
' "$T/hello.bin"
out=$(node "$AT" open alice "$T/hello.bin")
check "WASM opens the same first hello" grep -q '"kind":"hello"' <<<"$out"
for offset in 8 40; do
  python3 -c 'from pathlib import Path; import sys; b = bytearray(Path(sys.argv[1]).read_bytes()); b[int(sys.argv[3])] ^= 1; Path(sys.argv[2]).write_bytes(b)' "$T/hello.bin" "$T/changed.bin" "$offset"
  out=$(node "$AT" open alice "$T/changed.bin" 2>&1)
  check "changing key agreement field at offset $offset invalidates the envelope" grep -q 'could not decrypt v2 envelope' <<<"$out"
done

# Keep the signing and classical receiving keys constant, change only the ML-KEM seed.
mkdir "$T/changed"
python3 - "$T" <<'PY'
import json, sys
from pathlib import Path
t = Path(sys.argv[1])
alice = json.loads((t / "alice/identity.json").read_text())
bob = json.loads((t / "bob/identity.json").read_text())
alice["kem_seed"] = bob["kem_seed"]
(t / "changed/identity.json").write_text(json.dumps(alice))
PY
CHANGED=$(addr changed)
check "test identities share the signing and classical receiving keys" test "$(cut -d. -f1-3 <<<"$A")" = "$(cut -d. -f1-3 <<<"$CHANGED")"
check "changing only the ML-KEM key changes the safety number" test "$(safe alice)" != "$(safe changed)"
check "changing only the ML-KEM key changes the mailbox ID" test "$A_ID" != "$(node "$AT" peer "$CHANGED")"

OLD="la1.$(cut -d. -f2-3 <<<"$A").$(cut -d. -f5 <<<"$A")"
out=$(la bob contact add old "$OLD" 2>&1)
check "Rust rejects LA1 addresses" grep -q 'does not support la1 addresses' <<<"$out"
out=$(LETAGENTS_HOME="$T/bob" node "$ROOT/web/la.mjs" contact add old "$OLD" 2>&1)
check "JS rejects LA1 addresses" grep -q 'does not support la1 addresses' <<<"$out"
printf 'LA1' | cat - <(tail -c +4 "$T/hello.bin") >"$T/old.bin"
out=$(node "$AT" post "$A" "$T/old.bin")
check "the relay rejects LA1 envelopes" grep -q '^400 .*bad envelope' <<<"$out"
out=$(node "$AT" open alice "$T/old.bin" 2>&1)
check "the shared opener rejects LA1 envelopes" grep -q 'unsupported envelope format' <<<"$out"

check "production API probe accepts the local v2 relay" env LETAGENTS_PROD="$RELAY" "$ROOT/tests/prod-api.sh"

if [ "$FAILS" -eq 0 ]; then echo "pq: all checks passed"; else echo "pq: $FAILS check(s) failed"; fi
[ "$FAILS" -eq 0 ]
