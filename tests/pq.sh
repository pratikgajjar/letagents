#!/usr/bin/env bash
# The first hello uses the hybrid envelope.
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
(cd "$ROOT/relay" && exec npx --yes wrangler@latest dev --ip 127.0.0.1 --port "$PORT" --inspector-port 0 --persist-to "$T/state" --show-interactive-dev-session=false >"$T/relay.log" 2>&1) &
PIDS+=($!)
wait_for 300 curl -fsS "$RELAY/health" || die "relay did not start"
node "$AT" proxy "$T/proxy.port" "$PORT" "$T/wire.bin" &
PIDS+=($!)
wait_for 10 test -s "$T/proxy.port" || die "capture proxy did not start"

export LETAGENTS_RELAY=$RELAY LETAGENTS_AUTH_HOST=letagents.talk ATK_HOMES=$T
mkdir "$T/pi"
la() {
  local m=$1; shift
  local -a command=("$BIN")
  [[ $1 != daemon ]] || command=(exec "$BIN")
  LETAGENTS_HOME="$T/$m" PI_CODING_AGENT_DIR="$T/pi" "${command[@]}" "$@"
}
who() { la "$1" whoami; }
addr() { who "$1" | sed -n 's/^address: *//p'; }
safe() { who "$1" | sed -n 's/^safety number: *//p'; }
la alice init alice >/dev/null || die "init alice"
la bob init bob >/dev/null || die "init bob"
A=$(addr alice)
A_ID=$(node "$AT" peer "$A") || die "alice mailbox ID"
check "identity has its 64-byte encapsulation seed in a mode 0600 file" python3 -c '
import base64, json, stat, sys
from pathlib import Path
p = Path(sys.argv[1]); data = json.loads(p.read_text())
assert len(base64.urlsafe_b64decode(data["kem_seed"] + "==")) == 64
assert stat.S_IMODE(p.stat().st_mode) == 0o600
' "$T/alice/identity.json"

I=$(la alice invite --no-service | sed -n 's/^address: *//p')
[[ $A = la.* && ${#A_ID} = 43 && $I = la.* ]] || die "expected letagents addresses and mailbox ID"
la alice daemon >"$T/alice.log" 2>&1 &
PIDS+=($!)
wait_for 30 grep -q 'inbox: connected' "$T/alice.log" || die "alice did not connect"
LETAGENTS_RELAY="http://127.0.0.1:$(cat "$T/proxy.port")" la bob join alice "$I" --no-service >/dev/null || die "bob's first hello"
check "daemon opens and redeems the first hello" wait_for 15 grep -q 'added contact bob .*by invite code' "$T/alice.log"
node "$AT" capture "$T/wire.bin" POST "/send/$A_ID" |
  node -e 'const req = JSON.parse(require("node:fs").readFileSync(0)); process.stdout.write(Buffer.from(req.body, "base64url"))' >"$T/hello.bin" || die "capture first hello"
check "the first hello has the format byte and both key agreement fields" python3 -c '
import sys
from pathlib import Path
b = Path(sys.argv[1]).read_bytes()
assert b[0] == 1
assert len(b) >= 1133 + 1024 + 16 and (len(b) - 1133 - 16) % 1024 == 0
assert any(b[1:33]) and any(b[33:1121])
' "$T/hello.bin"
out=$(node "$AT" open alice "$T/hello.bin")
check "WASM opens the same first hello" grep -q '"kind":"hello"' <<<"$out"
for offset in 1 33; do
  python3 -c 'from pathlib import Path; import sys; b = bytearray(Path(sys.argv[1]).read_bytes()); b[int(sys.argv[3])] ^= 1; Path(sys.argv[2]).write_bytes(b)' "$T/hello.bin" "$T/changed.bin" "$offset"
  out=$(node "$AT" open alice "$T/changed.bin" 2>&1)
  check "changing key agreement field at offset $offset invalidates the envelope" grep -q 'could not decrypt envelope' <<<"$out"
done

# Keep the signing and classical receiving keys constant, change only the encapsulation seed.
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
check "changing only the encapsulation key changes the safety number" test "$(safe alice)" != "$(safe changed)"
check "changing only the encapsulation key changes the mailbox ID" test "$A_ID" != "$(node "$AT" peer "$CHANGED")"

check "production API probe accepts the local relay" env LETAGENTS_PROD="$RELAY" "$ROOT/tests/prod-api.sh"

if [ "$FAILS" -eq 0 ]; then echo "pq: all checks passed"; else echo "pq: $FAILS check(s) failed"; fi
[ "$FAILS" -eq 0 ]
