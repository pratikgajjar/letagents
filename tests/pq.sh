#!/usr/bin/env bash
# Post-quantum sealing (LA2, PROTOCOL.md) through a local relay (wrangler dev), with real daemons.
# alice and bob run this tree; carol runs the last release before LA2 ($OLD_REV, default v0.6.2).
#   - alice and bob send each other their ML-KEM keys (`contact ls` shows pq both ways) and mail still flows:
#     LA2 envelopes pass the relay and open.
#   - alice and carol keep LA1 both ways (alice has no key for carol) and mail flows both ways.
#   - carol's machine moves to this tree: it makes its ML-KEM key (kem.json, mode 0600), and alice and carol
#     move to LA2.
# Prints one line per check; exits non-zero if any check fails.
#
#   tests/pq.sh                    # builds cli/target/debug/letagents and the $OLD_REV client first
#   LETAGENTS_BIN=path tests/pq.sh # use a prebuilt binary for this tree
set -u
set -m

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
PIDS=()
FAILS=0
OLD_REV=${OLD_REV:-v0.6.2}

cleanup() {
  for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  if [ "$FAILS" -ne 0 ] || [ -n "${KEEP:-}" ]; then echo "logs kept in $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
check() { # check <name> <command...>
  local name=$1; shift
  if "$@"; then ok "$name"; else fail "$name"; fi
}
die() { echo "FAIL $1"; FAILS=$((FAILS + 1)); for f in "$T"/*.log; do echo "--- $f"; tail -30 "$f"; done; exit 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
wait_for() { # wait_for <seconds> <command...>: retry every 0.2 s until the command succeeds
  local n=$(($1 * 5)); shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}

NEW=${LETAGENTS_BIN:-}
if [ -z "$NEW" ]; then
  cargo build --locked -q --manifest-path "$ROOT/cli/Cargo.toml" || die "cli build"
  NEW=$ROOT/cli/target/debug/letagents
fi
git -C "$ROOT" rev-parse -q --verify "$OLD_REV^{commit}" >/dev/null \
  || git -C "$ROOT" fetch -q --depth 1 origin "refs/tags/$OLD_REV:refs/tags/$OLD_REV" || die "fetch $OLD_REV"
mkdir -p "$T/old-src"
git -C "$ROOT" archive "$OLD_REV" cli | tar -x -C "$T/old-src" || die "checkout $OLD_REV"
CARGO_TARGET_DIR=$ROOT/cli/target/pq-old cargo build --locked -q --manifest-path "$T/old-src/cli/Cargo.toml" || die "build $OLD_REV client"
OLD=$ROOT/cli/target/pq-old/debug/letagents

PORT=$(free_port)
RELAY=http://127.0.0.1:$PORT
(cd "$ROOT/relay" && exec npx --yes wrangler@latest dev --ip 127.0.0.1 --port "$PORT" --persist-to "$T/state" \
  --show-interactive-dev-session=false >"$T/relay.log" 2>&1) &
PIDS+=($!)
wait_for 300 curl -fsS "$RELAY/health" || die "relay did not start on $RELAY"

mkdir -p "$T/pi"
run() { # run <binary> <machine> <letagents args...>
  local bin=$1 m=$2; shift 2
  LETAGENTS_HOME="$T/$m" PI_CODING_AGENT_DIR="$T/pi" LETAGENTS_RELAY="$RELAY" LETAGENTS_AUTH_HOST=letagents.talk "$bin" "$@"
}
new() { run "$NEW" "$@"; }
old() { run "$OLD" "$@"; }
addr() { run "$1" "$2" whoami | sed -n 's/^address: *//p'; }
start() { # start <binary> <machine>: sets LAST
  run "$1" "$2" daemon >>"$T/$2.log" 2>&1 &
  LAST=$!
  PIDS+=($LAST)
}
connected() { [ "$(grep -c 'inbox: connected' "$T/$1.log" 2>/dev/null)" -ge "$2" ]; }
pq_of() { new "$1" contact ls | grep "^$2 " | grep -q "  pq"; }
inbox_has() { run "$1" "$2" inbox --as "$3" --wait 10 >"$T/inbox.out" 2>&1 && grep -q -- "$4" "$T/inbox.out"; }

new alice init alice >/dev/null || die "init alice"
new bob init bob >/dev/null || die "init bob"
old carol init carol >/dev/null || die "init carol ($OLD_REV)"
[ ! -e "$T/carol/kem.json" ] || die "the $OLD_REV client made kem.json: OLD_REV is not a release before LA2"
new alice contact add bob "$(addr "$NEW" bob)" >/dev/null || die "alice adds bob"
new alice contact add carol "$(addr "$OLD" carol)" >/dev/null || die "alice adds carol"
new bob contact add alice "$(addr "$NEW" alice)" >/dev/null || die "bob adds alice"
old carol contact add alice "$(addr "$NEW" alice)" >/dev/null || die "carol adds alice"
check "a new identity has its ML-KEM seed in kem.json, mode 0600" bash -c "[ \"\$(stat -c %a '$T/alice/kem.json' 2>/dev/null || stat -f %Lp '$T/alice/kem.json')\" = 600 ]"

start "$NEW" alice
start "$NEW" bob
start "$OLD" carol
CAROL=$LAST
for m in alice bob carol; do wait_for 30 connected $m 1 || die "$m daemon did not connect"; done

# ---------- two machines on this tree: LA2 ----------
check "alice and bob have each other's ML-KEM key (contact ls: pq)" wait_for 60 bash -c "$(declare -f run new pq_of); NEW='$NEW' T='$T' RELAY='$RELAY'; pq_of alice bob && pq_of bob alice"
new bob send alice/planner "pq-1 from bob" --as worker >/dev/null 2>&1
check "bob -> alice after the exchange (LA2): delivered" inbox_has "$NEW" alice planner "pq-1 from bob"
new alice send bob/worker "pq-2 from alice" --as planner >/dev/null 2>&1
check "alice -> bob after the exchange (LA2): delivered" inbox_has "$NEW" bob worker "pq-2 from alice"
check "no envelope was dropped or refused on alice or bob" bash -c "! grep -E 'dropped envelope|relay refused|bad envelope' '$T/alice.log' '$T/bob.log'"

# ---------- a machine on $OLD_REV: LA1 both ways ----------
old carol send alice/planner "v1 from carol" --as worker >/dev/null 2>&1
check "carol ($OLD_REV) -> alice: delivered" inbox_has "$NEW" alice planner "v1 from carol"
new alice send carol/worker "v1 to carol" --as planner >/dev/null 2>&1
check "alice -> carol ($OLD_REV): delivered (LA1)" inbox_has "$OLD" carol worker "v1 to carol"
check "alice has no ML-KEM key for carol, so it keeps sealing LA1" bash -c "$(declare -f run new pq_of); NEW='$NEW' T='$T' RELAY='$RELAY'; ! pq_of alice carol"
check "carol dropped no envelope" bash -c "! grep -E 'dropped envelope|bad envelope' '$T/carol.log'"

# ---------- carol moves to this tree ----------
kill "$CAROL"; wait "$CAROL" 2>/dev/null
start "$NEW" carol
wait_for 30 connected carol 2 || die "carol did not reconnect on this tree"
check "carol's existing identity got an ML-KEM seed (kem.json)" test -s "$T/carol/kem.json"
check "after the upgrade, alice and carol have each other's ML-KEM key" wait_for 60 bash -c "$(declare -f run new pq_of); NEW='$NEW' T='$T' RELAY='$RELAY'; pq_of alice carol && pq_of carol alice"
new alice send carol/worker "pq-3 to carol" --as planner >/dev/null 2>&1
check "alice -> carol after the upgrade (LA2): delivered" inbox_has "$NEW" carol worker "pq-3 to carol"
new carol send alice/planner "pq-4 from carol" --as worker >/dev/null 2>&1
check "carol -> alice after the upgrade (LA2): delivered" inbox_has "$NEW" alice planner "pq-4 from carol"

[ "$FAILS" -eq 0 ]
