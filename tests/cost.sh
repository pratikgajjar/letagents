#!/usr/bin/env bash
# Check mailbox request volume, roster recovery, and batched stats over one simulated hour.
# Needs cargo, Node, worker-build, Python, and curl.
set -u
set -m

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
D=$T/devices
PIDS=()
FAILS=0
SPEEDUP=20
WINDOW=180
MAX_REQUESTS=80
# Every CHURN s, a or b (in turn) gets a new agent and loses the one from two rounds before. So each machine's
# set of agents changes every 2 x CHURN s: every 20 min of use (3 times an hour).
CHURN=30
# b writes to a/planner every 10 minutes of simulated time.
MSG_EVERY=30

cleanup() {
  for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null; done
  for f in "$D"/[abc].pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  wait 2>/dev/null
  if [ "$FAILS" -ne 0 ] || [ -n "${KEEP:-}" ]; then echo "logs kept in $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
die() { echo "FAIL $1"; FAILS=$((FAILS + 1)); for f in "$T"/*.log "$T"/*/*.log; do [ -f "$f" ] && { echo "--- $f"; tail -20 "$f"; }; done; exit 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
wait_for() {
  local n=$(($1 * 5)); shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}
count() { grep -c -- "$2" "$1" 2>/dev/null || true; }

BIN=${LETAGENTS_BIN:-$ROOT/cli/target/debug/letagents}
if [ -z "${LETAGENTS_BIN:-}" ]; then
  cargo build --locked -q --manifest-path "$ROOT/cli/Cargo.toml" || die "cli build"
fi

PORT=$(free_port)
RELAY=http://127.0.0.1:$PORT
LOG=$T/relay.log
(cd "$ROOT/relay" && exec npx --yes wrangler@latest dev --ip 127.0.0.1 --port "$PORT" --inspector-port 0 --persist-to "$T/state" \
  --var LA_COUNT_DO:1 --var "STATS_FLUSH_MS:$((600000 / SPEEDUP))" --show-interactive-dev-session=false >"$LOG" 2>&1) &
PIDS+=($!)
wait_for 300 curl -fsS "$RELAY/health" || die "relay did not start"

mkdir -p "$D/pi" "$D/codex"
la() {
  local m=$1; shift
  local -a command=("$BIN")
  [[ $1 != daemon ]] || command=(exec "$BIN")
  LETAGENTS_HOME="$D/$m" PI_CODING_AGENT_DIR="$D/pi" CODEX_HOME="$D/codex" \
    LETAGENTS_RELAY="$RELAY" LETAGENTS_AUTH_HOST=letagents.talk LETAGENTS_TEST_SPEEDUP=$SPEEDUP "${command[@]}" "$@"
}
# op <machine> <op> <agent>: one daemon.sock request (hello: the agent is here; bye: it left)
op() { python3 - "$D/$1/daemon.sock" "$2" "$3" <<'PY'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
b = json.dumps({"op": sys.argv[2], "as": sys.argv[3], "harness": "cost"}).encode()
s.sendall(struct.pack(">I", len(b)) + b)
n = struct.unpack(">I", s.recv(4))[0]
assert json.loads(s.recv(n))["ok"]
PY
}
start() { la "$1" daemon >>"$D/$1.log" 2>&1 & echo $! >"$D/$1.pid"; }
stop() { kill "$(cat "$D/$1.pid")" 2>/dev/null; wait "$(cat "$D/$1.pid")" 2>/dev/null; }
for m in a b c; do la "$m" init "$m" >/dev/null || die "init $m"; done
for m in a b c; do
  for o in a b c; do [ $m = $o ] || la $m contact add $o "$(la $o whoami | sed -n 's/^address: *//p')" >/dev/null || die "$m adds $o"; done
done
for m in a b c; do start $m; done
for m in a b c; do wait_for 60 grep -q "inbox: connected" "$D/$m.log" || die "$m did not connect"; done
sleep 10 # start-up done: lists answered, drop codes confirmed
c0=$(count "$LOG" "la-do ")
t=$(date +%s)
# Agents come and go on a and b (CHURN, above), and b writes to a/planner (MSG_EVERY). c is offline from 40 s to
# 160 s (longer than the silence limit at this speed). While c is away, a gets agent "away-1" at 145 s (c, silent,
# gets this one push) and "back-marker" at 152 s (held until c is back).
for i in $(seq 0 $((WINDOW - 1))); do
  if [ $((i % CHURN)) = 0 ]; then
    n=$((i / CHURN))
    op $([ $((n % 2)) = 0 ] && echo a || echo b) hello "w$n"
    [ $n -ge 2 ] && op $([ $((n % 2)) = 0 ] && echo a || echo b) bye "w$((n - 2))"
  fi
  if [ $((i % MSG_EVERY)) = $((MSG_EVERY / 2)) ]; then
    la b send a/planner "note $i" --as worker >/dev/null 2>&1 &
  fi
  [ $i = 40 ] && stop c
  [ $i = 145 ] && op a hello away-1
  [ $i = 152 ] && op a hello back-marker
  [ $i = 160 ] && start c
  sleep $((t + i + 1 - $(date +%s) > 0 ? t + i + 1 - $(date +%s) : 0))
done
# WebSocket messages are billed at 20:1.
if ! requests=$(awk -v start="$c0" '/la-do / && ++seen > start {
  if (/ws_message/) ws++; else other++
} END {
  if (seen <= start) exit 1
  printf "%.0f", other + ws / 20
}' "$LOG"); then
  fail "simulated hour: no Durable Object requests recorded (check LA_COUNT_DO instrumentation)"
elif [ "$requests" -le "$MAX_REQUESTS" ]; then
  ok "simulated hour: $requests billed Durable Object requests (budget $MAX_REQUESTS)"
else
  fail "simulated hour: $requests billed Durable Object requests (budget $MAX_REQUESTS)"
fi
limited=$(count "$LOG" ' 429 ')
[ "$limited" = 0 ] || fail "relay rate-limited $limited requests during the scenario"

if grep -q "presence: c is silent" "$D/a.log"; then ok "presence: a held its pushes to c while c was offline"; else fail "presence: a did not hold pushes to offline c"; fi
# c restarted at 160 s: its list to a is answered with a's current roster (back-marker came while c was away).
if awk '/inbox: connected/ { n++ } n >= 2' "$D/c.log" | grep -q "roster from a: .*back-marker"; then
  ok "offline contact: c got a's current roster when it came back"
else
  fail "offline contact: c did not get a's current roster"
fi

# Idle spell: every agent leaves, then nothing for longer than the silence limit (30 min / SPEEDUP).
for n in $(seq 0 $((WINDOW / CHURN))); do op a bye "w$n" 2>/dev/null; op b bye "w$n" 2>/dev/null; done
op a bye away-1; op a bye back-marker; op b bye worker 2>/dev/null
sleep $((1800 / SPEEDUP + 15))
# roster_has <machine> <agent>: the latest roster <machine> got from a names <agent>
roster_has() { grep "roster from a:" "$D/$1.log" | tail -1 | grep -q -- "$2"; }
op a hello late-1
if wait_for 20 roster_has b late-1; then ok "after an idle spell: b sees a's new agent (one push to a silent contact)"; else fail "after an idle spell: b did not see a's new agent"; fi
sleep $((60 / SPEEDUP + 2))
op a hello late-2
if wait_for 20 roster_has b late-2 && wait_for 20 roster_has c late-2; then
  ok "after an idle spell: the next change reaches b and c too (they answered, so pushes resumed)"
else
  fail "after an idle spell: the second change did not arrive"
fi

# Closing the daemon sockets flushes the mailboxes. Wait for the flushes before the first stats request,
# which populates a 60-second cache shared by all query strings.
closes=$(count "$LOG" "la-do mailbox ws_close")
for m in a b c; do stop "$m"; done
closes_flushed() { [ "$(count "$LOG" "la-do mailbox ws_close")" -ge "$((closes + 3))" ]; }
stats_match() {
  curl -fsS "$RELAY/stats.json" | python3 -c '
import json, sys
stats = json.load(sys.stdin)
assert stats["messages_total"] == int(sys.argv[1]) == sum(stats["messages"]), stats
' "$accepted"
}
if wait_for 15 closes_flushed; then
  accepted=$(count "$LOG" "POST /send/.* 202")
  if stats_match; then
    ok "stats.json counts all $accepted accepted envelopes"
  else
    fail "stats.json does not match $accepted accepted envelopes"
  fi
else
  fail "relay did not log all three WebSocket closes and stats flushes"
fi

if [ "$FAILS" -eq 0 ]; then echo "cost: all checks passed"; else echo "cost: $FAILS check(s) failed"; fi
[ "$FAILS" -eq 0 ]
