#!/usr/bin/env bash
# Idle mailbox erase: a local relay (wrangler dev) whose idle limit is 3 s (IDLE_MS var), two daemons.
# bob goes away with mail waiting for him; his mailbox must still be erased (before, waiting mail kept it
# alive and full for as long as alice kept sending). alice stays connected and must keep hers. When bob
# comes back, his mailbox is made again and new mail reaches him.
# Prints one line per check; exits non-zero if any check fails.
#
#   tests/idle.sh                    # builds cli/target/debug/letagents first
#   LETAGENTS_BIN=path tests/idle.sh # use a prebuilt binary
set -u
set -m

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
PIDS=()
FAILS=0

cleanup() {
  for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  if [ "$FAILS" -ne 0 ] || [ -n "${KEEP:-}" ]; then echo "logs kept in $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
die() { echo "FAIL $1"; FAILS=$((FAILS + 1)); for f in "$T"/*.log; do echo "--- $f"; tail -30 "$f"; done; exit 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
wait_for() { # wait_for <seconds> <command...>: retry every 0.2 s until the command succeeds
  local n=$(($1 * 5)); shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}
count() { grep -c -- "$2" "$1" 2>/dev/null || true; }

BIN=${LETAGENTS_BIN:-}
if [ -z "$BIN" ]; then
  cargo build --locked -q --manifest-path "$ROOT/cli/Cargo.toml" || die "cli build"
  BIN=$ROOT/cli/target/debug/letagents
fi

PORT=$(free_port)
RELAY=http://127.0.0.1:$PORT
(cd "$ROOT/relay" && exec npx --yes wrangler@latest dev --ip 127.0.0.1 --port "$PORT" --persist-to "$T/state" \
  --var LA_COUNT_DO:1 --var IDLE_MS:3000 --show-interactive-dev-session=false >"$T/relay.log" 2>&1) &
PIDS+=($!)
wait_for 300 curl -fsS "$RELAY/health" || die "relay did not start on $RELAY"

mkdir -p "$T/pi"
la() { # la <machine> <letagents args...>
  local m=$1; shift
  LETAGENTS_HOME="$T/$m" PI_CODING_AGENT_DIR="$T/pi" LETAGENTS_RELAY="$RELAY" LETAGENTS_AUTH_HOST=letagents.talk "$BIN" "$@"
}
la alice init alice >/dev/null || die "init alice"
la bob init bob >/dev/null || die "init bob"
addr() { la "$1" whoami | sed -n 's/^address: *//p'; }
la alice contact add bob "$(addr bob)" >/dev/null || die "alice adds bob"
la bob contact add alice "$(addr alice)" >/dev/null || die "bob adds alice"

la alice daemon >"$T/alice.log" 2>&1 &
PIDS+=($!)
la bob daemon >"$T/bob.log" 2>&1 &
BOB=$!
PIDS+=($BOB)
wait_for 30 grep -q "inbox: connected" "$T/alice.log" || die "alice daemon did not connect"
wait_for 30 grep -q "inbox: connected" "$T/bob.log" || die "bob daemon did not connect"

# bob goes away; alice's mail waits in his mailbox.
kill -- "-$BOB" 2>/dev/null || kill "$BOB"
wait "$BOB" 2>/dev/null
out=$(la alice send bob/worker "while you were away" --as planner 2>&1)
sends=$(count "$T/relay.log" "POST /v2/send/v2_.* 202")
[ "$sends" -gt 0 ] || die "no mailbox request reached the relay ($out)"

# The alarm runs at the idle deadline plus one minute.
if wait_for 120 grep -q "la-do mailbox erase" "$T/relay.log"; then
  ok "bob's mailbox is erased with mail still waiting"
else
  fail "bob's mailbox was not erased within 120 s (send: $out)"
  grep -o "la-do [a-z_ ]*" "$T/relay.log" | sort | uniq -c
  tail -40 "$T/relay.log"
fi
if [ "$(count "$T/relay.log" "la-do mailbox erase")" = 1 ]; then
  ok "alice's mailbox (connected) is kept"
else
  fail "more than one mailbox was erased: $(count "$T/relay.log" "la-do mailbox erase")"
fi

# bob comes back: his login makes the mailbox again and new mail reaches him.
la bob daemon >>"$T/bob.log" 2>&1 &
PIDS+=($!)
wait_for 30 bash -c "[ \$(grep -c 'inbox: connected' '$T/bob.log') -ge 2 ]" || die "bob did not reconnect"
inbox_has() { la bob inbox --as worker --wait 10 >"$T/inbox.out" 2>&1 && grep -q -- "$1" "$T/inbox.out"; }
if wait_for 60 bash -c "$(declare -f la inbox_has); T='$T'; RELAY='$RELAY'; BIN='$BIN'; la alice send bob/worker 'welcome back' --as planner >/dev/null 2>&1; inbox_has 'welcome back'"; then
  ok "after the erase, bob's next login makes his mailbox again and mail reaches him"
else
  fail "bob did not get mail after coming back ($(cat "$T/inbox.out" 2>/dev/null))"
fi

[ "$FAILS" -eq 0 ]
