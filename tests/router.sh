#!/usr/bin/env bash
# The router watch and --no-intercom on a local daemon with no relay. A local mailbox (such as Sova) holds
# `watch` with `router: true` and gets messages with their target in `to`. The fallback check uses a fake
# pi-intercom broker on a private socket.
#
#   tests/router.sh                    # builds cli/target/debug/letagents first
#   LETAGENTS_BIN=path tests/router.sh
#
# Needs: cargo, python3.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
FAILS=0
cleanup() {
  if [ "$FAILS" -ne 0 ] || [ -n "${KEEP:-}" ]; then echo "logs kept in $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
die() { fail "$1"; exit 1; }

BIN=${LETAGENTS_BIN:-}
if [ -z "$BIN" ]; then
  cargo build -q --manifest-path "$ROOT/cli/Cargo.toml" || die "cli build"
  BIN=$ROOT/cli/target/debug/letagents
fi
mkdir -p "$T/pi"
export LETAGENTS_HOME="$T/a" PI_CODING_AGENT_DIR="$T/pi" LETAGENTS_RELAY=http://127.0.0.1:9 LETAGENTS_AUTH_HOST=letagents.talk
"$BIN" init alice >/dev/null || die "init"

python3 - "$BIN" "$T" <<'PY'
import atexit, json, select, socket, struct, subprocess, sys, threading, time
from pathlib import Path

BIN, T = sys.argv[1], Path(sys.argv[2])
SOCK = str(T / "a/daemon.sock")
fails = 0
def check(name, cond):
    global fails
    print(("ok   " if cond else "FAIL ") + name)
    fails += 0 if cond else 1
def conn():
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(10); return s
def put(s, v):
    b = json.dumps(v).encode(); s.sendall(struct.pack(">I", len(b)) + b)
def read_exact(s, n):
    data = bytearray()
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed while reading a frame")
        data.extend(chunk)
    return data
def get(s):
    n = struct.unpack(">I", read_exact(s, 4))[0]
    return json.loads(read_exact(s, n))
def call(req):
    s = conn(); put(s, req); v = get(s); s.close(); return v
def wait_for(test):
    until = time.monotonic() + 3
    while not (result := test()) and time.monotonic() < until:
        time.sleep(0.02)
    return result
def start_daemon(intercom=False):
    args = [] if intercom else ["--no-intercom"]
    with (T / "daemon.log").open("a") as log:
        p = subprocess.Popen([BIN, "daemon", *args], stdout=log, stderr=log)
    def stop():
        if p.poll() is None:
            p.kill()
        p.wait()
    atexit.register(stop)
    def ready():
        if p.poll() is not None:
            raise RuntimeError((T / "daemon.log").read_text())
        try:
            return call({"op": "status"})["ok"]
        except OSError:
            return False
    assert wait_for(ready), "daemon socket did not become ready"
    return p
def watch(name="sova", router=True):
    s = conn(); put(s, {"op": "watch", "as": name, "router": router})
    assert get(s)["ok"]
    return s
def send(target, text):
    s = conn(); put(s, {"op": "send", "as": "worker", "to": "alice/" + target, "text": text})
    return s
def receipt(s):
    v = get(s)["sent"][0]["receipt"]["status"]; s.close(); return v
def inbox(target):
    return call({"op": "inbox", "as": target})["messages"]
def on_disk():
    return {p["text"] for p in json.loads((T / "a/spool.json").read_text())["msgs"]}

class Router:
    """Takes pushes for the targets in `known`, refuses the rest."""
    def __init__(self, known):
        self.known, self.got = known, []
        self.s = watch()
        threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        try:
            while True:
                p = get(self.s)["push"]
                self.got.append(p)
                put(self.s, {"ok": p["to"] in self.known})
        except Exception:
            pass

daemon = start_daemon()
r = Router({"planner"})
check("status: router on, intercom off", (lambda v: v["router"] and not v["intercom"])(call({"op": "status"})))
v = call({"op": "send", "as": "worker", "to": "alice/planner", "text": "hello planner"})
check("send to a local agent with no watcher: pushed to the router (%s)" % v["sent"][0]["receipt"], v["sent"][0]["receipt"]["status"] == "pushed")
p = r.got[-1]
check("the push names its target and sender", p["to"] == "planner" and p["from"] == "alice/worker" and p["text"].endswith("hello planner"))
v = call({"op": "send", "as": "worker", "to": "alice/ghost", "text": "for ghost"})
check("a target the router refuses waits in the spool (%s)" % v["sent"][0]["receipt"]["status"], v["sent"][0]["receipt"]["status"] == "queued" and call({"op": "status"})["waiting"] == 1)
check("the router is not an agent in the roster", "sova" not in [a["name"] for a in call({"op": "list", "wait_ms": 1})["local"]])
r.s.shutdown(socket.SHUT_RDWR); r.s.close()
check("status: router gone when its connection closes", wait_for(lambda: not call({"op": "status"})["router"]))
r2 = Router({"ghost"})
check("a new router gets the spooled mail", wait_for(lambda: any(p["to"] == "ghost" and p["text"].endswith("for ghost") for p in r2.got)))
check("the spool is empty once the router took it", wait_for(lambda: not on_disk()))

old = watch()
current = watch()
check("replacement closes an idle old router", old.recv(1) == b"")
old.close()
r2.s.close()

# Three concurrent sends. Two slow pushes each get their own acknowledgement window. The third
# runs out of time waiting for the connection and must never appear on it.
first = send("slow", "slow first")
check("first slow push arrives", get(current)["push"]["text"].endswith("slow first"))
second = send("slow", "slow second")
assert wait_for(lambda: "slow second" in on_disk())
third = send("slow", "slow third")
time.sleep(3)
put(current, {"ok": True})
check("first slow push acknowledged", receipt(first) == "pushed")
check("second slow push arrives", get(current)["push"]["text"].endswith("slow second"))
time.sleep(3)
put(current, {"ok": True})
check("second slow push has its own acknowledgement window", receipt(second) == "pushed")
check("third offer expires while waiting for the router", receipt(third) == "queued")
check("expired offer stays in the inbox and never reaches the router",
      not select.select([current], [], [], 0.2)[0] and [p["text"] for p in inbox("slow")] == ["slow third"])

# A replacement made while a push is outstanding must get the same id if the old router refuses it.
out = send("moving", "retry on replacement")
p = get(current)["push"]
replacement = watch()
put(current, {"ok": False})
check("replacement gets a failed in-flight push", get(replacement)["push"]["id"] == p["id"])
put(replacement, {"ok": True})
check("successful retry returns pushed and clears the spool", receipt(out) == "pushed" and not on_disk())
check("old router closes after its outstanding acknowledgement", current.recv(1) == b"")
current.close()

# Acknowledged work on a replaced connection still counts as delivered.
out = send("moving", "accepted before close")
get(replacement)
current = watch()
put(replacement, {"ok": True})
check("replacement preserves a successful in-flight acknowledgement",
      receipt(out) == "pushed" and not select.select([current], [], [], 0.2)[0] and not on_disk())
replacement.close()

out = send("moving", "retry on disconnect")
p = get(current)["push"]
replacement = watch()
current.close()
check("replacement gets an unacknowledged push after disconnect", get(replacement)["push"]["id"] == p["id"])
put(replacement, {"ok": True})
check("disconnect retry returns pushed and clears the spool", receipt(out) == "pushed" and not on_disk())
current = replacement

# A router that stops reading must time out even if a push stalls during the socket write.
current.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
out = send("blocked", "x" * 600_000)
check("blocked router write times out and queues the message", receipt(out) == "queued")
check("blocked message is available after the timeout", len(inbox("blocked")) == 1)
current.close()
assert wait_for(lambda: not call({"op": "status"})["router"])

# Leave an old queued push outstanding, then start a fresh send and kill the daemon. Neither an inbox
# read nor a competing named-watch scan may take the claimed push before it is acknowledged.
assert receipt(send("durable", "queued before watch")) == "queued"
assert receipt(send("unrelated", "queued for someone else")) == "queued"
assert receipt(send("inbox", "machine mail")) == "queued"
current = watch()
p = get(current)["push"]
assert p["to"] == "durable"
out = send("fresh", "queued during watch")
expected = {"queued before watch", "queued for someone else", "queued during watch", "machine mail"}
check("in-flight and unoffered mail are both still on disk", wait_for(lambda: on_disk() == expected))
check("inbox and peek skip the claimed push",
      not inbox("durable") and not call({"op": "peek", "as": "durable"})["messages"])
named = watch("durable", router=False)
check("a named watcher cannot claim the router's in-flight push", not select.select([named], [], [], 0.2)[0])
daemon.kill(); daemon.wait()
current.close(); out.close(); named.close()
daemon = start_daemon()
check("unacknowledged, unoffered and machine mail survive a daemon crash",
      on_disk() == expected and [p["text"] for p in inbox("inbox")] == ["machine mail"])
after = Router({"durable", "fresh"})
check("router can take unacknowledged mail after restart with the same id",
      wait_for(lambda: any(x["id"] == p["id"] for x in after.got) and on_disk() == {"queued for someone else"}))
check("refused unrelated mail survives for its own inbox", [p["text"] for p in inbox("unrelated")] == ["queued for someone else"])

# The first pi attempt declines. The fallback can accept after the router refuses the same message.
daemon.kill(); daemon.wait()
(T / "pi/intercom").mkdir()
listener = socket.socket(socket.AF_UNIX)
listener.bind(str(T / "pi/intercom/broker.sock")); listener.listen(); listener.settimeout(10)
daemon = start_daemon(intercom=True)
broker, _ = listener.accept()
assert get(broker)["type"] == "register"
put(broker, {"type": "registered"})
attempts = []
def broker_loop():
    try:
        while True:
            v = get(broker)
            if v["type"] == "list":
                put(broker, {"type": "sessions", "requestId": v["requestId"], "sessions": []})
            elif v["type"] == "send":
                attempts.append(v["to"])
                result = "delivery_failed" if len(attempts) == 1 else "delivered"
                put(broker, {"type": result, "messageId": v["message"]["id"]})
    except (EOFError, OSError):
        pass
threading.Thread(target=broker_loop, daemon=True).start()
assert wait_for(lambda: call({"op": "status"})["intercom"])
current = watch()
out = send("pi-fallback", "after the router refuses")
assert get(current)["push"]["to"] == "pi-fallback"
put(current, {"ok": False})
check("router refusal falls back to pi-intercom and clears the spool",
      receipt(out) == "pushed" and attempts == ["pi-fallback", "pi-fallback"] and not on_disk())
sys.exit(1 if fails else 0)
PY
[ $? -eq 0 ] || FAILS=$((FAILS + 1))
grep -q "pi-intercom off" "$T/daemon.log" && ok "--no-intercom: the daemon stays off the broker" || fail "--no-intercom not logged"
if grep -q "hello planner\|for ghost" "$T/daemon.log"; then fail "the daemon log holds message text"; else ok "no message text in the daemon log"; fi
[ "$FAILS" -eq 0 ] && echo "all router checks passed" || exit 1
