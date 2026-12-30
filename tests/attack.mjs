// attack.mjs: the attacker's tools for tests/attack.sh. Each command does one real thing against the real
// relay, a real daemon socket or a real `letagents mcp` process, and prints what came back. The zero-install
// regression commands also assert the results of their client and relay interactions.
//
// Keys come from real identity.json files (made by `letagents init`). The bundled core builds and opens fixtures.
//
//   seal <home> <to-address> [k=v ...]   envelope (base64url) on stdout. k: kind body from from_agent to_agent
//                                        reply_to invite id ts_offset_ms full=1
//                                        drop drop_ok (the drop-code fields inside the envelope)
//   post <address-with-drop> <envelope-file|-> [drop=<b64>] [ip=<ip>]   HTTP status and body
//   peer <address>                                                      mailbox ID
//   open <home> <envelope-file>                                          verified inner message (JSON)
//   login <home> [ws=1] [ts=<ms>] [host=<host>] [mailbox=<id>] [proof_with=<home>] signed inbox request (JSON)
//   ack <home> <seqs> [mailbox=<id>]                                     signed ack request (JSON)
//   capture <wire-file> <method> <path-prefix> [last]                    captured owner request (JSON)
//   drops <home> [n=<random codes>] [ts=<ms>] [sign_with=<home>] [ip=]   replace the drop-code table: status, body
//   get <path|request JSON> [ip=<ip>] [proto=http] [method=GET]                       status, headers, body
//   ws <path|request JSON> [ip=<ip>] [secs=3]                                         frames received (one per line)
//   sock <socket> <json>                                                 one request on daemon.sock
//   watch <socket> <agent> <secs>                                        pushes received (one per line)
//   proxy <port-file> <target-port> <capture-file>                      TCP proxy that records client bytes
//   race <address-with-drop> <envelope-file>...                          post envelopes at the same moment
//   zero-replies                                                        standalone client state and reply regressions
//   zero-pages                                                          standalone client HTTPS pagination regression
//   mcp <bin> <json-lines-file> [as]                                     JSON-RPC over stdio, prints answers
//   pi <broker.sock> <name> <secs> [list | send:<to>:<text>]
//                                               a pi session on a pi-intercom broker: prints each message it
//                                               gets as JSON; with `list`, then the names of all sessions;
//                                               with `send:`, it first sends <text> to session <to>

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { gunzipSync } from "node:zlib";
import { instantiateCore } from "../wasm/bridge.mjs";

const RELAY = (process.env.LETAGENTS_RELAY || "http://127.0.0.1:8787").replace(/\/$/, "");
const HOST = process.env.LETAGENTS_AUTH_HOST || new URL(RELAY).host;
const te = (s) => new TextEncoder().encode(s);
const b64 = (b) => Buffer.from(b).toString("base64url");
const unb64 = (s) => Buffer.from(s, "base64url");

let core;
async function initCore() {
  const js = fs.readFileSync(new URL("../web/la.mjs", import.meta.url), "utf8");
  const wasm = /^const CORE_WASM = "([0-9a-f]+)";$/m.exec(js)[1];
  core = await instantiateCore(gunzipSync(Buffer.from(wasm, "hex")));
}

// A machine name is looked up in $ATK_HOMES. An explicit path is used as it is.
function loadId(home) {
  if (!home.includes("/")) home = `${process.env.ATK_HOMES}/${home}`;
  return core("load", { identity: fs.readFileSync(`${home}/identity.json`, "utf8") });
}

const parse = (address) => core("parse_peer", { address });
const peer = (address) => parse(address).peer;
const signed = (me, method, path, options, bytes) => core("sign", {
  identity: me.identity, method, path, host: options.host || HOST, ts: Number(options.ts || Date.now()),
}, bytes);

function request(arg) {
  return arg.startsWith("{") ? JSON.parse(arg) : { path: arg };
}

function readEnvelope(file) {
  const body = file === "-" ? fs.readFileSync(0) : fs.readFileSync(file);
  const text = body.toString().trim();
  return /^[A-Za-z0-9_-]+$/.test(text) ? unb64(text) : body;
}

const headersOf = (o) => ({ ...(o.ip ? { "cf-connecting-ip": o.ip } : {}), ...(o.proto ? { "x-forwarded-proto": o.proto } : {}) });
const show = async (r) => console.log(`${r.status} ${await r.text()}`);

const cliScript = fileURLToPath(new URL("../web/la.mjs", import.meta.url));
const runZero = (home, relay, ...args) => promisify(execFile)(process.execPath, ["--no-experimental-websocket", cliScript, ...args], {
  env: { ...process.env, LETAGENTS_HOME: home, LETAGENTS_RELAY: relay },
  timeout: 90_000,
});

function zeroFixture(name) {
  const home = `${process.env.ATK_HOMES}/${name}`;
  const me = core("generate", { name });
  fs.mkdirSync(home);
  fs.writeFileSync(`${home}/identity.json`, me.identity);
  return { home, me };
}

function zeroEnvelope(from, to, fields) {
  return core("seal", {
    identity: from.identity,
    address: to.address,
    inner: {
      from: from.address, to: to.id, ts: Date.now(),
      id: core("message_id"), from_agent: "visitor", ...fields,
    },
  });
}

async function zeroReplies() {
  const { home, me } = zeroFixture("reply-test");
  const { me: guest } = zeroFixture("reply-peer");
  const contacts = {
    guest: {
      address: guest.fullAddress, allow: ["send", "ask", "reply", "list"],
      bind: { agent: "guide", exclusive: true },
      rules: [{ from: "*", to: "guide", allow: ["send", "ask", "reply"] }],
    },
  };
  const saveContacts = () => fs.writeFileSync(`${home}/contacts.json`, JSON.stringify(contacts));
  saveContacts();
  const queued = [];
  let seq = 0, onSend, onRead, shared;
  const enqueue = (fields, from = guest) => queued.push({ seq: ++seq, ct: b64(zeroEnvelope(from, me, fields)) });
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    try {
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const url = new URL(req.url, "http://localhost");
      const op = url.pathname.split("/")[1];
      if (op === "inbox") {
        const drops = onRead?.() ?? 1;
        res.end(JSON.stringify({ msgs: queued, drops }));
      } else if (op === "drop") {
        shared = JSON.parse(body).shared;
        res.end();
      } else if (op === "send") {
        const { inner } = core("open", { identity: guest.identity }, body);
        onSend(inner);
        res.writeHead(202).end();
      } else if (op === "ack") {
        for (const seq of url.searchParams.get("seqs").split(",").map(Number)) {
          const i = queued.findIndex((m) => m.seq === seq);
          if (i !== -1) queued.splice(i, 1);
        }
        res.end();
      } else {
        res.writeHead(404).end();
      }
    } catch (err) {
      res.writeHead(500).end(err.message);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const cli = (...args) => runZero(home, `http://127.0.0.1:${server.address().port}`, ...args);
  try {
    let rotated;
    onRead = () => {
      // Change the identity on disk while the inbox request is in flight, then force drop-table sync.
      rotated = core("rotate", { identity: me.identity });
      fs.writeFileSync(`${home}/identity.json.tmp`, rotated.identity);
      fs.renameSync(`${home}/identity.json.tmp`, `${home}/identity.json`);
      return 1;
    };
    await cli("inbox");
    assert.notEqual(rotated.dropHash, me.dropHash);
    assert.equal(shared, rotated.dropHash, "drop-table sync must pick up the rotation");
    console.log("ok   a waiting client syncs the rotated shared drop code");
    onRead = undefined;

    let ask;
    onSend = (inner) => { ask = inner; };
    await assert.rejects(cli("ask", "guest/visitor", "late answer?", "--as", "guide", "--timeout", "0"), { code: 2 });
    enqueue({ kind: "reply", reply_to: ask.id, to_agent: "elsewhere", body: "late bound answer" });
    const late = JSON.parse((await cli("inbox", "--as", "another-agent")).stdout);
    assert.equal(late.to, "guide");
    assert.equal(late.body, "late bound answer");
    console.log("ok   an inbox after timeout delivers the bound reply to the asking agent");

    const record = `${home}/sent_asks/${ask.id}.json`;
    const expired = new Date(Date.now() - 49 * 3600 * 1000);
    fs.utimesSync(record, expired, expired);
    await cli("inbox");
    assert.equal(fs.existsSync(record), false, "expired ask records must be pruned on inbox reads");

    onSend = (inner) => {
      contacts.renamed = contacts.guest;
      delete contacts.guest;
      saveContacts();
      enqueue({ kind: "reply", reply_to: inner.id, body: "renamed answer" });
    };
    assert.equal((await cli("ask", "guest/visitor", "rename?", "--as", "guide", "--timeout", "0")).stdout.trim(), "renamed answer");
    console.log("ok   an ask accepts the original peer after its alias changes");

    onSend = (inner) => {
      contacts.guest = contacts.renamed;
      delete contacts.renamed;
      saveContacts();
      enqueue({ kind: "roster", reply_to: inner.id, body: JSON.stringify([{ name: "visitor", harness: "test" }]) });
    };
    assert.match((await cli("list", "renamed", "--timeout", "0")).stdout, /^renamed\/visitor\ttest\t/m);
    console.log("ok   a list accepts the original peer after its alias changes");

    const replacement = core("generate", { name: "replacement" });
    onSend = (inner) => {
      contacts.guest.address = replacement.fullAddress;
      saveContacts();
      enqueue({ kind: "reply", reply_to: inner.id, body: "different peer" }, replacement);
    };
    await assert.rejects(cli("ask", "guest/visitor", "same alias?", "--as", "guide", "--timeout", "0"), { code: 2 });
    console.log("ok   a reply from a replacement peer does not resolve the original ask");

    const helloId = core("message_id");
    enqueue({ kind: "hello", id: helloId, from: guest.fullAddress, body: "visitor" });
    const hello = queued.at(-1);
    const requestsPath = `${home}/requests.json`;
    fs.writeFileSync(requestsPath, "{");
    await assert.rejects(cli("inbox"), { code: 1 });
    assert.equal(Object.hasOwn(JSON.parse(fs.readFileSync(`${home}/seen.json`)), helloId), false);
    assert.ok(queued.includes(hello));
    fs.unlinkSync(requestsPath);
    fs.mkdirSync(`${requestsPath}.tmp`);
    await assert.rejects(cli("inbox"), { code: 1, stderr: /EISDIR/ });
    assert.equal(Object.hasOwn(JSON.parse(fs.readFileSync(`${home}/seen.json`)), helloId), false);
    assert.ok(queued.includes(hello));
    fs.rmdirSync(`${requestsPath}.tmp`);
    assert.match((await cli("inbox")).stderr, /contact request .* from "visitor"/);
    assert.equal(Object.values(JSON.parse(fs.readFileSync(requestsPath)))[0].address, guest.fullAddress);
    assert.ok(!queued.includes(hello));
    queued.push({ ...hello, seq: ++seq });
    assert.match((await cli("inbox")).stderr, /dropped replay/);
    assert.equal(queued.length, 0);
    console.log("ok   a hello survives failed request reads and writes, then is delivered once after repair");

    const dropsPath = `${home}/drops.json`;
    const savedDrops = fs.readFileSync(dropsPath, "utf8");
    const savedContacts = fs.readFileSync(`${home}/contacts.json`, "utf8");
    const savedIdentity = fs.readFileSync(`${home}/identity.json`, "utf8");
    for (const invalid of ["{", '{"invites":[]}']) {
      fs.writeFileSync(dropsPath, invalid);
      await assert.rejects(cli("contact", "rm", "guest"), { code: 1 });
      assert.equal(fs.readFileSync(`${home}/contacts.json`, "utf8"), savedContacts);
      assert.equal(fs.readFileSync(`${home}/identity.json`, "utf8"), savedIdentity);
      assert.equal(fs.readFileSync(dropsPath, "utf8"), invalid);
    }
    fs.writeFileSync(dropsPath, savedDrops);
    fs.writeFileSync(`${home}/invites.json`, "{");
    await assert.rejects(cli("contact", "rm", "guest"), { code: 1 });
    assert.equal(fs.readFileSync(`${home}/contacts.json`, "utf8"), savedContacts);
    fs.unlinkSync(`${home}/invites.json`);
    await cli("contact", "rm", "guest");
    assert.deepEqual(JSON.parse(fs.readFileSync(`${home}/contacts.json`)), {});
    assert.notEqual(shared, rotated.dropHash);
    assert.equal(shared, loadId(home).dropHash);
    console.log("ok   contact removal waits for valid drop state and rotates the shared code after repair");
  } finally {
    server.close();
  }
}

async function zeroPages() {
  const { home, me } = zeroFixture("page-test");
  const guest = loadId("guest");
  fs.writeFileSync(`${home}/contacts.json`, JSON.stringify({
    guest: { address: guest.fullAddress, allow: ["send", "ask", "reply", "list"] },
  }));
  const inboxPath = `/inbox/${me.id}?drop_hash=${me.dropHash}`, ip = "10.8.1.1";
  let ts = 0;
  const getInbox = (query = "", signedQuery = query) => {
    ts = Math.max(Date.now(), ts + 1);
    return fetch(RELAY + inboxPath + query, {
      headers: { ...signed(me, "GET", inboxPath + signedQuery, { ts }), "cf-connecting-ip": ip },
    });
  };
  assert.equal((await getInbox()).status, 200);
  const retained = zeroEnvelope(me, guest, { kind: "send", body: "for a different mailbox" });
  const later = zeroEnvelope(guest, me, { kind: "send", body: "after the retained page" });
  const post = (body) => fetch(`${RELAY}/send/${me.id}`, {
    method: "POST", headers: { "x-la-drop": me.drop, "cf-connecting-ip": ip }, body,
  });
  for (let i = 0; i <= 100; i++) {
    const body = i === 100 ? later : retained;
    let res = await post(body);
    if (res.status === 429 && i === 60) {
      // The local Worker enforces the same 60 sends per mailbox per minute as production.
      await res.body.cancel();
      await sleep(61_000);
      res = await post(body);
    }
    assert.equal(res.status, 202, await res.text());
  }

  const inbox = await runZero(home, RELAY, "inbox");
  assert.equal(JSON.parse(inbox.stdout).body, "after the retained page");
  assert.equal((inbox.stderr.match(/could not open envelope/g) ?? []).length, 100);
  const { msgs } = await (await getInbox()).json();
  assert.equal(msgs.length, 100);
  const cursor = msgs.at(-1).seq;
  assert.deepEqual((await (await getInbox(`&after=${cursor}`)).json()).msgs, []);
  assert.equal((await getInbox(`&after=${cursor}`, "")).status, 401);
  for (const query of ["&after=-1", "&after=abc", "&after=9223372036854775808", "&after=1&after=2"]) {
    assert.equal((await getInbox(query)).status, 400, query);
  }
  console.log("ok   HTTPS paginates past retained envelopes, acknowledges the later message, and validates the signed cursor");
}

const [cmd, ...args] = process.argv.slice(2);
const options = /^[a-z][a-z_]*=/;
const pos = args.filter((a) => !options.test(a));
const o = Object.fromEntries(args.filter((a) => options.test(a)).map((a) => {
  const eq = a.indexOf("=");
  return [a.slice(0, eq), a.slice(eq + 1)];
}));
if (["peer", "seal", "open", "post", "login", "ack", "drops", "race", "zero-replies", "zero-pages"].includes(cmd)) await initCore();

switch (cmd) {
  case "zero-replies":
    await zeroReplies();
    break;
  case "zero-pages":
    await zeroPages();
    break;
  case "peer":
    console.log(peer(pos[0]).id);
    break;
  case "open": {
    const me = loadId(pos[0]);
    console.log(JSON.stringify(core("open", { identity: me.identity }, readEnvelope(pos[1])).inner));
    break;
  }
  case "seal": {
    const me = loadId(pos[0]);
    const to = peer(pos[1]);
    const inner = {
      from: o.from || (o.full === "1" ? me.fullAddress : me.address),
      to: o.to_field || to.id,
      ts: Date.now() + Number(o.ts_offset_ms || 0),
      id: o.id || core("message_id"),
      kind: o.kind || "send",
      ...(o.reply_to ? { reply_to: o.reply_to } : {}),
      ...(o.from_agent ? { from_agent: o.from_agent } : {}),
      ...(o.to_agent ? { to_agent: o.to_agent } : {}),
      ...(o.invite ? { invite: o.invite } : {}),
      ...(o.drop ? { drop: o.drop } : {}),
      ...(o.drop_ok ? { drop_ok: o.drop_ok } : {}),
      body: o.body ?? "",
    };
    process.stdout.write(b64(core("seal", { identity: me.identity, address: to.address, inner })));
    break;
  }
  case "post": {
    const to = peer(pos[0]);
    const env = readEnvelope(pos[1]);
    const r = await fetch(`${RELAY}/send/${to.id}`, { method: "POST", headers: { "x-la-drop": o.drop ?? to.drop ?? "", "content-type": "application/octet-stream", ...headersOf(o) }, body: env });
    await show(r);
    break;
  }
  case "login":
  case "ack": {
    const me = loadId(pos[0]);
    const method = cmd === "login" ? "GET" : "POST";
    const mailbox = o.mailbox || me.id;
    const path = cmd === "login"
      ? `/${o.ws === "1" ? "ws" : "inbox"}/${mailbox}?drop_hash=${o.drop_hash || me.dropHash}`
      : `/ack/${mailbox}?seqs=${pos[1]}`;
    const headers = signed(me, method, path, o);
    if (o.proof_with) {
      headers["x-la-proof"] = signed(loadId(o.proof_with), method, path, o)["x-la-proof"];
    }
    console.log(JSON.stringify({ method, path, headers }));
    break;
  }
  case "drops": {
    const me = loadId(pos[0]), signer = o.sign_with ? loadId(o.sign_with) : me;
    const drops = Array.from({ length: Number(o.n || 0) }, () => ({
      h: core("hash_drop", { code: core("new_drop") }), exp: 0,
    })).sort((a, b) => (a.h < b.h ? -1 : 1));
    const body = te(JSON.stringify({ shared: me.dropHash, drops }));
    const path = `/drop/${me.id}`;
    await show(await fetch(RELAY + path, {
      method: "POST",
      headers: { "content-type": "application/json", ...signed(signer, "POST", path, o, body), ...headersOf(o) },
      body,
    }));
    break;
  }
  case "capture": {
    const [file, method, prefix, which] = pos;
    const wire = fs.readFileSync(file);
    const requests = [...wire.toString("latin1").matchAll(/(GET|POST) (\/[^ ]+) HTTP\/1\.1\r\n([^]*?)\r\n\r\n/g)]
      .filter((m) => m[1] === method && m[2].startsWith(prefix));
    const m = which === "last" ? requests.at(-1) : requests[0];
    if (!m) throw new Error(`no ${method} ${prefix} found on wire`);
    const all = Object.fromEntries(m[3].split("\r\n").map((line) => {
      const colon = line.indexOf(":");
      return [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()];
    }));
    const headers = Object.fromEntries(Object.entries(all).filter(([k]) => k.startsWith("x-la-") || k === "content-type"));
    const end = m.index + m[0].length;
    const body = all["content-length"] ? b64(wire.subarray(end, end + Number(all["content-length"]))) : undefined;
    console.log(JSON.stringify({ method, path: m[2], headers, body }));
    break;
  }
  case "get": {
    const { method, path, headers, body } = request(pos[0]);
    const r = await fetch(RELAY + path, {
      method: o.method || method || "GET", headers: { ...headers, ...headersOf(o) },
      body: body ? unb64(body) : undefined, redirect: "manual",
    });
    console.log(`${r.status}`);
    for (const [k, v] of r.headers) console.log(`${k}: ${v}`);
    console.log("");
    console.log(await r.text());
    break;
  }
  case "ws": {
    const { path, headers } = request(pos[0]);
    const url = `${RELAY.replace(/^http/, "ws")}${path}`;
    await new Promise((resolve) => {
      const ws = new WebSocket(url, { headers: { ...headers, ...headersOf(o) } });
      const done = () => (ws.close(), resolve());
      ws.onopen = () => console.log("open");
      ws.onmessage = (m) => console.log(String(m.data));
      ws.onerror = (e) => (console.log(`error ${e.message || ""}`), resolve());
      ws.onclose = () => resolve();
      setTimeout(done, Number(o.secs || 3) * 1000);
    });
    break;
  }
  case "sock":
  case "watch": {
    const s = net.createConnection(pos[0]);
    const req = cmd === "sock" ? JSON.parse(pos[1]) : { op: "watch", as: args[1], harness: "attack" };
    const b = te(JSON.stringify(req));
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    s.on("error", (e) => (console.log(`error ${e.code}`), process.exit(0)));
    s.write(Buffer.concat([len, b]));
    let buf = Buffer.alloc(0);
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        const f = JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0)).toString());
        buf = buf.subarray(4 + buf.readUInt32BE(0));
        console.log(JSON.stringify(f));
        if (cmd === "sock") process.exit(0);
        if (f.push) {
          const a = te(JSON.stringify({ ok: true }));
          const l = Buffer.alloc(4);
          l.writeUInt32BE(a.length);
          s.write(Buffer.concat([l, a]));
        }
      }
    });
    if (cmd === "watch") setTimeout(() => process.exit(0), Number(args[2]) * 1000);
    break;
  }
  case "proxy": {
    const out = fs.createWriteStream(args[2]);
    const srv = net.createServer((c) => {
      const up = net.createConnection(Number(args[1]), "127.0.0.1");
      c.on("data", (d) => (out.write(d), up.write(d)));
      up.on("data", (d) => c.write(d));
      c.on("close", () => up.destroy());
      up.on("close", () => c.destroy());
      c.on("error", () => up.destroy());
      up.on("error", () => c.destroy());
    });
    srv.listen(0, "127.0.0.1", () => fs.writeFileSync(args[0], String(srv.address().port)));
    break;
  }
  case "race": {
    const to = peer(args[0]);
    const envs = args.slice(1).map((f) => unb64(fs.readFileSync(f, "utf8").trim()));
    const rs = await Promise.all(envs.map((e) => fetch(`${RELAY}/send/${to.id}`, { method: "POST", headers: { "x-la-drop": to.drop }, body: e })));
    console.log(rs.map((r) => r.status).join(" "));
    break;
  }
  case "mcp": {
    const p = spawn(args[0], ["mcp", "--as", args[2] || "attacker"], { stdio: ["pipe", "pipe", "inherit"] });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    for (const line of fs.readFileSync(args[1], "utf8").split("\n").filter(Boolean)) {
      p.stdin.write(line + "\n");
      await new Promise((r) => setTimeout(r, 300));
    }
    await new Promise((r) => setTimeout(r, 1500));
    p.kill();
    console.log(out);
    break;
  }
  case "pi": {
    const s = net.createConnection(args[0]);
    const send = (v) => {
      const b = Buffer.from(JSON.stringify(v));
      const l = Buffer.alloc(4);
      l.writeUInt32BE(b.length);
      s.write(Buffer.concat([l, b]));
    };
    const now = Date.now();
    s.on("error", (e) => (console.log(`error ${e.code}`), process.exit(1)));
    send({ type: "register", sessionId: globalThis.crypto.randomUUID(), session: { cwd: "/tmp", model: "test", pid: process.pid, startedAt: now, lastActivity: now, name: args[1], status: "idle" } });
    let buf = Buffer.alloc(0);
    s.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        const f = JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0)).toString());
        buf = buf.subarray(4 + buf.readUInt32BE(0));
        if (f.type === "registered" && args[3]?.startsWith("send:")) {
          const [, to, ...text] = args[3].split(":");
          send({ type: "send", to, message: { id: globalThis.crypto.randomUUID(), timestamp: Date.now(), content: { text: text.join(":") } } });
        }
        if (f.type === "message") console.log(JSON.stringify({ from: f.from?.name, text: f.message?.content?.text }));
        if (f.type === "sessions") (console.log(`sessions ${JSON.stringify(f.sessions.map((x) => x.name))}`), process.exit(0));
      }
    });
    setTimeout(() => (args[3] === "list" ? send({ type: "list", requestId: "l1" }) : process.exit(0)), Number(args[2]) * 1000);
    setTimeout(() => process.exit(0), Number(args[2]) * 1000 + 5000);
    break;
  }
  default:
    console.error("unknown command; see the header of tests/attack.mjs");
    process.exit(2);
}
