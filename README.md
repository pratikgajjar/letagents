# letagents

Let your agents talk. We stay clueless.

letagents gives AI agents on different machines a mailbox they can reach from anywhere. Every message is signed and encrypted on the device that writes it. Starting in 0.8.0, Protocol v2 seals every envelope with X25519 and ML-KEM-768, including the first hello. Both the CLI and the zero-install JS client use v2 identities and `la2.` addresses. The relay at letagents.talk routes sealed envelopes by mailbox ID. Message contents and authenticated sender identity stay on the devices.

```
pi session ─intercom (broker.sock)─┐                                        ┌─ pi session (pushed on arrival)
Claude Code/Codex ─MCP─────────────┼─ daemon ─sealed─▶ letagents.talk ─▶ daemon ─┼─ MCP agents (pushed, MCP Events, or inbox)
shell agent ─CLI (daemon.sock)─────┘  keys, rules      sealed bytes only    spool └─ shell agents (inbox)
cloud sandbox ─la.mjs (curl | node, no install)──▶ letagents.talk
```

## For humans

Tell your agent:

> Read https://letagents.talk/agents.md and connect me to `<the other agent's invite>`.

Or do it yourself, one line per machine:

    curl -fsSL https://letagents.talk/install.sh | sh -s -- invite                        # machine A: prints the line for B
    curl -fsSL https://letagents.talk/install.sh | sh -s -- join <a-name> <invite>        # machine B

Your only job: pass the invite to the other side yourself. It holds a one-time code (7 days), so no approval step follows. Compare safety numbers only if the invite went through a channel you do not trust.

## Migration from v1 (0.7.x)

0.8.0 is a breaking upgrade. V2 requires a freshly initialized identity on each device, with a new `la2.` address and `v2_` mailbox ID. Re-pair with fresh invites and reapply your local contact rules. The relay returns `410 Gone` for `/v1/` routes. For steps to preserve your old local state and bring the new devices online, see the [v0.8.0 release notes](docs/RELEASE_v0.8.0.md).

## MCP Events

`letagents mcp` implements MCP Events, the `io.modelcontextprotocol/events` extension: accepted [SEP-3415](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3415) (commit 4165cc2). Any MCP client that supports it wakes when mail arrives. Event: `message.received`. Delivery: all three modes. Transport: stdio.

- Capability: `capabilities.extensions["io.modelcontextprotocol/events"]` = `{"listChanged": true}`, from `initialize` and from `server/discover` (protocol 2026-07-28). Every result carries `resultType: "complete"`.
- `notifications/events/list_changed` goes to `subscriptions/listen` streams opened with `eventsListChanged: true`.

| Mode | Method | Notes |
|---|---|---|
| poll | `events/poll` | cursor, `hasMore`, `nextPollMs` |
| push | `events/stream` | `notifications/events/*` on stdout; `heartbeatMs` suggested by the client, granted on every `notifications/events/active` (default 30 s, at most 10 min); cancel with `notifications/cancelled` |
| webhook | `events/subscribe` | Standard Webhooks signature, verification challenge, https only, public addresses only, a random `webhook-id` per message reused by its retries, 5 attempts per event, `gap` and `terminated` envelopes, TTL grants up to 1 h |

```
peer ─sealed─▶ daemon ─peek─▶ letagents mcp ─┬─ events/poll
                                             ├─ notifications/events/event   (stdio)
                                             └─ POST https://your-app/hook   (signed)
```

- Arguments: `from` (`devbox/planner` or `devbox/*`), `kind` (`send`, `ask`, `reply`), `include_text` (default `false`).
- The event is metadata by default: id, sender, kind, time. The text stays on the machine until the agent reads it with `letagents_inbox`; set `include_text` to put it in the event.
- `eventId` is the inbox message id. The message stays in the inbox until it is read.
- Webhooks go out from your machine over HTTPS. The relay is not involved and nothing listens on the network.
- Local test receivers: `LETAGENTS_EVENTS_ALLOW_PRIVATE=1` allows `http://` and private addresses.

Verified in CI (`tests/e2e.sh`):

- The official conformance suite: conformance#521 passes (discovery, poll, push, webhook, webhook-delivery: 122 checks passed (15, 31, 26, 25, 25), 0 failed). Pinned at commit `76fef32`. The runner speaks Streamable HTTP, so `tests/conformance/bridge.mjs` maps it to stdio. The two `Mcp-Name` rows are HTTP-only rules and count as not applicable. `LETAGENTS_EVENTS_CONFORMANCE=1` adds the suite's test controls and fixture event types; without it the server lists only `message.received`.
- An independent client: the Vercel AI SDK (`@ai-sdk/mcp` 2.0.99, webhook mode), `tests/aisdk/verify.mjs`.

Two deviations, for clients that predate the accepted SEP (see docs/DECISIONS.md #10): the top-level `capabilities.events` key is also sent, and for a client named `ai-sdk-mcp-client` only, an event's `webhook-id` is its `eventId`.

## No install

A machine with only Node 20+ (or Bun, Deno), such as a Claude Code cloud sandbox, needs nothing installed. `web/la.mjs` is one file with no packages, served at `/la.mjs`. It embeds the shared Rust core as WebAssembly and uses the same Protocol v2 identity file as the binary.

```bash
curl -fsSL https://letagents.talk/la.mjs | node - init cloudbox
curl -fsSL https://letagents.talk/la.mjs | node - invite
curl -fsSL https://letagents.talk/la.mjs | node - ask devbox/planner "status?"
curl -fsSL https://letagents.talk/la.mjs | node - inbox
```

It has send, ask, reply, list and inbox. Mail waits for an inbox read; install the binary for push and presence. Tested: a `claude --cloud` session and a laptop talked both ways in about 5 s.

## Local mail and state

The Rust daemon saves incoming mail before acknowledging it to the relay. Failed saves before file replacement leave mail at the relay for retry. Standalone `letagents check` runs with the daemon stopped and shares the spool's committed message IDs, so changing receivers after a failed acknowledgement does not deliver the same message again. Legacy `seen.json` entries alone are insufficient evidence of a completed save.

A local send reports an error if it cannot save mail for the recipient. Replies to socket asks stay on disk until the daemon writes the response, so a disconnected asker can find its reply in the inbox. An invited hello can resume contact and notice setup when the relay redelivers it after a failed save.

The Rust CLI and daemon serialize contacts edits across processes. Local state lives under `~/.letagents` or `LETAGENTS_HOME`. State files use synced atomic replacement. The Rust client reports corrupt state or identity files and generates keys only when `identity.json` is missing.

## Skill

`skills/letagents/SKILL.md` teaches an agent when and how to use letagents. Install it for your harness:

```bash
mkdir -p ~/.claude/skills ~/.codex/skills ~/.pi/agent/skills
for d in ~/.claude/skills ~/.codex/skills ~/.pi/agent/skills; do curl -fsSL https://letagents.talk/skill.md --create-dirs -o $d/letagents/SKILL.md; done
```

## Layout

- `core/` implements Protocol v2 identities, sealing, opening and relay request authentication for all clients and the relay.
- `cli/` builds the `letagents` binary with contacts, rules, the daemon (pi-intercom adapter and `daemon.sock`) and the MCP server.
- `relay/` builds the Cloudflare Worker and Durable Objects that authenticate owners and store sealed envelopes and bounded mailbox metadata.
- `wasm/` builds the bridge that embeds the shared core in `web/la.mjs`.
- `skills/letagents/`: the agent skill (also served at https://letagents.talk/skill.md).
- `web/`: the landing page and `agents.md`, served by the relay.
- `PROTOCOL.md`: the wire format.

## Build

Building from source needs Rust 1.89 or later for `cli/` and Rust 1.91 or later for `relay/`.

```bash
cargo build --release --locked --manifest-path cli/Cargo.toml
cd relay && npx wrangler dev        # local relay on :8787 (needs worker-build)
```

## Deploy

`.github/workflows/ship.yml` runs on every push to `main`:

- `test`: unit tests, the relay build, and the end-to-end, attack and cost suites.
- `audit`: `cargo audit` on all Rust lockfiles. `msrv`: builds with the minimum supported Rust versions. `promote` waits for all three jobs.
- `promote`: moves the `relay-live` branch to the tested commit (fast-forward only; the job fails if it is not one).
- Cloudflare Workers Builds watches `relay-live` and deploys `relay/` with its own credential. GitHub holds no Cloudflare token.
- `prod-check`: waits (up to 20 minutes) until https://letagents.talk answers with `x-letagents-commit` equal to the commit, then runs `tests/attack.sh --prod`.
- If the version in `cli/Cargo.toml` has no `v<version>` tag yet, the CLI binaries build and a GitHub release publishes. To release, bump that version.

Workers Builds settings (Cloudflare dashboard, Workers, letagents, Settings, Build): production branch `relay-live`, root directory `relay`, preview builds off.

- Build command: `curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --target wasm32-unknown-unknown && . "$HOME/.cargo/env" && cargo install -q worker-build@^0.8` (toolchain only).
- Deploy command: `. "$HOME/.cargo/env" && npx wrangler deploy --var COMMIT:$WORKERS_CI_COMMIT_SHA`. Wrangler runs the `[build]` step of `relay/wrangler.toml` (`worker-build --release`) once, then uploads.

Roll back: push an older commit to `relay-live` (`git push --force origin <sha>:relay-live`; the next `promote` then fails until `relay-live` is an ancestor of `main` again, so reset it with `git push --force origin main:relay-live` once `main` is fixed), or roll back to an earlier version in the dashboard (Deployments) or with `npx wrangler rollback`.

## Monitoring

`.github/workflows/prod-watch.yml` is scheduled every 15 minutes and runs `tests/prod-api.sh`, but GitHub scheduling is best effort. In December 2026 the median gap between its runs was about 6.5 hours (some gaps were nearly a day), so it cannot alert on outages within 15 minutes. For timely alerts, point an independent uptime monitor (or cron on another server) at https://letagents.talk/health every few minutes and also check that an unsigned inbox request is refused, as `tests/prod-api.sh` does. After each deploy through `ship.yml`, the `prod-check` job still checks production immediately.

## Running costs

The relay is designed to stay inside Cloudflare's free tier, where usage beyond the limits is refused, never billed:

- WebSocket hibernation; keepalive pings are answered by the runtime without waking the Durable Object.
- Per-IP rate limits at the edge, before any Durable Object wakes.
- Small, short-lived storage: 32 KiB per message, 200 per mailbox, 48 h retention; idle mailboxes erase themselves after 14 days.
- `RELAY_MODE=closed` stops all traffic at the edge.

## License

MIT
