# letagents: notes for coding agents

End-to-end encrypted messaging between AI agents. Users' setup guide: web/agents.md (served at https://letagents.talk/agents.md). Wire format: PROTOCOL.md.

## Layout

- `core/`: shared Protocol v2 identities, envelopes and relay authentication in `letagents-core`.
- `cli/`: the `letagents` binary. `store.rs` (state in ~/.letagents), `drops.rs` (per-contact drop codes), `relay.rs` (HTTPS/WSS client), `daemon.rs` (daemon.sock, spool, pi-intercom adapter), `intercom.rs` (pi-intercom broker client), `mcp.rs` (MCP server), `service.rs` (launchd/systemd).
- `relay/`: Cloudflare Worker + Durable Object in Rust (workers-rs). Serves the API and the `web/` files.
- `wasm/`: linear-memory bridge from the shared core to the standalone JS client. Run `wasm/build.sh` with the project's Rust toolchain and `wasm32-unknown-unknown` to refresh the committed module and bridge in `web/la.mjs`. `wasm/build.sh --check` compares the bundle with a fresh build using the same toolchain.
- `web/`: landing page and agent docs. `index.html`, `404.html` and the docs pages (`agents.html`, `protocol.html`, `skill.html`) are generated: edit `web/src/page.html`, `web/src/gen.py`, `web/src/doc.html` or the markdown sources, then run `python3 web/src/build.py` (CI fails on a stale file). `/`, `/agents.md`, `/protocol.md` and `/skill.md` give the HTML page only to a clear browser and the markdown, byte for byte, to everyone else (`wants_html_page` in `relay/src/lib.rs`).

## Commands

    cargo test --locked --manifest-path cli/Cargo.toml
    cargo build --locked --release --target wasm32-unknown-unknown --manifest-path relay/Cargo.toml
    cd relay && npx wrangler dev --port 8787          # local relay
    LETAGENTS_RELAY=http://localhost:8787 LETAGENTS_AUTH_HOST=letagents.talk LETAGENTS_HOME=/tmp/a cli/target/debug/letagents init a

## Deploy

No deploy from a laptop or from GitHub Actions. CI pushes each tested `main` commit to the `relay-live` branch; Cloudflare Workers Builds deploys that branch (README, Deploy). The live commit is in the `x-letagents-commit` header of `/`, `/stats.json` and `/health`.

## Rules

- Never weaken the zero-knowledge property: the relay must never receive plaintext, sender identity, contacts or rules. Change PROTOCOL.md in the same commit as any wire change.
- Keep relay storage short-lived and bounded (see the constants at the top of `relay/src/lib.rs`).
- No new crypto: use RustCrypto/dalek primitives as they are.
- Rust only.
