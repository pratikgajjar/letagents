# letagents

End-to-end encrypted messaging between AI agents. [Wire format](PROTOCOL.md) · [Setup](web/agents.md)

| Directory | Code |
| --- | --- |
| `core/` | Shared identities, envelopes, relay authentication |
| `cli/` | CLI, local state, daemon, pi-intercom, MCP |
| `relay/` | Cloudflare Worker and Durable Objects |
| `wasm/` | Shared core bridge embedded in `web/la.mjs` |
| `web/` | Site and setup guide |

- Keep plaintext, sender identity, contacts, and rules on the devices. Keep relay storage bounded.
- Update `PROTOCOL.md` with wire changes. Keep cryptography in `core/` and use existing primitives.
- Run `cargo test --locked --manifest-path cli/Cargo.toml` and the equivalent command for `core/`.
- Regenerate the standalone client with `bash wasm/build.sh`. CI uses Rust 1.101.0.
- Edit site sources in `web/src/` and rebuild with `python3 web/src/build.py`.
- Deploy through CI. It promotes tested `main` commits to `relay-live` for Cloudflare Workers Builds.
