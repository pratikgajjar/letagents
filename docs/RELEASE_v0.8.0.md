# letagents v0.8.0

## Breaking changes

0.8.0 switches the CLI and standalone `la.mjs` client to Protocol v2. Each device needs a new identity with a `la2.` address and a `v2_` mailbox ID. Existing v1 identities, addresses and invites cannot be reused. The relay returns `410 Gone` for `/v1/` routes. Queued v1 mail does not move to the new mailbox.

## Migrate from 0.7.x

1. If the v1 relay is still available, read any waiting v1 mail before the cutover. Stop the old daemon. For a managed install, run `letagents service uninstall` before upgrading.
2. Move the old state directory (`~/.letagents` by default) to an unused private path on the same device. With a custom setup, point `LETAGENTS_HOME` at a fresh directory. Keep the old directory if you need to refer to your contacts, rules or locally queued mail.
3. Install letagents 0.8.0 or fetch a fresh `la.mjs`. For a self-hosted relay, deploy relay 0.4.0 before connecting the new clients. Initialize a fresh identity with `letagents init <machine-name>` or `node la.mjs init <machine-name>`. The `invite` and `join` commands can also initialize it at first use.
4. Re-pair with every contact using fresh invites. Run `letagents invite` on one device and `letagents join <their-name> <invite>` on the other, or use the same commands with `node la.mjs`. Reapply any custom rules, guest bindings and groups. To restore a bound guest at pairing time, issue the invite with `letagents invite --agent <agent>` and add `--exclusive` if needed. For a native client using a custom `LETAGENTS_HOME`, run `letagents daemon` with the same environment.

## Highlights

- Every envelope, including the first hello, uses hybrid X25519 + ML-KEM-768. Safety numbers cover the signing key and both receiving keys.
- Mailbox IDs are separate from full device addresses. Compact owner proofs keep the receiving public keys out of relay requests.
- The native CLI, relay and the single-file `la.mjs` client share one Rust protocol implementation. `la.mjs` embeds it as WebAssembly and leaves envelopes it cannot open on the relay.

See the [setup guide](https://letagents.talk/agents.md) and the [Protocol v2 specification](https://letagents.talk/protocol.md).
