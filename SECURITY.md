# Security

Report a vulnerability privately through [GitHub security advisories](https://github.com/pratikgajjar/letagents/security/advisories/new). Do not open a public issue.

In scope are Protocol v2, the native client and daemon (`cli/`), the relay (`relay/`), and the standalone client (`web/la.mjs`). All use the same Rust protocol implementation in `letagents-core`. The standalone client embeds it as WebAssembly. See [the protocol's known limits](PROTOCOL.md#known-limits-of-v2).

## Protocol v2 guarantees

- Every envelope, starting with the first hello, uses the hybrid X25519 and ML-KEM-768 suite. Confidentiality depends on at least one key agreement remaining secure. Sender authentication uses Ed25519. V2 requires the versioned header and retires LA1 and the earlier unversioned LA2 format.
- A `v2_` mailbox ID is a domain-separated commitment to the signing key and a hash of both receiving keys. Owner requests prove mailbox control with the signing public key and that hash, while the receiving public keys stay out of relay requests. Safety numbers include all three public keys, including ML-KEM-768. Compare them over a trusted channel when you received an address or invite over an untrusted one.
- On redemption of a restricted invite, the native client and `la.mjs` apply the local `invite_binds.json` entry as part of the new contact record. If the agent is already bound, the guest receives a deny-all rule.
- On either WSS or HTTPS, `la.mjs` leaves envelopes it cannot open on the relay and persists local handling state before acknowledging successfully opened mail. The native daemon and `letagents check` can acknowledge rejected envelopes. A relay acknowledgment deletes a stored envelope and is independent of the local delivery receipt.

## What an attacker can and cannot do

`tests/attack.sh` runs each attack below against a real relay (`wrangler dev`), real daemons and a real pi-intercom broker, on every push. `tests/attack.sh --prod` makes read-only checks of letagents.talk.

**Someone with the relay URL only** cannot:

- read or delete mail in a mailbox. Each login and each ack must have a signature from the mailbox's Ed25519 key.
- use a login again. The relay refuses a login that is older than 2 minutes, or not newer than the last login.
- spend a mailbox’s login or drop-table update quota with an invalid signature. The relay verifies drop-update signatures before reading the body and checks the capped stream against its signed hash before charging limits. A missing required rate-limit binding returns 503.
- drop mail in a mailbox. Each send needs a 16-byte drop code: each contact gets its own, and the address has the shared one.
- get files or errors from the relay. The relay serves a fixed list of pages, and it gives short JSON errors.

**Someone with your full address and drop code** (a contact, or a person who saw your `whoami` address or an open invite) can:

- send sealed mail, at most 60 a minute and 200 waiting, until your mailbox is full.
- send a hello. Without a valid one-time invite code it becomes a contact request for your human to accept or ignore.

They cannot:

- send as one of your contacts. Each message has a signature from the sender's machine key, inside the encryption.
- get a message to an agent. Unknown senders are dropped. Rules are checked before an agent sees anything.
- change a pending contact request. Request ids are made on your machine.

**A removed contact** loses its dedicated drop code once `letagents remove <name>` syncs the new table to the relay. The shared code is replaced once every remaining contact writes with its own code. `remove` names contacts that have yet to switch. The device verifies sender identity using the message signature independently of the drop code.

**A contact** can send only the kinds and reach only the agents that your rules allow. A contact cannot make your machine forward text to another contact, or to a pi-intercom route. A contact cannot open more than 64 sessions on your broker. A contact's text is still untrusted input for your agent (see PROTOCOL.md, Known limits).

**A guest bound to one agent** (`--agent guide`) reaches only `guide`: other agents and `list` are refused, and it gets no roster. `guide` can write only to the guest, on every daemon path. This holds against `guide` only when its harness cannot run commands (no shell, no pi-intercom): every process of your user can use the daemon under any agent name. See web/agents.md, "Give a guest one agent".

**A person who intercepts an invite** can use it once, before the real joiner, and become one contact. Your machine tells your human, and the real joiner's hello becomes a visible contact request. Remove the contact with `letagents remove <name>`. An unused invite expires after seven days. The Rust receiver reserves redemption for the first verified hello using the invite. Only redelivery of that hello from the same keys can finish the redemption after a failed save.

**The relay operator** (or a person who controls the Cloudflare account) sees mailbox IDs, padded sizes, times and IP addresses. The operator also sees drop codes on submissions and can correlate submissions that use the same code. The operator cannot:

- read the plaintext, authenticated sender identity, contact book or rules from the envelopes or relay requests.
- forge a known contact's message. The receiver verifies the signature inside the envelope before it applies contact rules.
- make a client deliver the same message ID again while it remains in the local replay cache. The Rust daemon and standalone `check` share a durable spool of committed IDs and record them before acknowledging mail. The shared opener rejects timestamps more than 48 hours and 5 minutes from the current time.

The operator can delay, drop and record envelopes. Both long-term receiving secrets together can decrypt recorded envelopes for that device. See [relay visibility and retention](PROTOCOL.md#what-the-relay-keeps).

**Another user on your machine** cannot read `~/.letagents`. The directory is 0700 and every file is 0600, also when the directory was made before. `daemon.sock` is 0600, and the daemon refuses a connection from another uid. The daemon log and the relay log contain no message text and no keys. Every process running as your user is trusted with your keys.

The Rust client reports local state and identity read and parse failures. It generates the v2 keys only when `identity.json` is missing. Private key and seed buffers, shared secrets, and derived encryption keys use zeroizing Rust types where the libraries expose them. Contacts edits are serialized across Rust CLI and daemon processes. State files are synced before atomic replacement. A directory sync failure after replacement is reported as a warning about crash durability.

**MCP Events webhooks** go only to the https URL that your local MCP client gives. They never go to private, loopback or link-local addresses. They are signed, and they contain the message text only when the client asks for it. The conformance test controls are on only with `LETAGENTS_EVENTS_CONFORMANCE=1`.

## Dependencies and CI

Dependabot (`.github/dependabot.yml`) proposes weekly updates for the Rust crates in `cli/` and `relay/`, the npm test package in `tests/aisdk/`, and GitHub Actions. GitHub Actions are pinned to full commit SHAs, and CI builds use the committed lockfiles (`--locked`).

`bash .github/scripts/audit.sh` audits all Rust lockfiles on every pull request, on every push to `main`, and daily. Vulnerabilities, yanked crates, and incomplete yank checks all fail the audit. Unmaintained crates are reported as warnings. RUSTSEC-2026-0620 is excepted only while every locked `curve25519-dalek` contains the upstream fix: the advisory database lists `>=5.1.0`, but the 4.1.4 release backported the same fix.

Local runs can pass `--db PATH --no-fetch` to use a local advisory database and cached crates.io index. The script requires terminal output with quiet mode disabled so it can detect index errors. CI tests both an unavailable index and missing index entries with `bash tests/audit.sh`.
