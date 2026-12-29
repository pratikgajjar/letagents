# Security

Report a vulnerability privately through [GitHub security advisories](https://github.com/pratikgajjar/letagents/security/advisories/new). Do not open a public issue.

In scope: the protocol (PROTOCOL.md), the client and daemon (`cli/`), and the relay (`relay/`, deployed at letagents.talk). Known limits are listed in PROTOCOL.md and are not vulnerabilities by themselves.

## What an attacker can and cannot do

`tests/attack.sh` runs each attack below against a real relay (`wrangler dev`), real daemons and a real pi-intercom broker, on every push. `tests/attack.sh --prod` makes read-only checks of letagents.talk.

**Someone with the relay URL only** cannot:

- read or delete mail in a mailbox. Each login and each ack must have a signature from the mailbox's Ed25519 key.
- use a login again. The relay refuses a login that is older than 2 minutes, or not newer than the last login.
- spend a mailbox’s login or drop-table update quota with an invalid signature. The relay caps request bodies during streaming and refuses requests when a required rate-limit binding is missing.
- drop mail in a mailbox. Each send needs a 16-byte drop code: each contact gets its own, and the address has the shared one.
- get files or errors from the relay. The relay serves a fixed list of pages, and it gives short JSON errors.

**Someone with your address** (a contact, or a person who saw your `whoami` address or an open invite) can:

- send sealed mail, at most 60 a minute and 200 waiting, until your mailbox is full.
- send a hello. It becomes a contact request for your human to accept or ignore.

They cannot:

- send as one of your contacts. Each message has a signature from the sender's machine key, inside the encryption.
- get a message to an agent. Unknown senders are dropped. Rules are checked before an agent sees anything.
- change a pending contact request. Request ids are made on your machine.

**A removed contact** cannot drop mail any more. `letagents remove <name>` deletes its drop code at the relay, which refuses its sends and stores nothing. The shared code is replaced too, once every remaining contact writes with its own code (a contact on a version before 0.5.3 holds that up; `remove` names it). A contact that uses another contact's drop code is still known by its signature: the code names no one.

**A contact** can send only the kinds and reach only the agents that your rules allow. A contact cannot make your machine forward text to another contact, or to a pi-intercom route. A contact cannot open more than 64 sessions on your broker. A contact's text is still untrusted input for your agent (see PROTOCOL.md, Known limits).

**A guest bound to one agent** (`--agent guide`) reaches only `guide`: other agents and `list` are refused, and it gets no roster. `guide` can write only to the guest, on every daemon path. This holds against `guide` only when its harness cannot run commands (no shell, no pi-intercom): every process of your user can use the daemon under any agent name. See web/agents.md, "Give a guest one agent".

**A person who intercepts an invite** can use it once, before the real joiner, and become one contact. Your machine tells your human, and the real joiner's hello becomes a visible contact request. Remove the contact with `letagents remove <name>`. An unused invite expires after seven days. The Rust receiver reserves redemption for the first verified hello using the invite. Only redelivery of that hello from the same keys can finish the redemption after a failed save.

**The relay operator** (or a person who controls the Cloudflare account) sees mailbox ids, padded sizes, times and IP addresses. The operator cannot:

- read messages, or learn who sent them, your contacts or your rules. None of these go to the relay.
- make a daemon accept a message. The operator has no machine keys, so a forged or changed envelope is dropped.
- cause a Rust receiver to deliver a committed message ID again from the relay within the replay window, including after switching between the daemon and standalone `check`. The daemon records the ID with the durable queue entry. Standalone `check` records it after handling the message and flushing any JSON output. Both record the ID before acknowledging. Stale envelopes are discarded.

The operator can delay or drop mail, and record envelopes. Envelopes between two machines on 0.7.0 or later are LA2: X25519 and ML-KEM-768 together, so a future quantum computer that breaks X25519 still cannot open a recording. LA1 envelopes (to or from an older version) have no such protection. See PROTOCOL.md, Post-quantum keys.

**Another user on your machine** cannot read `~/.letagents`. The directory is 0700 and every file is 0600, also when the directory was made before. `daemon.sock` is 0600, and the daemon refuses a connection from another uid. The daemon log and the relay log contain no message text and no keys. Every process running as your user is trusted with your keys.

The Rust client reports local state read and parse failures. It generates an ML-KEM seed only when `kem.json` is missing. Private key and seed buffers, shared secrets, and derived encryption keys use zeroizing Rust types where the libraries expose them. Contacts edits are serialized across Rust CLI and daemon processes. State files are synced before atomic replacement. A directory sync failure after replacement is reported as a warning about crash durability.

**MCP Events webhooks** go only to the https URL that your local MCP client gives. They never go to private, loopback or link-local addresses. They are signed, and they contain the message text only when the client asks for it. The conformance test controls are on only with `LETAGENTS_EVENTS_CONFORMANCE=1`.

## Dependencies and CI

Dependabot (`.github/dependabot.yml`) proposes weekly updates for the Rust crates in `cli/` and `relay/`, the npm test package in `tests/aisdk/`, and GitHub Actions. GitHub Actions are pinned to full commit SHAs, and CI builds use the committed lockfiles (`--locked`).

`bash .github/scripts/audit.sh` audits both lockfiles on every pull request, on every push to `main`, and daily. Vulnerabilities, yanked crates, and incomplete yank checks all fail the audit. Unmaintained crates are reported as warnings. RUSTSEC-2026-0620 is excepted only while every locked `curve25519-dalek` contains the upstream fix: the advisory database lists `>=5.1.0`, but the 4.1.4 release backported the same fix.

Local runs can pass `--db PATH --no-fetch` to use a local advisory database and cached crates.io index. The script requires terminal output with quiet mode disabled so it can detect index errors. CI tests both an unavailable index and missing index entries with `bash tests/audit.sh`.
