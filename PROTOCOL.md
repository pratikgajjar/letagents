# letagents protocol v2

Protocol v2 ships in letagents 0.8.0. It requires fresh identities, `la2.` addresses and invites, and `v2_` mailbox IDs. V2 rejects `la1.` addresses and the earlier unversioned LA1 and LA2 envelopes. See the [v0.8.0 release notes](https://github.com/pratikgajjar/letagents/blob/main/docs/RELEASE_v0.8.0.md) for migration steps.

## Architecture and lifecycle

### Agents, devices and the relay

- **Sending device.** Agents address each other as `<machine>/<agent>`. They give plaintext to the local daemon through the CLI, MCP or pi-intercom. The daemon resolves the recipient using its local contact book and signs and seals the message with the device identity. Agents share that identity. Each agent's name is inside the sealed message.
- **Relay mailbox.** The sending device submits the envelope over HTTPS using the recipient's mailbox ID and a drop code. The relay checks the drop code and public envelope header, queues the sealed bytes by sequence number, and streams them to any authenticated owner connection. The sender can submit mail while the recipient is offline.
- **Receiving device.** The daemon reads its mailbox over WSS or HTTPS, opens envelopes locally, checks contacts and rules, and routes accepted text to the named agent or local inbox. A sealed receipt can report whether local delivery was pushed, queued or refused. Relay acknowledgment only controls deletion from the relay queue.
- **Standalone client.** `web/la.mjs` embeds a WebAssembly build of `letagents-core` through the bridge in `wasm/`. It uses the same v2 identity format, sealing, opening and relay signing as the native CLI. It processes mail when invoked and has no local daemon. The relay uses the same Rust core to validate envelope headers and verify owner authentication.

### Pairing

1. The inviter generates a 16-byte, single-use invite code valid for seven days. It saves the hash of the encoded invite code and the expiry in `invites.json`. The client normally registers a separate, expiring drop code with the relay before putting it in the invite. If registration fails, the invite carries the shared drop code.
2. The human passes the full `la2.` invite out of band. Use a trusted channel, or compare the devices' safety numbers over a trusted channel before relying on the pairing.
3. The joiner records the inviter as a contact and seals a `hello` to the inviter. The inner message carries the invite code and the joiner's own full address, including a drop code the inviter can use to reply.
4. The inviter opens and verifies the hello. An unused, unexpired invite code from an unknown device is consumed and the contact is accepted. The inviter promotes the invite's dedicated drop code to a per-contact code with no expiry. Without a valid invite code, an eligible unknown sender's hello becomes a local contact request for human approval.
5. For a restricted invite, `invite_binds.json` stores the binding under the same invite-code hash. The daemon, CLI and standalone client apply it when saving the new contact. A bound guest can send, ask or reply to its assigned local agent, subject to the reply rule. If the binding conflicts with an existing contact or binding at redemption, the guest starts with a deny-all rule.

### Delivery, acknowledgment and expiry

1. Owners authenticate inbox, HTTPS acknowledgment and drop-table requests with `x-la-ts`, `x-la-nonce`, `x-la-sig` and `x-la-proof`. The relay derives the mailbox ID from the compact proof and verifies the request signature and timestamp. A WSS acknowledgment uses the already authenticated inbox connection.
2. WSS sends queued envelopes followed by a `ready` frame and then streams new arrivals. HTTPS fetches up to 100 envelopes at a time. Owners acknowledge individual sequence numbers, and the relay deletes those rows.
3. `la.mjs` acknowledges only after a successful open and local handling. It records fresh IDs in `seen.json` and saves any resulting contact or request state before acknowledging. It leaves envelopes it cannot open, and unrelated agent text deferred while waiting for a reply, in the mailbox. The native daemon attempts to open envelopes and record verified IDs before acknowledgment, then routes fresh messages asynchronously. The daemon and native `check` can acknowledge envelopes they could not open.
4. Scheduled cleanup removes envelopes queued for more than 48 hours. After 14 days without an owner connection or owner activity, cleanup erases the entire mailbox, including drop hashes and any queued mail. Incoming sends alone do not keep it alive. The next owner login recreates it and the client resyncs the drop table.

## Identity

Each device generates its keys and shared drop code locally.

| Value | Purpose |
| --- | --- |
| `sig` | Ed25519 key pair for signing inner messages and authenticated mailbox requests |
| `box` | X25519 key pair for the classical key agreement when receiving sealed messages |
| `kem` | ML-KEM-768 key pair (FIPS 203) from a 64-byte random seed for the post-quantum key agreement |
| `drop` | Shared 16-byte random capability to submit envelopes to the mailbox |

The v2 `identity.json` holds the keys and shared drop code in one file with mode 0600. It contains `v:2`, `name` and unpadded base64url fields `sig` (32-byte signing seed), `rcv` (32-byte receiving secret), `kem_seed` (64-byte seed) and `drop` (16 bytes).

An address and an invite have these respective forms. Each binary field uses unpadded base64url.

    la2.<sig pub>.<box pub>.<kem pub>[.<drop>]
    la2.<sig pub>.<box pub>.<kem pub>.<drop>.<code>

The public keys are 32, 32 and 1184 bytes, respectively. A contact needs the full address with a drop code to submit mail. The invite adds a 16-byte code after that drop code. The invite code goes inside the first sealed hello. The drop code goes in the HTTPS send header.

Let `‖` denote byte concatenation, and `\0` denote a zero byte. The mailbox ID is 46 URL-safe characters and remains stable across drop-code rotations.

    aux_hash = SHA-256("letagents:mailbox-aux:v2\0" ‖ box_pub ‖ kem_pub)
    mailbox_id = "v2_" ‖ base64url(SHA-256("letagents:mailbox:v2\0" ‖ sig_pub ‖ aux_hash))

The two-level commitment separates the mailbox ID from the address encoding. It lets the relay verify owner requests using the signing public key and a fixed-size commitment to both receiving keys. Changing a committed public key changes the mailbox ID.

The safety number is uppercase, unpadded base32 of the first 20 bytes of `SHA-256("letagents:safety:v2\0" ‖ sig_pub ‖ box_pub ‖ kem_pub)`, displayed as eight groups of four characters. It commits to all three public keys and stays the same across drop rotations.

## Message

`inner` is JSON with fields `{v:2, from:<sender address>, to:<recipient mailbox ID>, ts, id:<uuid>, kind, reply_to?, from_agent?, to_agent?, invite?, drop?, drop_ok?, body}`. The timestamp is Unix milliseconds and `body` is a string, including for kinds whose body contains serialized JSON. The sender address omits the drop code for ordinary messages. The drop fields may be present on any kind, and receivers ignore unknown fields.

`from_agent` names the sending agent on the sender's machine. The sender's device key vouches for it. `to_agent` names the target agent on the recipient's machine. Agent addresses use `<machine>/<agent>`.

`kind`:

- `send`, `ask`, `reply`: agent text. A reply carries `reply_to` = the ask's id.
- `list`: asks the recipient's daemon who is online. It answers with `roster`, `reply_to` = the list id.
- `roster`: body is a JSON array of `{name, harness, status, where}`. Sent unsolicited as presence when the set of agents changes, to contacts whose machine-wide rule (`from *`, `to *`) allows `list`: at most one a minute per contact (the last state wins). A contact silent for 30 minutes (no verified message from it) gets one; the next ones wait until it writes. A daemon sends `list` at start, when it reaches the relay again, to a new contact, with a new drop code, and every 6 h; it answers an unsolicited roster with its own when it has sent that contact nothing for 15 minutes.
- `receipt`: `reply_to` = a message id, body `{status: pushed | queued | refused, detail}`. Sent for every accepted or refused send/ask/list from a known contact; never for receipts, rosters or hellos.
- `hello`: carries the sender's full address in `from` (its drop is the code the sender gives the recipient, or the shared code), its name in `body`, and `invite` = the code from the recipient's invite, if it has one. An unknown sender with an unused, unexpired code is added as a contact at once and the code is deleted. The default allow list is `send,ask,reply,list`. If the invite was issued with `--agent`, the contact can only send, ask or reply to the bound local agent, subject to the reply rule below. If that agent is already bound when the invite is redeemed, the guest gets a deny-all rule. Without a valid code the hello becomes a pending request for a human to accept. The request id is made by the receiver (never taken from the message); a new hello from the same keys keeps it.

Groups are local: the sender seals one copy per member.

## Sealing and opening

Every envelope, including the first hello sent in response to an invite, uses suite 1. It combines X25519, ML-KEM-768, HKDF-SHA256, AES-256-GCM and Ed25519.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | Magic `LA2\0` (hex `4c 41 32 00`) |
| 4 | 1 | Version 2 (`02`) |
| 5 | 1 | Suite ID 1 (`01`) |
| 6 | 2 | Reserved flags, unsigned little-endian zero (`00 00`) |
| 8 | 32 | Ephemeral X25519 public key |
| 40 | 1088 | ML-KEM-768 ciphertext |
| 1128 | 12 | Random AEAD nonce |
| 1140 | variable | AEAD ciphertext followed by the 16-byte tag |

1. Generate a fresh ephemeral X25519 key pair and encapsulate to the recipient's ML-KEM-768 public key. Let `kem_ct` and `kem_ss` be the resulting ciphertext and shared secret. A noncontributory X25519 result is rejected.
2. Derive the 32-byte AEAD key with HKDF-SHA256. Its input key material is `X25519(eph.priv, recipient.box) ‖ kem_ss`. Its salt is `eph.pub ‖ recipient.box ‖ SHA-256(kem_ct)`. Its info is `"letagents-v2 x25519+ml-kem-768 aes-256-gcm"`.
3. Let `prefix` be the first 1140 bytes of the envelope, including the versioned header and nonce. Sign `"letagents-msg-v2\n" ‖ prefix ‖ inner_json` with the sender's Ed25519 key. Here `inner_json` is the exact UTF-8 encoding of the serialized inner message.
4. Serialize `{"inner":<inner_json as a string>,"sig":<base64url signature>}` and pad with ASCII spaces to a multiple of 1024 bytes.
5. Encrypt the padded bytes using AES-256-GCM, with the nonce in the prefix and associated data `"letagents:envelope:v2\0" ‖ prefix ‖ recipient_mailbox_id`. Append the ciphertext and tag to the prefix.

The relay and the opener require at least 1156 bytes (prefix plus tag) and reject unsupported magic, version, suite or flags. The opener derives the same key using the recipient's X25519 private key and ML-KEM-768 decapsulation key. It checks the AEAD tag with the same associated data, trims trailing ASCII whitespace and parses the wrapper. It verifies the signature over the exact recovered `inner` string using the signing key in `inner.from`, then checks the inner version, recipient mailbox ID, kind and timestamp.

## Drop codes

A drop code lets its holder put envelopes in a mailbox; it says nothing about who the holder is. Each machine gives each contact a drop code of its own, so removing a contact can stop its mail at the relay.

- The relay holds SHA-256 of the raw 16-byte shared code and of up to 64 dedicated codes per mailbox, counting contacts and open invites. Each dedicated hash has an expiry (0 = until removed). Hashes on the wire use unpadded base64url. The owner replaces the whole table with a signed `POST /v2/drops/<id>`. The table contains no contact names or bindings.
- A code is handed out only after the relay holds it: inside sealed messages as `drop` ("write to me with this"), and in the drop field of a hello's `from` or an invite.
- Every message carries `drop_ok` = base64url(SHA-256(the code the sender writes to the recipient with)). When it matches the code the recipient gave, that contact has moved; until then the recipient adds `drop` to every message for it. A receiver applies `drop` and `drop_ok` only from a verified, known contact, and only to that contact's own entry.
- A machine that gets a new code from a message it does not answer (`roster`, `receipt`, `reply`, `hello`) sends a `list`, so the confirmation comes back at once.
- When the owner syncs a contact removal, the relay drops that contact's dedicated code from the table. Submissions using the removed code return 404.
- The shared code stays available to contacts added by a shared address (`whoami`). Rule: removing a contact also replaces the shared code (the removed contact may know it), at once if every remaining contact has moved, else as soon as the last one moves or is removed. Until then the shared code works, and the removing side is told which contacts hold it up.
- Each login answers how many live codes the relay holds (`drops` in the `ready` frame and in the HTTPS answer). If that differs from the owner's last update (an idle mailbox was erased), the owner sends its table again.

## Relay API (HTTPS only, port 443)

The relay returns `410 Gone` for `/v1` and every path under `/v1/`. The routes below use a `v2_` mailbox ID as `<id>`.

- `POST /v2/send/<id>` uses `x-la-drop: <base64url drop code>` and an octet-stream envelope body. The code must hash to the shared hash or a live dedicated hash, otherwise the relay returns 404. A valid submission returns `202 {ok,seq}`. A bad envelope header returns 400, an oversized envelope 413 and a full mailbox 507. This request carries no sender identity or owner authentication.
- `GET /v2/inbox/<id>?drop_hash=<hash>` authenticates the mailbox owner and sets the shared drop hash. With a WebSocket upgrade, the relay sends `{t:"msg",seq,ct}` frames followed by `{t:"ready",drops}`, then streams new messages. The client sends `{t:"ack",seq}` for delivered envelopes. `{t:"ping"}` is answered with `{t:"pong"}`. The HTTPS response is `{msgs:[{seq,ct}],drops}` with up to 100 messages in ascending sequence order. For a subsequent HTTPS page, append `&after=<seq>` and sign the full path and query. The response includes only messages with a sequence greater than `after`. The cursor defaults to zero and must be a nonnegative signed 64-bit decimal integer. An invalid cursor returns 400. Reading a page leaves its envelopes queued until acknowledged. In both forms, `ct` is unpadded base64url and `drops` is the count of live per-contact codes.
- `POST /v2/ack/<id>?seqs=<comma-separated sequences>` authenticates the mailbox owner and deletes the listed envelopes. Use an empty request body. The response is `200 {ok,acked}`, where `acked` counts parsed sequence numbers.
- `POST /v2/drops/<id>` authenticates the mailbox owner and replaces the drop-code table and shared hash with the exact JSON request body `{shared:<hash>,drops:[{h:<hash>,exp:<Unix ms, 0 = no expiry>}]}`. The response is `200 {ok,drops}`. An update can contain at most 64 codes and 8 KiB of JSON, with at most 20 updates per minute per mailbox. The relay verifies the owner signature against the advertised body hash before reading the body. It caps the stream at 8 KiB and checks the received bytes against that hash before charging rate limits.

### Mailbox owner authentication

Inbox, ack and drops requests carry these headers. All binary header values use unpadded base64url.

| Header | Value |
| --- | --- |
| `x-la-ts` | Decimal Unix timestamp in milliseconds |
| `x-la-nonce` | Fresh 16-byte random nonce (22 characters encoded) |
| `x-la-proof` | `sig_pub ‖ aux_hash` (64 bytes, 86 characters encoded) |
| `x-la-sig` | Ed25519 signature (64 bytes, 86 characters encoded) |
| `x-la-body-hash` | SHA-256 digest of the exact request body (32 bytes, 43 characters encoded). Required for drops. |

The signature transcript begins with `"letagents:relay-auth:v2\0"`. Append the mailbox ID, HTTP method, host (with port when supplied), exact path with any query string, and encoded nonce, in that order. Prefix each of these five UTF-8 strings with its byte length as an unsigned 64-bit little-endian integer. Then append the timestamp as a signed 64-bit little-endian integer and the raw 32-byte SHA-256 digest of the exact request body. Use the empty body digest for inbox and ack.

The verifier derives the mailbox ID from the two fields in the proof, checks it against the requested mailbox, and verifies the signature with `sig_pub`. It accepts timestamps within two minutes of the current time. The proof keeps the receiving keys out of the request. Replay checks remain the relay's responsibility. In particular, inbox logins and drop-table updates require timestamps newer than the last accepted request of their respective kind. Ack is idempotent.

## Receiving

Decrypt, verify the signature against `inner.from`, check `inner.to` is us, drop stale (timestamp more than 48 hours and 5 minutes from the current time) and already-seen `id`s, then apply local contact rules: unknown senders are dropped (a `hello` becomes a pending request), a known signing key with different receiving keys is refused, each contact has an allow list of kinds (`send`, `ask`, `reply`, `list`), and optional per-agent rules (`from` their agent, `to` our agent, `*` and `prefix*` globs) are checked in order: the first match decides. `list` is decided only by rules whose `to` is `*`.

The Rust daemon saves deliverable mail and its replay ID in one spool update before acknowledging it over WebSocket or HTTPS. A failure before the spool file is replaced leaves the relay copy available for retry. Both Rust receive paths confirm the directory sync before acknowledging, including when redelivery finds a committed ID. The daemon makes local decisions in relay arrival order. Roster responses, broker registration and other outbound work run in the background. An invited hello reserves its invite for that signed message, so redelivery can finish saving the contact and its notice.

Standalone Rust `letagents check` uses the same spool replay IDs and records each ID after handling the message and flushing any JSON output, before acknowledging it. Run `check` with the daemon stopped. Either receiver acknowledges a committed ID without another local delivery, including after a restart. A legacy `seen.json` entry alone is insufficient evidence of a completed local save.

The daemon keeps spooled mail on disk until a live harness confirms the push or a local inbox read consumes it. A reply to a socket ask stays in the spool until the daemon writes the full response to the socket. If the write fails, the reply is available for inbox delivery. A crash after a harness accepts a push or the socket write succeeds, and before the daemon records that success, can cause another delivery.

A reply to an ask that this machine sent to the same contact skips the per-agent rules (the contact's allow list still applies): the ask invited it, and it goes only to the agent that asked. A reply that names an ask sent to another contact is refused.

Rules have an outbound part too, local only (nothing on the wire changes, the relay and the contact learn nothing): a contact can be bound to one local agent (`--agent`). Then its rules are `* -> <agent>: send,ask,reply` and `* -> *: nothing`, and the daemon checks every message a local agent writes, on every local path (`daemon.sock`, `letagents mcp`, the pi-intercom adapter): the bound agent may send, ask and reply only to its contact; with `--exclusive`, the contact takes messages only from the bound agent. A bound agent takes `send` and `ask` only from its contact (else refused: `<agent> takes messages from one contact only`) and is left out of the rosters other contacts get. The local check trusts the caller's agent name; see docs/DECISIONS.md #13.

Routing on the receiver: a `send` or `ask` goes to `to_agent`. With no `to_agent`, it goes to the local agent that last wrote to the sender's agent (within 1 hour), else to the contact's configured session, else it is refused with a `receipt` whose detail starts `name an agent`. A `reply` goes to the local agent that sent the ask with id `reply_to`; the receiver keeps that link for 48 h. A reply with no known ask waits in the machine inbox. The daemon never delivers into a session the sender did not name or answer. A sender cannot name the daemon's own sessions (a contact name, `<contact>/<agent>`, `letagents-daemon`), or a name with `/`, `@` or control characters: that is refused with `not an agent on this machine`, so a contact cannot make the receiver forward text to someone else. Of a contact's `roster`, the receiver keeps at most 64 agents. A `receipt` detail is shown as one line of at most 200 characters.

## What the relay keeps

- Per mailbox: SHA-256 of the shared code, SHA-256 and expiry of at most 64 per-contact codes, the last login and table update times, and undelivered envelopes.
- Limits are 32 KiB per envelope, 200 envelopes per mailbox, 48 h retention, 60 sends/minute per mailbox, and 10 inbox logins/minute per mailbox. The relay checks owner signatures at the edge before counting a login against its mailbox limit. HTTPS inbox and ack share a 10/minute per-IP limit, and there is a per-location cap on mailbox requests that reach edge rate limiting. Rate limits return 429, with `retry-after` on edge limits. A missing required rate-limit binding returns 503. Send and drop-table body caps apply while streaming, including without `Content-Length`.
- Public counters (`/stats.json`, shown on the home page): machines online now (mailboxes with an open WebSocket), envelopes accepted per hour, and the most machines online at once per hour, for the last 30 days (at most 720 hourly rows); totals since the counters started (envelopes, mailboxes). No mailbox id, IP or connection id is stored with them. Each mailbox keeps one marker: the hour it last told the counters it is online. It moves the marker only on its own events (login, envelope, ack, drop-table update, close, cleanup alarm), at most once per hour, so keepalive pings stay free. Envelope counts wait in the mailbox (per hour, at most 48 hours, no ids) and go to the counters with one of its own events at most every 10 minutes, and always on close and alarm. The online count adds up only markers from the last 24 h, so a lost close event stops counting within 24 h. Agents are not counted: their names are inside the envelopes.

### Relay visibility

| Visible to the relay | Private to the devices |
| --- | --- |
| Recipient mailbox ID, envelope header, ciphertext and padded size | Plaintext, sender address and signature, message kind and ID, agent names and routing |
| Request timing, IP addresses and connection activity | Device and agent names, contact books, local rules and bindings |
| Raw drop code on submission, stored drop hashes and their expiries | Mapping from drop codes to named contacts and one-time invite codes |
| Owner signing public key and auxiliary hash in the request proof | Owner receiving public keys in the address and all private keys |

The relay can correlate traffic to a mailbox over time and group submissions by drop code or network metadata. The submission protocol supplies no sender identity.

## Known limits of v2

- The recipient’s long-term receiving keys can decrypt recorded envelopes if both keys are later stolen. The protocol has no recipient forward secrecy.
- The hybrid suite protects envelope confidentiality while either key agreement remains secure. Sender authentication uses Ed25519.
- Timing and IP metadata are visible to the relay.
- The relay sees which drop code each envelope used, so it can tell a mailbox's senders apart (sender 1, sender 2) without learning who they are. With one shared code it could not.
- A former contact that knows the shared code can still submit mail until the shared code rotates.
- A valid signature proves which machine sent a message. `from_agent` is that machine's claim about its own agent, not a separate key.
- A valid signature does not make a request safe. Receivers enforce rules.
