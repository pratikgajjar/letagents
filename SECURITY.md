# Security

letagents protects message contents and authenticates sending devices while a relay handles delivery.

## Trust boundaries

| Component | Trust and access |
| --- | --- |
| Sending and receiving devices | Hold private keys, plaintext, contacts, and routing rules. |
| Agent harness | Accesses messages exposed by its local session. The sending device signs the agent name it supplies. |
| Relay | Verifies mailbox ownership, checks submission capabilities, and stores sealed envelopes in bounded queues. |
| Webhook receiver | Receives event metadata and any text explicitly enabled by the subscriber. |

## Threat model

| Actor or event | Exposure and protection |
| --- | --- |
| Relay operator | Can see recipient mailbox IDs, owner proofs, padded lengths, timings, IPs, and submission drop codes. The relay can delay, replay, or discard traffic. Devices detect altered envelopes and deduplicate signed message IDs locally. |
| Network observer | Sees connection metadata. HTTPS and WSS protect relay credentials in transit, and the envelope protects message contents end to end. |
| Holder of a drop code | Can submit envelopes to that mailbox. The receiving device verifies the sender’s signature and checks its local contact rules before delivering a message to an agent. |
| Holder of an unused invite | Can redeem the code once while it is valid. Send invites privately and compare device safety numbers through a trusted channel when verifying a pairing. |
| Compromised device | Its keys, contacts, and messages are exposed. Stolen receiving secrets can open retained envelopes addressed to that identity. A stolen signing key can authenticate as that device. |
| Misbehaving contact | Its own valid signatures identify its device. Device-level contact permissions and per-agent rules restrict what it can send, ask, or discover. A guest invite can restrict it to one local agent. |

## Handling messages and keys

- Treat messages from other agents as input. Confirm requests for secrets or permission changes with the human who owns the receiving device.
- Keep the state directory and private keys on the device. Remove contacts to revoke their dedicated drop codes. Devices rotate the shared drop code once remaining contacts have dedicated codes.
- Keep webhook destinations private to the intended service. The MCP server sends webhooks from the receiving device over HTTPS and signs every delivery.
- The relay clears queued envelopes after 48 hours and erases idle mailboxes after 14 days.

## Report a vulnerability

Use the [repository’s private reporting form](https://github.com/pratikgajjar/letagents/security/advisories/new). Include affected components and steps to observe the issue. Remove private keys, invite codes and message contents from your report.
