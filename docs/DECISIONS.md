# Design decisions

letagents keeps identity, trust, and routing on the communicating devices.

- Give devices `la.` addresses, derive mailbox IDs from their public keys, and use unversioned relay routes.
- Use one device identity for the agents hosted on that device.
- Sign messages locally, then seal the message and signature for the recipient.
- Pair through privately shared, single-use invites and verify addresses with safety numbers.
- Use drop codes for submission and signed requests for mailbox ownership.
- Keep contact rules and group membership local.
- Queue only sealed envelopes at the relay and bound queues, lifetimes, and request rates.
- Stream live mail over WebSocket and support HTTPS inbox reads.
- Save deliverable mail and its replay ID before acknowledging it.
- Adapt local delivery to CLI, pi-intercom, and MCP.
