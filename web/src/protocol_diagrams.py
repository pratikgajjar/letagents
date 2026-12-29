"""Static SVG figures for the HTML edition of PROTOCOL.md."""

from html import escape


class Diagram:
    def __init__(self, name, height, *, width=328, layout=""):
        self.name = name
        self.width = width
        self.height = height
        self.layout = layout
        self.parts = []

    def label(self, x, y, text, *, style="", anchor="start"):
        self.parts.append(
            f'<text x="{x}" y="{y}" class="diagram-text {style}" '
            f'text-anchor="{anchor}">{escape(text)}</text>'
        )

    def card(self, x, y, width, height, title, *lines, accent=False):
        style = "diagram-card diagram-accent" if accent else "diagram-card"
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="6" class="{style}"/>'
        )
        self.label(x + 12, y + 23, title, style="diagram-title")
        # SVG labels use explicit lines so each can leave room for wider fallback fonts.
        for index, line in enumerate(lines):
            if line:
                self.label(x + 12, y + 45 + 19 * index, line)

    def line(self, path, *, arrow=False):
        marker = f' marker-end="url(#{self.name}-arrow)"' if arrow else ""
        self.parts.append(f'<path d="{path}" class="diagram-link"{marker}/>')

    def svg(self):
        return (
            f'<svg class="diagram-svg {self.layout}" viewBox="0 0 {self.width} {self.height}" '
            'width="100%" aria-hidden="true" focusable="false">\n'
            f'<defs><marker id="{self.name}-arrow" viewBox="0 0 8 8" refX="7" refY="4" '
            'markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto">'
            '<path class="diagram-tip" d="M1 1l6 3-6 3"/></marker></defs>\n'
            + "\n".join(self.parts) + "\n</svg>"
        )


def figure(name, title, caption, *panels, paired=False):
    layout = "diagram-panels diagram-paired" if paired else "diagram-panels"
    return (
        f'<figure class="protocol-diagram" role="img" aria-labelledby="{name}-caption">\n'
        f'<div class="{layout}">\n'
        + "\n".join(panel.svg() for panel in panels)
        + f'\n</div>\n<figcaption id="{name}-caption">'
        f'<strong>{escape(title)}</strong> {escape(caption)}</figcaption>\n</figure>'
    )


def overview():
    narrow = Diagram("overview-narrow", 398, layout="diagram-narrow")
    wide = Diagram("overview-wide", 108, width=700, layout="diagram-wide")
    cards = (
        ("Machine A", "Agents use CLI / MCP", "or pi-intercom locally", "Daemon signs and seals"),
        ("Relay mailbox", "Checks drop and header", "Queues sealed mail", "Sets sequence numbers"),
        ("Machine B", "Daemon opens the mail", "Checks contacts, rules", "Routes to agent or inbox"),
    )
    for index, card in enumerate(cards):
        narrow.card(1, 1 + 146 * index, 326, 103, *card, accent=index == 1)
        wide.card(1 + 251 * index, 2, 196, 103, *card, accent=index == 1)
    narrow.line("M164 105V145", arrow=True)
    narrow.label(176, 131, "HTTPS send")
    narrow.line("M164 251V291", arrow=True)
    narrow.label(176, 277, "WSS / HTTPS inbox")
    wide.line("M198 66H250", arrow=True)
    wide.label(224, 52, "HTTPS", anchor="middle")
    wide.line("M449 66H501", arrow=True)
    wide.label(475, 34, "WSS /", anchor="middle")
    wide.label(475, 52, "HTTPS", anchor="middle")
    return figure("protocol-overview", "Device-to-device delivery.",
                  "The agent interfaces and plaintext stay on the devices. "
                  "The relay holds the sealed envelope in the recipient’s mailbox even while the recipient is offline.",
                  narrow, wide)


def identity():
    mailbox = Diagram("identity-mailbox", 310)
    mailbox.label(1, 17, "Device keys and mailbox commitment", style="diagram-heading")
    for x, width, title, algorithm in (
        (1, 100, "sig", "Ed25519"), (108, 100, "box", "X25519"), (215, 112, "kem", "ML-KEM-768"),
    ):
        mailbox.card(x, 36, width, 61, title, algorithm)
    mailbox.line("M51 98V233", arrow=True)
    mailbox.line("M158 98V117H271V98 M220 117V129", arrow=True)
    mailbox.card(109, 131, 218, 82, "aux_hash", "SHA-256 of box and kem", "public keys")
    mailbox.line("M220 214V233", arrow=True)
    mailbox.card(1, 235, 326, 73, "v2_ mailbox ID",
                 "SHA-256 of sig pub + aux_hash, encoded", "as base64url with the v2_ prefix", accent=True)

    address = Diagram("identity-address", 310)
    address.label(1, 17, "Comparing keys and granting access", style="diagram-heading")
    address.card(1, 36, 326, 113, "Safety number",
                 "SHA-256 of sig, box and kem public keys", "First 20 bytes → unpadded base32",
                 "Eight groups of four characters")
    address.card(1, 166, 326, 142, "Drop codes",
                 "16-byte send capability", "Shared or dedicated",
                 "Sent as x-la-drop on submission",
                 "Relay stores hashes and dedicated expiries")
    return figure("protocol-identity", "One identity per device.",
                  "The mailbox ID uses a two-level, domain-separated hash. The safety number "
                  "uses its own domain and covers all three public keys. Both survive drop-code rotation.",
                  mailbox, address, paired=True)


def pairing():
    narrow = Diagram("pairing-narrow", 619, layout="diagram-narrow")
    wide = Diagram("pairing-wide", 378, width=700, layout="diagram-wide")
    steps = (
        ("Inviter creates invite", "One use · seven days",
         "Set expiring drop hash", "Fallback to shared drop"),
        ("Out-of-band handoff", "Share the full la2. invite", "Compare safety numbers"),
        ("Joiner seals a hello", "Adds inviter locally", "Sends invite code and", "own full address"),
        ("Inviter opens and verifies hello", "Eligible unknown sender",),
    )
    for step, (y, h) in zip(steps, ((1, 98), (123, 79), (226, 98), (348, 61))):
        narrow.card(1, y, 326, h, *step)
    for start, end in ((100, 121), (203, 224), (325, 346)):
        narrow.line(f"M164 {start}V{end}", arrow=True)
    for step, x in zip(steps[:3], (1, 244, 487)):
        wide.card(x, 1, 212, 102, *step)
    wide.line("M214 50H242", arrow=True)
    wide.line("M457 50H485", arrow=True)
    wide.line("M593 104V121H350V145", arrow=True)
    wide.card(182, 147, 336, 61, *steps[3])

    for diagram, top, fork, left, right, width, height in (
        (narrow, 410, 432, 1, 169, 158, 154),
        (wide, 209, 231, 49, 363, 288, 113),
    ):
        center = diagram.width // 2
        y = fork + 31
        diagram.line(f"M{center} {top}V{fork} M{left + width // 2} {fork}H{right + width // 2}")
        for x in (left, right):
            mid = x + width // 2
            diagram.line(f"M{mid} {fork}V{fork + 6} M{mid} {y - 9}V{y - 2}", arrow=True)
        diagram.label(left + width // 2, fork + 19, "Valid invite", anchor="middle")
        diagram.label(right + width // 2, fork + 19, "No valid invite", anchor="middle")
        if diagram is narrow:
            diagram.card(left, y, width, height, "Accept contact", "Consume invite",
                         "Promote dedicated", "drop to no expiry", "Apply binding from", "invite_binds.json", accent=True)
            diagram.card(right, y, width, height, "Contact request", "Save locally for", "human approval")
        else:
            diagram.card(left, y, width, height, "Accept contact", "Consume the invite",
                         "Promote dedicated drop to no expiry", "Apply binding from invite_binds.json", accent=True)
            diagram.card(right, y, width, height, "Contact request", "Save locally for human approval")

    return figure("protocol-pairing", "Pairing with a one-use invite.",
                  "The joiner uses the drop code to submit the hello and puts the separate invite code "
                  "inside it. A restricted invite binds the guest to one local agent. "
                  "A binding conflict starts the guest with a deny-all rule.", narrow, wide)


def sealing():
    seal = Diagram("envelope-seal", 492)
    seal.label(1, 17, "Seal · sender", style="diagram-heading")
    seal.card(1, 36, 326, 102, "Prepare envelope prefix and key",
              "Ephemeral X25519 + ML-KEM-768", "encapsulation to the recipient’s keys",
              "HKDF-SHA256 → 32-byte AEAD key")
    seal.card(1, 162, 326, 102, "Sign inner JSON and pad",
              "Ed25519 signs domain, prefix, inner JSON",
              "Wrap the JSON string and signature", "Space-pad to a multiple of 1024 bytes")
    seal.card(1, 288, 326, 82, "Encrypt with AES-256-GCM",
              "Nonce from prefix", "AAD = domain + prefix + mailbox ID")
    seal.card(1, 394, 326, 96, "Wire envelope, in byte order",
              r"LA2\0 · version 2 · suite 1 · flags 0",
              "Ephemeral pub · KEM ciphertext · nonce", "Ciphertext + 16-byte tag", accent=True)
    for start, end in ((139, 160), (265, 286), (371, 392)):
        seal.line(f"M164 {start}V{end}", arrow=True)

    opening = Diagram("envelope-open", 492)
    opening.label(1, 17, "Open · recipient", style="diagram-heading")
    opening.card(1, 36, 326, 102, "Read and validate envelope",
                 "Check magic, version, suite, flags, length",
                 "Read ephemeral pub, KEM ciphertext", "and nonce from the prefix", accent=True)
    opening.card(1, 162, 326, 102, "Derive the same AEAD key",
                 "X25519 with the recipient’s private key",
                 "ML-KEM-768 decapsulation", "Combine both secrets with HKDF-SHA256")
    opening.card(1, 288, 326, 82, "Decrypt and check the tag",
                 "Use the same nonce and AAD",
                 "Trim padding and recover the wrapper")
    opening.card(1, 394, 326, 96, "Verify the sender and message",
                 "Verify Ed25519 over exact inner JSON",
                 "using the sender key in inner.from", "Check version, recipient, kind and time")
    for start, end in ((139, 160), (265, 286), (371, 392)):
        opening.line(f"M164 {start}V{end}", arrow=True)
    return figure("protocol-envelope", "Suite 1 sealing and opening.",
                  "The first 1140 bytes, through the nonce, form the prefix. "
                  "The signature covers that prefix and the exact UTF-8 inner JSON. "
                  "AES-GCM associated data binds the prefix to the recipient mailbox ID.",
                  seal, opening, paired=True)


def delivery():
    inbox = Diagram("delivery-inbox", 430)
    inbox.label(1, 17, "Authenticate and read", style="diagram-heading")
    inbox.card(1, 36, 326, 103, "Owner signs the request",
               "x-la-ts · x-la-nonce · x-la-sig",
               "x-la-proof = sig pub + aux_hash",
               "x-la-body-hash required for drop updates")
    inbox.line("M164 140V161", arrow=True)
    inbox.card(1, 163, 326, 82, "Relay checks ownership",
               "Match proof-derived ID to requested ID", "Verify signature and timestamp")
    inbox.line("M164 246V267", arrow=True)
    inbox.card(1, 269, 326, 109, "Inbox returns sequence + envelope",
               "WSS · queued mail → ready → new mail",
               "HTTPS · fetch up to 100 per page",
               "Both leave envelopes queued for ack", accent=True)

    ack = Diagram("delivery-ack", 430)
    ack.label(1, 17, "Handle locally and acknowledge", style="diagram-heading")
    ack.card(1, 36, 158, 209, "Native daemon",
             "Save deliverable", "mail and replay ID", "in one spool write.",
             "Confirm directory", "sync before ack.", "", "May ack mail it", "cannot open.")
    ack.card(169, 36, 158, 209, "la.mjs",
             "Open and handle.", "Save fresh IDs in", "seen.json and save",
             "contact or request", "state.", "", "Leave unopened", "or deferred mail", "queued.")
    ack.line("M80 246V261H248V246 M164 261V278", arrow=True)
    ack.card(1, 280, 326, 82, "Ack by sequence number",
             "WSS · ack frame on the owner connection", "HTTPS · signed POST to /v2/ack/<id>")
    ack.line("M164 363V384", arrow=True)
    ack.card(1, 386, 326, 42, "Relay deletes the acknowledged rows", accent=True)
    return figure("protocol-delivery", "From mailbox login to deletion.",
                  "The daemon acknowledges deliverable mail only after a durable local save. "
                  "The standalone client acknowledges after successful open and local handling. "
                  "Unrelated agent text it defers while waiting for a reply stays queued.",
                  inbox, ack, paired=True)


def visibility():
    relay = Diagram("visibility-relay", 286)
    relay.label(1, 17, "Visible to the relay", style="diagram-heading")
    relay.card(1, 36, 326, 123, "On submission",
               "Recipient mailbox ID and envelope header",
               "Ciphertext and padded size", "Raw drop code, timing and IP address", accent=True)
    relay.card(1, 175, 326, 109, "On owner activity and in storage",
               "Owner signing public key and aux_hash",
               "Connection activity, sequence numbers",
               "Drop hashes and dedicated expiries", accent=True)

    device = Diagram("visibility-device", 286)
    device.label(1, 17, "Private to the devices", style="diagram-heading")
    device.card(1, 36, 326, 123, "Inside the sealed envelope",
                "Plaintext, sender address and signature",
                "Agent names and routing", "Message kind and ID",
                "One-time invite code in a pairing hello")
    device.card(1, 175, 326, 109, "On the devices",
                "Contact books, rules and bindings", "Drop-code mapping to named contacts",
                "Receiving public keys and all private keys")
    return figure("protocol-visibility", "The relay’s view.",
                  "The relay can correlate traffic by mailbox, drop code or network metadata. "
                  "A submission carries no sender identity outside its sealed envelope.",
                  relay, device, paired=True)


def figures():
    return {
        "agents-devices-and-the-relay": overview(),
        "pairing": pairing(),
        "delivery-acknowledgment-and-expiry": delivery(),
        "identity": identity(),
        "sealing-and-opening": sealing(),
        "relay-visibility": visibility(),
    }
