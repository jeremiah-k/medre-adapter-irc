# MEDRE IRC adapter

Bridge plain-text messages between selected IRC channels and other MEDRE
adapters. The adapter connects over TLS with SASL and joins exactly the
channels named in its allowed list.

See the [setup guide](docs/setup.md) for network account setup, SASL
configuration, and a [bidirectional Matrix route](examples/matrix-irc.yaml).

## Capabilities

Bidirectional plain text in explicitly listed channels, one wire line per
delivery: an outbound body is truncated, with its relay attribution prefix,
to the adapter's byte budget inside the IRC line limit — the adapter never
splits a delivery across lines. TLS on every connection. Authentication by
SASL PLAIN (username and password) or SASL EXTERNAL (client certificate).
The bridge negotiates the `sasl`, `message-tags`, `echo-message`,
`server-time`, `multi-prefix`, `extended-join` and `cap-notify` capabilities,
never relays its own lines back, and prefers the server timestamp. An
authentication failure stops the adapter with an operator-facing reason
instead of retrying.

Private messages, attachments, files, edits, reactions, CTCP (including
`ACTION`), and history catch-up stay outside this release.

A delivery whose byte budget cannot accommodate any body text with its relay
prefix is refused. Custom templates support numeric truncation of `sender`,
`sender_short`, and `origin_label` in Unicode code points.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for package tests and release
validation. Configuration, entry-point discovery, and the fake adapter
import without the SDK; only the client module imports pydle.
