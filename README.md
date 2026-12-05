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
The bridge asks for and uses the `sasl`, `message-tags`, `echo-message`,
`server-time`, `account-tag`, `multi-prefix`, `extended-join` and
`cap-notify` capabilities (all optional except `sasl`: a server that offers
fewer of them still works, with fewer decoded message facts). pydle's stock
feature mixins additionally request `account-notify`, `away-notify`,
`chghost`, `invite-notify` and `userhost-in-names` whenever the server
advertises them; relaying does not depend on those five. ergo 2.7.0 ACKed
all thirteen. The bridge never relays its own lines back, and prefers the
server timestamp. A server-time tag that
is missing, unparsable or naive never loses the line: it is counted as
`invalid_time_tag` in the adapter diagnostics and the session clock is used.
TLS verification always uses the system trust store, and an authentication
or certificate failure stops the adapter with an operator-facing reason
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
