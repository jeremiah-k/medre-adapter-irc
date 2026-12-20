# MEDRE IRC adapter

Bridge plain-text messages between selected IRC channels and other
[MEDRE](https://github.com/jeremiah-k/medre) adapters. The adapter connects
over TLS with SASL and joins exactly the channels named in its allowed list.

## Install

Use [uv](https://docs.astral.sh/uv/getting-started/installation/) to install
MEDRE and this adapter in the same persistent tool environment:

```bash
uv tool install medre
medre adapters install irc
```

The adapter supports Python 3.11–3.15 and pins its SDK (`pydle[sasl]==1.2.0`).
For a persistent bridge, prefer one locked uv project that adds `medre` and
`medre-adapter-irc` together and starts commands with `uv run --locked`.
Installing from a repository checkout stays supported for development; see
the
[adapter installation guide](https://github.com/jeremiah-k/medre/blob/main/docs/ops/adapter-installation.md).

See the [setup guide](docs/setup.md) for network account setup, SASL
configuration, and the guided flow that bridges two adapter instances; the
[Matrix/IRC example](examples/matrix-irc.yaml) is one optional worked pairing,
and the [example index](examples/README.md) lists every shipped pairing
template for this adapter.

## Capabilities

- Bidirectional plain text in explicitly listed channels, one wire line per
  delivery: an outbound body is truncated, with its relay attribution prefix,
  to the adapter's byte budget inside the IRC line limit — the adapter never
  splits a delivery across lines.
- A reply to a message from another transport degrades to inline text: the
  relayed line carries an `[replying to: …]` context marker before the body,
  inside the same byte budget — the quote yields bytes before truncation so
  the body keeps a slice of the budget, stepping aside when it cannot share.
- Reactions, edits, deletes, and threads stay unsupported.
- TLS on every connection.
- Authentication by SASL PLAIN (username and password) or SASL EXTERNAL
  (client certificate).

| Capability                                                                                                                  | Required?                  | If the server offers fewer                                                       |
| --------------------------------------------------------------------------------------------------------------------------- | -------------------------- | -------------------------------------------------------------------------------- |
| The bridge asks for and uses the `sasl`                                                                                     |                            |                                                                                  |
| `message-tags`, `echo-message`, `server-time`, `account-tag`, `multi-prefix`, `extended-join` and `cap-notify` capabilities | all optional except `sasl` | a server that offers fewer of them still works, with fewer decoded message facts |

pydle's stock feature mixins additionally request `account-notify`,
`away-notify`, `chghost`, `invite-notify` and `userhost-in-names` whenever
the server advertises them; relaying does not depend on those five. ergo
2.7.0 ACKed all thirteen.

- The bridge never relays its own lines back, and prefers the server
  timestamp.
- A server-time tag that is missing, unparsable or naive falls back to the
  session clock.
- Only a present but unusable tag increments `invalid_time_tag` in
  diagnostics.
- TLS verification always uses the system trust store, and an authentication
  or certificate failure stops the adapter with an operator-facing reason
  instead of retrying.

Private messages, attachments, files, edits, reactions, CTCP (including
`ACTION`), and history catch-up stay outside this release.

Default attribution can be omitted when needed to leave room for the body.
A delivery whose custom prefix leaves no room for body text is refused. Custom templates support numeric truncation of `sender`,
`sender_short`, and `origin_label` in Unicode code points.

Networks must advertise RFC1459 or ASCII case mapping; anything else is
refused at registration. Channel identity always folds with RFC1459 rules
(the conservative choice: it merges at least as much as ASCII does), and a
network that advertises no case mapping defaults to RFC1459 folding.
Channel names occupy at most 50 UTF-8 bytes. A refused initial join leaves
partial membership degraded; if no channel joined, startup fails. Outbound is
gated per destination: a refused or kicked join of one configured channel is
retried at a bounded rate and delivery to the channels that are still joined
continues, while a delivery aimed at the unjoined channel is refused as a
transient error until the join succeeds. Only joined channels can supply
ingress. Pre-start server-timestamped history is durably suppressed rather
than routed. Near the wire ceiling on a long channel the per-write
correlation tag cannot fit, so such deliveries confirm as local transport
even when the relay succeeds.

Remote-service confirmation requires the server to return the unique
client-only correlation tag and a `msgid`; otherwise confirmation is local
transport only. Servers without `message-tags`, and lines whose correlation
tag would exceed the conservative wire budget, receive untagged PRIVMSGs.
A local write is not recipient acknowledgement.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for package tests and release
validation. Configuration, entry-point discovery, and the fake adapter
import without the SDK; only the client module imports pydle.
