# IRC adapter setup

The IRC adapter bridges live channel text between configured IRC channels and
other MEDRE adapters. It connects over TLS with SASL and joins exactly the
channels named in its allowlist. The [capabilities
summary](../README.md#capabilities) states what the adapter supports and
withholds; this page is the full setup, options, and troubleshooting
reference. To bridge a second adapter, follow the guided two-instance flow in
[Verify](#verify); the [Matrix/IRC example](../examples/matrix-irc.yaml) is
one optional worked pairing, and the
[example index](../examples/README.md) lists every shipped pairing template
for this adapter.

## Install

The adapter is published on the package index. Install MEDRE and the adapter
in the same environment with uv:

```bash
uv tool install medre
medre adapters install irc
```

The adapter supports Python 3.11–3.15 and pins its SDK (`pydle[sasl]==1.2.0`).
For a persistent bridge, prefer one locked uv project that adds `medre` and
`medre-adapter-irc` together, keeps the committed lock, and starts commands
with `uv run --locked`; see
[adapter installation](https://github.com/jeremiah-k/medre/blob/main/docs/ops/adapter-installation.md)
and
[installation](https://github.com/jeremiah-k/medre/blob/main/docs/ops/install.md).

Installing from a repository checkout stays supported for development:
declare the checkout as an editable source next to `medre` in the locked
project, or build a wheel from it with `python -m pip wheel --no-deps
--wheel-dir dist .` and install that. The checkout's own metadata pins the
SDK and the supported core range.

## Before you begin

Use a dedicated IRC network account with SASL enabled: PLAIN with a password,
or EXTERNAL/CertFP with a client certificate. Register or arrange invites for
each bridged channel. Account creation is separate from MEDRE.

The adapter asks for the `sasl`, `message-tags`, `echo-message`,
`server-time`, `account-tag`, `multi-prefix`, `extended-join` and
`cap-notify` capabilities; only `sasl` is required and the rest degrade
gracefully when a server offers fewer of them (without `account-tag`, for
example, the account of a line's author is not decoded). pydle's stock
feature mixins additionally request `account-notify`, `away-notify`,
`chghost`, `invite-notify` and `userhost-in-names` whenever advertised;
relaying does not depend on those five. ergo 2.7.0 ACKed all thirteen.

The network must advertise `CASEMAPPING=rfc1459` or `CASEMAPPING=ascii`; any
other advertised mapping is refused at registration.

## Set up

### Configure the network account

Save a private `connections.yaml` with the connection and empty routes:

```yaml
adapters:
  irc:
    irc_bridge:
      server: "irc.example.org"
      port: 6697
      channels: ["#medre"]
      nickname: "medre-bridge"
      sasl_username: "bridge-account"
      origin_label: IRC
routes: {}
```

Channel names are compared case-insensitively with RFC 1459 folding; keep the
configured spelling in both the allowlist and every route. On a network that
advertises `CASEMAPPING=ascii`, a distinct channel whose name folds together
with a configured one under RFC 1459 shares its identity: only one of the
pair can be bridged, writes keep the configured spelling, and text from the
other channel arrives under the configured channel's name.

Supply the SASL PLAIN password through the environment, never in the config
file: `MEDRE_ADAPTER__IRC_BRIDGE__SASL_PASSWORD` (the token follows the
adapter instance name). For SASL EXTERNAL set `sasl_mechanism: EXTERNAL` plus
`tls_client_cert` and `tls_client_key` in the adapter section instead; the
two files must form a loadable certificate and private-key pair. TLS server
verification always uses the system trust store.

### Smoke-test without a network

A generated `medre config sample` includes the adapter's SDK-free fake — two
instances, `irc_1` and `irc_2`, connected by one one-way `sample_bridge` route
(`source_to_dest`, from `irc_1` to `irc_2`, `#medre` as the destination
channel) — so the routing and evidence path can be exercised with no IRC
server at all. Generate the sample and pass its path to both commands, so an
existing default configuration cannot change the test:

```sh
medre config sample > /tmp/medre-irc-smoke.yaml
medre config check --config /tmp/medre-irc-smoke.yaml
medre smoke --config /tmp/medre-irc-smoke.yaml \
  --storage-path /tmp/medre-irc-smoke.db --json
```

### Worked example (optional): a bidirectional Matrix route

1. Copy [the example route](../examples/matrix-irc.yaml) into a private
   working directory and replace the Matrix homeserver, user, room and the
   IRC server, channel and nickname values. Use an unencrypted Matrix room
   for this example. Keep the configured IRC channel spelling consistent
   between the allowlist and the route.
2. Put the Matrix credentials under the bridge's private MEDRE home. Use
   a dedicated Matrix account with access to the room.

   ```sh
   umask 077
   export MEDRE_HOME="$PWD/medre-state"
   export XDG_CONFIG_HOME="$PWD/medre-config"
   medre adapter matrix auth login
   ```

   `medre adapter matrix auth login` is the Matrix adapter's own
   provisioning command; its
   [setup guide](https://github.com/jeremiah-k/medre-adapter-matrix/blob/main/docs/setup.md)
   covers the account, homeserver, and non-interactive password input it
   accepts. The command stores the access token and device ID together in
   the private config directory exported above, and the runtime loads them
   from there.

3. Export the IRC SASL credential for the route's instance as described in
   [Configure the network account](#configure-the-network-account).
4. Check and start the route from the working directory.

   ```sh
   medre adapters check --config matrix-irc.yaml
   medre config check --config matrix-irc.yaml
   medre routes plan --config matrix-irc.yaml
   medre run --config matrix-irc.yaml
   ```

5. Verify the route with human accounts in both directions.

   Send a message in a channel that is not in the allowlist and confirm
   nothing is bridged.

   Restart MEDRE and confirm the same lines are not admitted twice; inbound
   identity survives reconnects only when the server preserves its `msgid`
   or a usable server timestamp, and the restart regression preserves
   `msgid`.

   Stop the IRC connection and confirm the adapter reconnects at a bounded
   rate.

   Revoke the SASL password and disconnect the IRC connection while MEDRE is
   running, and confirm the adapter stops with an operator-facing reason
   instead of retrying.

Check redaction before sharing logs or a support bundle: search them for
the SASL password and certificate key paths — the password must not appear.

## Verify

`medre config bridge` connects two enabled adapter instances and refuses a
single-instance file with `Two enabled adapter instances are required`, so the
file passed to `--config` must hold both connection blocks. Add the second
instance to the private `connections.yaml` first: edit the file and add the
other provider's block, or, when that provider declares a native setup form,
run `medre config native` — it prompts for the new connection offline, reads
the existing file, and saves the combined connections to a new path, never
overwriting the input or an existing output. IRC declares no native form, so a
second IRC instance is a hand edit.

```sh
medre config native --transport PROVIDER --adapter-id NEW_ID \
  --config connections.yaml --output connections-2.yaml
medre config bridge --config connections-2.yaml --output bridge.yaml
medre config check --config bridge.yaml
medre routes plan --config bridge.yaml
medre run --config bridge.yaml
```

The builder keeps every connection from the input file in `bridge.yaml`, so
the check, plan and run steps cover both instances. After a hand edit, pass
`connections.yaml` to `medre config bridge` instead of `connections-2.yaml`.

Use the configured channel, such as `#medre`, as the context. Startup is
bounded by `connect_timeout_seconds`: the adapter registers, authenticates and
joins before it reports healthy, and refuses startup outright when the server
refuses every configured channel.

### Behavior and evidence

Text in configured channels is supported in both directions; the bridge never
relays its own lines back, and private messages, attachments, CTCP (including
`ACTION`), edits, reactions, and history catch-up stay outside this release.
A reply to a message from another transport degrades to inline text: the
relayed line carries an `[replying to: …]` context marker before the body,
inside the same byte budget — the quote yields bytes before truncation so
the body keeps a slice of the budget, stepping aside when it cannot share;
reactions, edits, deletes, and threads stay unsupported.

One outbound delivery is one paced `PRIVMSG` wire line.

A server echo that carries the write's correlation tag and a `msgid` confirms
the handoff as `remote_service`; otherwise the delivery reports
`local_transport` with a note that recipient delivery is unconfirmed — a
local write is not recipient acknowledgement.

A socket loss after a write but before any correlated echo, or a write/drain
failure after native write invocation, leaves the outcome unknown.

MEDRE fences automatic replay (`transient=False`); inspect the server or
recipient before any deliberate replay. Retryable pre-write connection
failures remain retryable; permanent configuration refusals remain permanent.

A refused join degrades health and retries at a bounded rate while the
channels that are still joined keep relaying.

Test both bridge directions from an independent IRC participant.

## Options

| Key                                  | Default               | What it changes                                             | When to touch it          |
| ------------------------------------ | --------------------- | ----------------------------------------------------------- | ------------------------- |
| `channels`                           | _(required)_          | The allowlisted, routable channel spellings                 | Every bridged channel     |
| `server` / `port`                    | _(required)_ / `6697` | TLS network endpoint                                        | Any network               |
| `nickname`                           | `medre`               | Bot nickname, with `fallback_nicknames` behind it           | Collisions on the network |
| `fallback_nicknames`                 | empty                 | Extra nicknames tried when the primary is taken             | Crowded networks          |
| `sasl_mechanism`                     | `PLAIN`               | `PLAIN` (username and password) or `EXTERNAL` (client cert) | Account policy            |
| `sasl_username`                      | empty                 | SASL PLAIN account name (required for PLAIN)                | Every PLAIN deployment    |
| `sasl_password`                      | empty                 | SASL PLAIN secret; supply through the environment override  | Every PLAIN deployment    |
| `tls_client_cert` / `tls_client_key` | empty                 | Client certificate and key pair for SASL EXTERNAL           | EXTERNAL account policy   |
| `connect_timeout_seconds`            | `30.0`                | Bound for registration and the first channel joins          | Slow networks             |
| `reconnect_delay_seconds`            | `5.0`                 | Base of the bounded reconnect and join-retry backoff        | Network-directed pacing   |
| `reconnect_max_delay_seconds`        | `60.0`                | Backoff ceiling                                             | Long outages              |
| `send_pace_seconds`                  | `1.0`                 | Spacing between outbound wire lines                         | Flood thresholds          |
| `send_timeout_seconds`               | `8.0`                 | Bound for a pace slot and the write                         | Slow peers                |
| `echo_window_seconds`                | `5.0`                 | How long a write waits for its correlated echo              | Quiet channels            |
| `max_text_bytes`                     | `400`                 | UTF-8 byte budget inside the 512-byte wire line (50–440)    | Budget tuning             |
| `inbound_queue_size`                 | `100`                 | Adapter-local inbound queue capacity                        | Bursty channels           |
| `origin_label`                       | empty                 | Prefix identifying this origin on the other side            | Labeling in mixed bridges |
| `relay_prefix`                       | composed attribution  | `""` disables the prefix; a template overrides it           | Custom presentation       |

## Known limitations

- The wire line budget bounds the attribution prefix plus body as the
  bridge writes them: the adapter default is 400 bytes, configurable up to
  the 440-byte ceiling it reserves for the longest legal channel. When the
  IRC server relays the line to other members it prepends the sender's
  `nick!user@host` prefix, so with the longest legal nick, user and host
  names an ircd enforcing 512 bytes on relayed lines may cut the tail of a
  ceiling-sized message. Measured intact on ergo 2.7.0 with a 23-character
  nick, a 25-character cloak and the channel `#medre`; a longer nick in the
  same campaign had its tail cut by the server.
- Without a server `msgid` tag, a line's identity is a digest of channel,
  nick, text and timestamp; collision-free deduplication then relies on the
  preserved (millisecond) server-time precision, and two identical lines
  from one nick inside one timestamp quantum admit once. With `msgid`
  (ircd-side, IRCv3) identity is exact. Without either stable fact, each
  arrival receives a fresh identity; replay deduplication is not guaranteed.
- Own-line suppression rests on the active-nickname comparison the client
  performs (case-folded, following nick changes). During the brief window
  between a server-forced nick change and the client observing it, the
  bridge's own echo could be classified as foreign. Correlation is only
  used to confirm a write, not to infer sender identity.
- Per-write echo correlation needs the client-only correlation tag to fit
  the 512-byte wire line. The tag block is 41 bytes; with the longest
  legal channel (50 bytes) and a ceiling-sized body it cannot fit, so the
  line is sent untagged and its delivery confirms as `local_transport`
  (unconfirmed) even though the relay succeeded. Bodies above roughly
  `512 - target - 63` bytes on a channel of `target` bytes deliver without
  per-write correlation.
- A kicked or refused join of one configured channel is retried at a
  bounded rate (the reconnect backoff floor and cap) for as long as the
  connection lives. Startup is the exception: when the server refuses
  every configured channel before registration completes, the adapter
  fails the open permanently with the `refused all configured channel
joins` reason instead of entering the degraded retry state. Delivery
  stays per destination while the retry loop runs: channels that are
  still joined keep relaying, deliveries aimed at the unjoined channel
  are refused transiently, and health reads `degraded` until every
  configured channel is joined again. The bridge is never wedged by a
  single refused join.
- pydle applies the IRCv3 tag unescape table in tag order; values crafted
  with overlapping escapes can decode differently from strict
  implementations (upstream behaviour; the bridge never re-unescapes
  message text).

## Troubleshooting

An authentication or TLS identity failure stops the adapter with an
operator-facing reason instead of retrying; fix the credential or certificate
and start again.

A channel that does not bridge: check that its exact spelling is configured,
that the join was not refused (the adapter logs each refused join and retries
at a bounded rate), and that the network advertises a supported case mapping.

Lines stamped by `server-time` before the bridge started are treated as
history and withheld from live relay, so a server clock lagging the bridge
misclassifies live lines for the length of the skew after start.

Check redaction before sharing logs or a support bundle, as described in the
[optional worked example](#worked-example-optional-a-bidirectional-matrix-route):
the SASL password must not appear.

## Reference

- [Transport
  profile](https://github.com/jeremiah-k/medre/blob/main/docs/spec/transport-profiles/irc.md)
  — the core-side capability contract.
- [Guided
  configuration](https://github.com/jeremiah-k/medre/blob/main/docs/ops/guided-configuration.md)
  — the route builder used to connect two adapters.
- [Matrix/IRC example route](../examples/matrix-irc.yaml) — a complete
  two-adapter route file.
- [Example index](../examples/README.md) — every shipped pairing template
  with the adapters and purpose of each.
