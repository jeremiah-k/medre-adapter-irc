# Set up an IRC route

1. Create the network account the bridge will use. Enable SASL on the
   account: PLAIN with a password, or EXTERNAL/CertFP with a client
   certificate. Register or arrange invites for the bridged channels, and
   confirm the network offers the IRCv3 capabilities the bridge asks for
   and uses: `sasl`, `message-tags`, `echo-message`, `server-time`,
   `account-tag`, `multi-prefix`, `extended-join` and `cap-notify` (only
   `sasl` is required; the rest are optional and their absence degrades
   gracefully — without `account-tag`, for example, the account of a
   line's author is not decoded). pydle's stock feature mixins also
   request `account-notify`, `away-notify`, `chghost`, `invite-notify`
   and `userhost-in-names` whenever advertised; relaying does not depend
   on those five, and ergo 2.7.0 ACKed all thirteen.
2. Create a private working directory. Set `ADAPTER_WHEEL` to the absolute
   path of the adapter wheel. To build it from a source checkout, run
   `python -m pip wheel --no-deps --wheel-dir dist .` in that checkout.

   ```sh
   python3.12 -m venv .venv
   . .venv/bin/activate
   python -m pip install "medre==0.3.2" "medre-adapter-matrix==0.3.0" "$ADAPTER_WHEEL"
   ```

3. SASL PLAIN needs both `sasl_username` (public, the example carries it)
   and `sasl_password`. Replace `sasl_username` with the account created in
   step 1. Supply the SASL credential through the environment,
   never in the config file. For SASL PLAIN export
   `MEDRE_ADAPTER__IRC_BRIDGE__SASL_PASSWORD` (the token follows the
   adapter instance name in the route file). For SASL EXTERNAL set
   `sasl_mechanism: EXTERNAL`, `tls_client_cert` and `tls_client_key` in
   the adapter section instead. Both files must form a loadable certificate
   and private-key pair.
   Copy [the example route](../examples/matrix-irc.yaml) into the working
   directory and replace the Matrix homeserver, user, room and the IRC
   server, channel and nickname values. Use an unencrypted Matrix room for
   this example. Channel names are compared case-insensitively with RFC 1459
   folding, but keep the configured spelling in both the allowlist and the
   route. The adapter accepts networks advertising RFC1459 or ASCII case
   mapping (refusing any other advertised mapping) rather than aliasing
   distinct channels; ergo 2.7.0 — the reference deployment for this
   adapter — advertises `CASEMAPPING=ascii`, which is accepted. The IRC
   server's clock must not lag the bridge's clock: a line stamped (by
   server-time) before the bridge started is treated as history and
   withheld from live relay, so a lagging server clock misclassifies live
   lines for the length of the skew after start.
4. Put the Matrix credentials under the bridge's private MEDRE home. Use
   a dedicated Matrix account with access to the room.

   ```sh
   umask 077
   export MEDRE_HOME="$PWD/medre-state"
   export XDG_CONFIG_HOME="$PWD/medre-config"
   medre adapter matrix auth login
   ```

   Enter the Matrix account and password when prompted. If the homeserver
   needs an explicit HTTPS URL, use `--homeserver URL --user MXID --password-stdin`
   and supply the password from a private file or secret manager. The
   command stores the access token and device ID together in the private
   config directory for the runtime to load.

5. Check and start the route from the working directory.

   ```sh
   medre adapters check --config matrix-irc.yaml
   medre config check --config matrix-irc.yaml
   medre routes plan --config matrix-irc.yaml
   medre run --config matrix-irc.yaml
   ```

6. Verify the route with human accounts in both directions. Send a message
   in a channel that is not in the allowlist and confirm nothing is bridged.
   Restart MEDRE and confirm the same lines are not admitted twice; inbound
   identity survives reconnects only when the server preserves its `msgid`
   or a usable server timestamp. The restart regression preserves `msgid`. Stop the IRC connection and confirm the
   adapter reconnects at a bounded rate. Revoke the SASL password,
   disconnect the IRC connection while MEDRE is running, and confirm the adapter stops with an operator-facing reason instead of
   retrying.

Check redaction before sharing logs or a support bundle: search them for
the SASL password and certificate key paths — the password must not appear.

## Known limitations of the first release

- The 440-byte ceiling bounds the attribution prefix plus body as the
  bridge writes them. When the IRC server relays the line to other
  members it prepends the sender's `nick!user@host` prefix, so with the
  longest legal nick, user and host names an ircd enforcing 512 bytes on
  relayed lines may cut the tail of a ceiling-sized message. Measured
  intact on ergo 2.7.0 with a 23-character nick, a 25-character cloak
  and the channel `#medre`; a longer nick in the same campaign had its
  tail cut by the server. The ceiling and the 400-byte default are
  unchanged.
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
