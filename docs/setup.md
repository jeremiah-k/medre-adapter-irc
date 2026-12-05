# Set up an IRC route

1. Create the network account the bridge will use. Enable SASL on the
   account: PLAIN with a password, or EXTERNAL/CertFP with a client
   certificate. Register or arrange invites for the bridged channels, and
   confirm the network offers the IRCv3 capabilities the bridge negotiates:
   `sasl`, `message-tags`, `echo-message`, `server-time`, `multi-prefix`,
   `extended-join` and `cap-notify`.
2. Create a private working directory. Set `ADAPTER_WHEEL` to the absolute
   path of the adapter wheel. To build it from a source checkout, run
   `python -m pip wheel --no-deps --wheel-dir dist .` in that checkout.

   ```sh
   python3.12 -m venv .venv
   . .venv/bin/activate
   python -m pip install "medre==0.3.2" "medre-adapter-matrix==0.3.2" "$ADAPTER_WHEEL"
   ```

3. SASL PLAIN needs both `sasl_username` (public, the example carries it)
   and `sasl_password`. Supply the SASL credential through the environment,
   never in the config file. For SASL PLAIN export
   `MEDRE_ADAPTER__IRC_BRIDGE__SASL_PASSWORD` (the token follows the
   adapter instance name in the route file). For SASL EXTERNAL set
   `tls_client_cert` and `tls_client_key` in the adapter section instead.
   Copy [the example route](../examples/matrix-irc.yaml) into the working
   directory and replace the Matrix homeserver, user, room and the IRC
   server, channel and nickname values. Use an unencrypted Matrix room for
   this example. Channel names are compared case-insensitively with RFC 1459
   folding, but keep the configured spelling in both the allowlist and the
   route.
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
   identity survives reconnects through the server `msgid` tag or a
   deterministic digest of the line. Stop the IRC connection and confirm the
   adapter reconnects at a bounded rate. Revoke the SASL password and
   confirm the adapter stops with an operator-facing reason instead of
   retrying.

Check redaction before sharing logs or a support bundle: search them for
the SASL password and certificate key paths — the password must not appear.
