# medre-adapter-irc

The IRC adapter for MEDRE. This repository is a deliberate seed: it
carries the shared family tooling and no adapter code yet.

## Plan

The adapter is a first-party presentation adapter: one bidirectional
plain-text route first, qualified through released MEDRE.

- One IRC network per adapter instance. Receive and send plain text in
  the channels named in the adapter's allowed list, channel traffic
  only, with the family's relay attribution in both directions.
- TLS on every connection. Authentication by SASL PLAIN (username and
  password) or SASL EXTERNAL (client certificate); NickServ
  identification stays out of the first release.
- Negotiate the `sasl`, `message-tags`, `echo-message`, `server-time`,
  `multi-prefix`, `extended-join` and `cap-notify` capabilities; never
  relay the bridge's own lines back; prefer the server timestamp over
  local receive time.
- Respect the IRC line budget when sending, pace outbound traffic, and
  reconnect with bounded backoff; an authentication failure stops the
  adapter with an operator-facing reason instead of retrying.
- The SDK contract target is pydle 1.2.0 (BSD-3-Clause), a dependency-
  free Python IRC client library; wheel installation, resolved Python
  support and the required IRC client methods qualify before any
  adapter code.

Attachments, files, edits, reactions, CTCP, and history catch-up stay
deferred until the channel path is proven.
[pydle](https://codeberg.org/shiz/pydle),
[pydle on PyPI](https://pypi.org/project/pydle/),
[RFC 2812](https://datatracker.ietf.org/doc/html/rfc2812).

## Development

The shared Trunk quality gate is the only tooling active in this seed:

```bash
.trunk/trunk check --fix --all
.trunk/trunk check --all --no-fix --ci
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and the phase gate.
