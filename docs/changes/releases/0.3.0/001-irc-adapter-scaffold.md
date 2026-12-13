# IRC adapter scaffold and shared modules

- Add the `medre.adapters.irc` package: declarative plugin entry point,
  `IrcConfig`, canonical event mapping, frozen session-client seams,
  capability profile, relay attribution renderer, network-free fake, and
  the `IrcSession` public surface.
- First-release limits: channel traffic only, one wire line per delivery
  with truncation to the byte budget and no splitting, TLS on every
  connection, SASL PLAIN or SASL EXTERNAL. Private messages, attachments,
  edits, reactions, CTCP and history catch-up are deferred.
- Runtime dependencies are `medre>=0.3.2` and `pydle[sasl]==1.2.0`.
- CI runs the SDK-free lane (`pytest -m "not sdk"` with released medre and
  no SDK installed) and the sdk lane against pydle 1.2.0.
