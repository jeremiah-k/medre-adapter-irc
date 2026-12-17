# Bridge configuration examples

This directory holds ready-to-use route templates that pair the IRC
adapter with other MEDRE transports. Each file is a complete
configuration: copy it into a private working directory, replace the
placeholder hosts, rooms, channels, and IDs with your own values, supply
the credentials each adapter expects, and check the result before
starting MEDRE:

```sh
medre config check --config <copied-example>.yaml
medre routes plan --config <copied-example>.yaml
medre run --config <copied-example>.yaml
```

No template contains secrets or tokens. The IRC SASL password reaches
the adapter through the `MEDRE_ADAPTER__IRC_BRIDGE__SASL_PASSWORD`
environment override, and other adapters take their credentials through
their own environment overrides or setup commands; see the
[IRC setup guide](../docs/setup.md) and each partner adapter's guide
linked below.

Every route in every template is bidirectional, and each pair of
adapters in a file gets its own route, so any two transports in one file
can talk to each other. Keep the configured IRC channel spelling
consistent between the `channels` allowlist and every route that names
it.

## Choosing a template

Start from a two-adapter pairing that matches the transport on the other
end, or from a multi-adapter file when one runtime serves several
conversations at once.

### Mesh and off-grid transports

| Example                                    | Adapters         | Purpose                                               |
| ------------------------------------------ | ---------------- | ----------------------------------------------------- |
| [meshtastic-irc.yaml](meshtastic-irc.yaml) | Meshtastic + IRC | Carry a Meshtastic radio channel into an IRC channel. |
| [meshcore-irc.yaml](meshcore-irc.yaml)     | MeshCore + IRC   | Carry a MeshCore radio channel into an IRC channel.   |
| [bitchat-irc.yaml](bitchat-irc.yaml)       | Bitchat + IRC    | Carry a Bitchat room into an IRC channel.             |
| [lxmf-irc.yaml](lxmf-irc.yaml)             | LXMF + IRC       | Carry an LXMF destination into an IRC channel.        |

### Privacy-focused chat transports

| Example                            | Adapters     | Purpose                                                    |
| ---------------------------------- | ------------ | ---------------------------------------------------------- |
| [matrix-irc.yaml](matrix-irc.yaml) | Matrix + IRC | Pair a Matrix room with an IRC channel (unencrypted room). |
| [irc-xmpp.yaml](irc-xmpp.yaml)     | IRC + XMPP   | Pair an IRC channel with an XMPP conference room.          |

### Multi-adapter reference configurations

| Example                                                                                    | Adapters                                       | Purpose                                                      |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------ |
| [meshtastic-meshcore-irc.yaml](meshtastic-meshcore-irc.yaml)                               | Meshtastic + MeshCore + IRC                    | Bridge two radio networks and an IRC channel in one runtime. |
| [meshtastic-meshcore-bitchat-irc.yaml](meshtastic-meshcore-bitchat-irc.yaml)               | Meshtastic + MeshCore + Bitchat + IRC          | Bridge two radio networks, Bitchat, and an IRC channel.      |
| [matrix-meshtastic-meshcore-bitchat-irc.yaml](matrix-meshtastic-meshcore-bitchat-irc.yaml) | Matrix + Meshtastic + MeshCore + Bitchat + IRC | Five transports, ten routes, every pair bridged.             |
| [meshtastic-meshcore-bitchat-lxmf-irc.yaml](meshtastic-meshcore-bitchat-lxmf-irc.yaml)     | Meshtastic + MeshCore + Bitchat + LXMF + IRC   | Five transports, ten routes, every pair bridged.             |

## Template notes

**Bitchat.** The Bitchat adapter currently runs through a temporary
LitChat 0.2.0 headless backend, invoked through `backend_command` in the
`nearby` instance, on a Linux host with BlueZ. Bitchat support is in
development; adjust the backend command to match your installation.

**Matrix.** The Matrix templates set `encryption_mode: plaintext` for
simplicity. For encrypted rooms, follow the
[Matrix adapter setup guide](https://github.com/jeremiah-k/medre-adapter-matrix/blob/main/docs/setup.md)
and use `e2ee_required` instead of `plaintext`.

## Related documentation

- [MEDRE IRC adapter](../README.md) — overview, capabilities, and
  install steps.
- [IRC setup guide](../docs/setup.md) — network account, SASL
  configuration, and the guided two-adapter flow.
- Partner adapters:
  [Matrix](https://github.com/jeremiah-k/medre-adapter-matrix),
  [Meshtastic](https://github.com/jeremiah-k/medre-adapter-meshtastic),
  [MeshCore](https://github.com/jeremiah-k/medre-adapter-meshcore),
  [Bitchat](https://github.com/jeremiah-k/medre-adapter-bitchat),
  [LXMF](https://github.com/jeremiah-k/medre-adapter-lxmf),
  [XMPP](https://github.com/jeremiah-k/medre-adapter-xmpp).
