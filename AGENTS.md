# Repository guidelines

Runtime code lives under `src/medre/adapters/irc`. Keep configuration,
entry-point discovery, the fake, and every shared module independent of
pydle: only the client module may import the SDK. Platform behavior belongs
to the SDK-marked tests against the local fake server, not to ad-hoc
network runs. Read [CONTRIBUTING.md](CONTRIBUTING.md) for package tests and
release validation.

Use the committed executable launcher for quality checks:

```bash
.trunk/trunk check --fix --all
.trunk/trunk check --all --no-fix --ci
```

Run `.trunk/trunk upgrade` when refreshing tools, then fix and check before
committing. Python policy lives in `pyproject.toml`, and tool versions live
in `.trunk/trunk.yaml`. Preserve published schema bytes and upstream
launcher bytes.

Test lanes: the SDK-free lane (`python -m pytest -m "not sdk"`) must pass in
an environment without pydle — importing the plugin, config, renderer, fake
or session must never import it. The `sdk` marker runs only in an
environment with `pydle[sasl]==1.2.0`, offline against the local fake IRC
server in `tests/irc_helpers/`.

SASL passwords, server passwords, and client-certificate private keys reach
the adapter through `MEDRE_ADAPTER__<TOKEN>__<FIELD>` environment overrides
and never enter Git; redact secrets and sanitize SDK exceptions, tracebacks
and wire instrumentation before they reach diagnostics. Logs and error
echoes must not carry passwords, certificate keys, or full connection
strings with credentials. Keep identities, local state, `.zcode/`, `.core/`
and generated reports outside Git. Keep each commit focused on one concern.
