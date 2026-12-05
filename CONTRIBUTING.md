# Development

## Phase gate before adapter code

This repository stays a seed until the IRC contract qualifies:

- pydle 1.2.0 installs from wheels with resolved Python support and the
  required IRC client methods (TLS, SASL PLAIN and SASL EXTERNAL,
  capability negotiation, plain-text channel messages),
- one bidirectional plain-text route is proven in explicitly allowed
  channels on one network, and
- qualification runs through released MEDRE, not a local overlay alone.

Attachments, files, edits, reactions, CTCP, and history catch-up stay
deferred until the channel path is green.

## Quality gate

Use the committed launcher for formatting and linting:

```bash
.trunk/trunk check --fix --all
.trunk/trunk check --all --no-fix --ci
```

CI runs the same all-file check. Run `.trunk/trunk upgrade` only for an
intentional toolchain refresh; inspect the pin changes, then rerun both
checks. Tool versions are owned by `.trunk/trunk.yaml`; Python policy
will be owned by `pyproject.toml` once the package exists. Renovate
tracks the inline upstream-source annotations on external pins;
preserve them when editing. Local `.zcode/`, `.core/`, reports and
caches stay out of Git.

## When adapter code arrives

Adapter tests run against a MEDRE source checkout and its locked uv
development environment, like the other adapters in this family:

```bash
uv sync --project ../medre --locked --extra dev
uv run --project ../medre --no-sync medre dev sync --project ../medre --no-sdk irc --editable irc=.
uv run --project ../medre --no-sync medre dev test --project ../medre --editable irc=. irc -- -q
```

Adjust `../medre` to the core checkout location. Select native SDK,
service, soak and hardware tiers explicitly; a local default run is not
service qualification. Every runtime change includes its specification,
schema and test updates in the same change; PR descriptions carry
behavior, compatibility, validation and release impact.
