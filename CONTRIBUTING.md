# Development

## Scope and qualification

The adapter supports authenticated TLS channel text. The released-wheel
qualification owns the pydle boundary; attachments, private messages, CTCP
and history catch-up remain out of scope.

## Quality gate

Use the committed launcher for formatting and linting:

```bash
.trunk/trunk check --fix --all
.trunk/trunk check --all --no-fix --ci
```

CI runs the same all-file check. Run `.trunk/trunk upgrade` only for an
intentional toolchain refresh; inspect the pin changes, then rerun both
checks. Tool versions are owned by `.trunk/trunk.yaml`; Python policy
is owned by `pyproject.toml`. Renovate
tracks the inline upstream-source annotations on external pins;
preserve them when editing. Local `.zcode/`, `.core/`, reports and
caches stay out of Git.

## Released-wheel tests

Use a clean environment for each supported interpreter (3.11–3.15).
Build and install without the SDK first, then qualify the pinned SDK:

```bash
python -m pip wheel --no-deps --wheel-dir dist .
python -m pip install 'medre==0.3.2' 'pytest==9.2.0' 'pytest-asyncio==1.5.0' 'pytest-timeout==2.4.0'
python -m pip install --no-deps dist/*.whl
python -m pytest -m 'not sdk'
python -m pip install 'pydle[sasl]==1.2.0' dist/*.whl
python -m pip check
openssl version
python -m pytest -m sdk
```

On Python 3.13, additionally install `medre-adapter-matrix==0.3.5` with
`medre==0.3.2`, set `IRC_ROUTE_LANE_REQUIRED=1` for the pytest command
only, and run `python -m pytest tests/test_irc_runtime_route.py`. This
exercises both route legs and SQLite restart admission. Check the example
with `medre config check --config examples/matrix-irc.yaml` and
`medre routes plan --config examples/matrix-irc.yaml`. Run them with no
transport-prefixed variables (`MEDRE_IRC_*`, `MEDRE_MATRIX_*`, and similar)
in the environment, which medre refuses outright; core applies recognized
variables such as `MEDRE_DB_PATH` and ignores unknown `MEDRE_*` names, so
run the two checks with those overrides unset as well. The
example carries no Matrix token, and released core fills an empty
`access_token` from `$XDG_CONFIG_HOME/medre/credentials/matrix.json`
during validation — before environment overrides apply — so run the two
example checks with `XDG_CONFIG_HOME` pointing at a throwaway store whose
sidecar carries a generated token, exactly as the CI step does. A clean
`HOME` or an empty `XDG_CONFIG_HOME` leaves no sidecar to fill the token,
and released core refuses the empty result, so only the throwaway-sidecar
procedure passes; anything else either fails the check or silently runs
it against your own Matrix credential store.

Before release, qualify both directions against a real TLS IRC service
with an independent recipient, including the negotiated echo contract,
reconnect, shutdown, and support-bundle redaction. Record actual tested
versions and evidence; SDK-free tests are not service qualification.
