# Runtime dependency licenses

The `LICENSE` in this repository covers original MEDRE-authored adapter code
(MIT). It does not change the license of imported SDK code.

This is the dependency pin-disclosure ledger: it tracks every runtime
dependency at the version pinned in `pyproject.toml`, plus any backend the
adapter ships or drives. The Python package does not exist yet, so there are
no Python pins to disclose; each dependency gets an entry here when
`pyproject.toml` first pins it. The SDK contract target recorded in the
README (pydle) gains its entry at that point.

- Check the full resolved environment and retain any required third-party
  notices when packaging a deployment.

See [MEDRE licensing](https://github.com/jeremiah-k/medre/blob/main/docs/dev/licensing.md).
