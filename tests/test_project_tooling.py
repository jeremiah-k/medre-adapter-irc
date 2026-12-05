"""Committed quality tools and dependency discovery share one policy."""

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_pinact_only_accepts_diagnostic_exit_codes():
    trunk = yaml.safe_load((ROOT / ".trunk/trunk.yaml").read_text())
    pinact = next(
        item for item in trunk["lint"]["definitions"] if item["name"] == "pinact"
    )
    lint = next(command for command in pinact["commands"] if command["name"] == "lint")
    assert lint["success_codes"] == [0, 1, 2]
    assert lint["output"] == "sarif"
    assert "--no-api" in lint["run"]


def test_renovate_extracts_every_annotated_tool_pin():
    trunk = (ROOT / ".trunk/trunk.yaml").read_text()
    config = json.loads((ROOT / "renovate.json").read_text())
    manager = next(
        item
        for item in config["customManagers"]
        if item["managerFilePatterns"] == [r"/^\.trunk/trunk\.yaml$/"]
    )
    # The committed RE2 pattern uses ECMAScript named groups; translate only
    # the group syntax for this lightweight extraction regression.
    pattern = re.sub(r"\(\?<([a-zA-Z]+)>", r"(?P<\1>", manager["matchStrings"][0])
    annotated = [line for line in trunk.splitlines() if "# renovate:" in line]
    assert annotated
    extracted = []
    for line in annotated:
        match = re.search(pattern, line)
        assert match is not None, line
        extracted.append(match.groupdict())
    data = yaml.safe_load(trunk)
    versions = [
        data["cli"]["version"],
        *(source["ref"].removeprefix("v") for source in data["plugins"]["sources"]),
        *(entry.rsplit("@", 1)[1] for entry in data["lint"]["enabled"] if "@" in entry),
    ]
    assert sorted(item["currentValue"] for item in extracted) == sorted(versions)
    assert len({item["depName"] for item in extracted}) == len(versions)
    cli = next(item for item in extracted if item["depName"] == "trunk-cli")
    assert cli["datasource"] == "custom.trunk-cli"
    registry = config["customDatasources"]["trunk-cli"]["defaultRegistryUrlTemplate"]
    assert registry in (ROOT / ".trunk/trunk").read_text()
    assert config["customDatasources"]["trunk-cli"]["format"] == "yaml"


def test_workflow_carries_the_family_ci_contract():
    """The workflow keeps pinned actions and the shared quality gate."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}
    trunk_gate_steps = 0
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            uses = step.get("uses")
            if uses:
                ref = uses.rpartition("@")[2]
                assert re.fullmatch(r"[0-9a-f]{40}", ref), uses
            if uses and uses.partition("@")[0] == "actions/checkout":
                assert step["with"]["persist-credentials"] is False
            if "trunk check --all --no-fix --ci" in step.get("run", ""):
                trunk_gate_steps += 1
    assert trunk_gate_steps >= 1


def test_workflow_leaks_no_medre_namespaced_env_into_cli_commands():
    """The released-core step's test gate stays out of MEDRE's env hygiene.

    A test-only switch must be scoped to the pytest invocation that reads
    it and must live outside the ``MEDRE_`` namespace: medre 0.3.2 refuses
    any unknown ``MEDRE_*`` transport-style variable in the environment
    ("Unsupported transport env variable(s) detected"), so exporting one
    from the step makes the downstream `medre config check` and
    `medre routes plan` exits 2 and the step's own grep assertions fail.
    """
    workflow = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            for name in step.get("env", {}):
                assert not name.startswith("MEDRE_"), (step.get("name"), name)
    released_core = next(
        step
        for job in workflow["jobs"].values()
        for step in job["steps"]
        if step.get("name") == "Qualify released-core routes and example configuration"
    )
    run = released_core["run"]
    # The hard-fail gate travels with the pytest command, not the step.
    assert (
        "IRC_ROUTE_LANE_REQUIRED=1 python -m pytest tests/test_irc_runtime_route.py"
        in run
    )
    # The example-config checks still run and still assert both route legs.
    assert "medre config check --config examples/matrix-irc.yaml" in run
    assert "medre routes plan --config examples/matrix-irc.yaml" in run
    assert run.count("grep -F") == 2


def test_workflow_gives_the_example_check_a_throwaway_credential():
    """The example-config check runs against a runtime-generated sidecar.

    The example config carries no Matrix token, and released core 0.3.2
    fills an empty access_token from the credentials sidecar
    ``$XDG_CONFIG_HOME/medre/credentials/matrix.json`` during validation —
    before environment overrides apply — so on a runner with a clean HOME
    (or a developer with a real sidecar) the check either fails with
    "access_token must be non-empty" or silently validates against the
    developer's own credentials. The step must create a throwaway store
    under ``$RUNNER_TEMP`` with a runtime-generated token and point
    ``XDG_CONFIG_HOME`` at it before ``medre config check`` runs, and must
    never commit a token literal (checkov keeps the workflow clean).
    """
    workflow = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
    released_core = next(
        step
        for job in workflow["jobs"].values()
        for step in job["steps"]
        if step.get("name") == "Qualify released-core routes and example configuration"
    )
    run = released_core["run"]
    config_check_at = run.index("medre config check")
    # The throwaway store is prepared BEFORE the check runs.
    assert 'mkdir -p "$XDG_CONFIG_HOME/medre/credentials"' in run
    assert "export XDG_CONFIG_HOME=" in run
    assert run.index("export XDG_CONFIG_HOME=") < config_check_at
    assert run.index("export XDG_CONFIG_HOME=") < run.index("mkdir -p")
    # The token is generated at run time, never committed as a literal.
    assert "secrets.token_hex" in run
    assert "syt_" in run  # the generated prefix, in the generator expression
    assert run.count("syt_") == 1  # no committed token beyond the prefix
    assert "ACCESS_TOKEN=" not in run  # no placeholder env either
    # The sidecar lives under $RUNNER_TEMP, never a developer store.
    assert 'XDG_CONFIG_HOME="$RUNNER_TEMP/' in run
    # The step-level env stays empty (no MEDRE_* namespace, no secrets).
    assert released_core.get("env", {}) == {}


def test_core_dependency_updates_do_not_raise_an_in_range_floor() -> None:
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / "renovate.json").read_text(encoding="utf-8"))
    rules = [
        rule
        for rule in config["packageRules"]
        if rule.get("matchPackageNames") == ["medre"]
    ]
    assert len(rules) == 1
    assert rules[0]["rangeStrategy"] == "replace"
