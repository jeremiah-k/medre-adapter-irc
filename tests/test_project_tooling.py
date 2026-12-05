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
