import os
import pty
import subprocess
import sys
from dataclasses import replace

import pytest

from medre.adapters.irc.config import MAX_TEXT_BYTES_DEFAULT, IrcConfig, channel_key


def test_registration_import_does_not_load_configuration_or_storage():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from importlib.metadata import entry_points

entry = next(ep for ep in entry_points(group="medre.adapters") if ep.name == "irc")
spec = entry.load()()
assert spec.transport == "irc"
assert "medre.adapters.irc.config" not in sys.modules
assert not any(name == "medre.core.storage" or name.startswith("medre.core.storage.")
               for name in sys.modules)
""",
        ],
        check=True,
        timeout=15,
    )


def test_installed_spec_and_fake_are_sdk_free():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from importlib.metadata import entry_points
from medre.config.model import GenericAdapterRuntimeConfig
from medre.testing.fakes import assert_fake_contract
from medre.adapters.irc.plugin import adapter_spec

entry = next(ep for ep in entry_points(group="medre.adapters") if ep.name == "irc")
spec = entry.load()()
sample = spec.sample_config.load()()
runtime = GenericAdapterRuntimeConfig.from_transport_dict(
    "irc_test", dict(sample.config), transport="irc", config_cls=spec.config.load()
)
assert runtime.config.channels == (sample.channel,)
assert spec == adapter_spec()
assert spec.support_secret_fields == ("sasl_password",)
assert_fake_contract(spec)
assert "pydle" not in sys.modules
""",
        ],
        check=True,
        timeout=15,
    )


@pytest.mark.parametrize(
    "channels",
    [
        (),
        (True,),
        ("medre",),
        ("#has space",),
        ("#a,b",),
        ("#:leading",),
        ("#" + "x" * 50),
        ("#medre", "#MEDRE"),
        ("#ok", 42),
        None,
    ],
)
def test_invalid_channels(channels):
    with pytest.raises(ValueError):
        IrcConfig("bridge", "irc.example.org", channels).validate()


def test_max_text_bytes_defaults_to_the_advertised_budget_within_wire_bounds():
    default = IrcConfig("bridge", "irc.example.org", ("#medre",)).validate()
    assert default.max_text_bytes == MAX_TEXT_BYTES_DEFAULT == 400
    for value in (50, 440):
        adjusted = replace(default, max_text_bytes=value).validate()
        assert adjusted.max_text_bytes == value
    for value in (49, 441, 50.5, "400", True):
        with pytest.raises(
            ValueError, match=r"max_text_bytes must be an integer in 50\.\.440"
        ):
            replace(default, max_text_bytes=value).validate()


@pytest.mark.parametrize("channel", ["#medre", "#MEDRE", "#_[a]\\]^{}|~"])
def test_valid_channel_spellings(channel):
    config = IrcConfig("bridge", "irc.example.org", (channel,)).validate()
    assert config.channels == (channel,)


def test_duplicate_channels_are_detected_across_case_folding():
    config = IrcConfig("bridge", "irc.example.org", ("#medre", "#MEDRE"))
    with pytest.raises(ValueError, match="same channel twice"):
        config.validate()


def test_duplicate_channel_error_names_the_pair():
    """The refusal names both spellings and their folded key (T-2)."""
    config = IrcConfig("bridge", "irc.example.org", ("#medre", "#MEDRE"))
    with pytest.raises(ValueError, match=r"#medre and #MEDRE both fold to #medre"):
        config.validate()


def test_channels_colliding_only_under_rfc1459_folding_are_refused():
    """``#a[b]`` folds onto ``#a{b}`` under RFC1459: one channel, not two.

    The ASCII spellings are distinct, but RFC1459 folding (the key every
    allowlist and membership comparison uses) maps ``[`` and ``]`` onto
    ``{`` and ``}``, so configuring both would alias one channel with two
    spellings. Configuration must refuse the pair up front.
    """
    assert channel_key("#a[b]") == channel_key("#a{b}")
    config = IrcConfig("bridge", "irc.example.org", ("#a{b}", "#a[b]"))
    with pytest.raises(ValueError, match="same channel twice"):
        config.validate()


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("#medre", "#medre"),
        ("#MEDRE", "#medre"),
        ("#[\\]^", "#{|}~"),
    ],
)
def test_channel_key_folds_rfc1459(raw, expected):
    assert channel_key(raw) == expected


def test_secrets_are_absent_from_config_repr():
    config = IrcConfig(
        "bridge",
        "irc.example.org",
        ("#medre",),
        sasl_password="example-secret",
        tls_client_key="example-key",
    )
    text = repr(config)
    assert "example-secret" not in text
    assert "example-key" not in text


@pytest.mark.parametrize("mechanism", ["PLAIN", "EXTERNAL"])
def test_configured_sasl_mechanisms_are_accepted(mechanism):
    config = IrcConfig(
        "bridge", "irc.example.org", ("#medre",), sasl_mechanism=mechanism
    ).validate()
    assert config.sasl_mechanism == mechanism


@pytest.mark.parametrize("mechanism", ["nickserv", "plain", "", None])
def test_other_sasl_mechanisms_are_rejected(mechanism):
    with pytest.raises(ValueError, match="sasl_mechanism"):
        IrcConfig(
            "bridge", "irc.example.org", ("#medre",), sasl_mechanism=mechanism
        ).validate()


def test_native_setup_refuses_with_no_provider_prompts_and_no_matrix_leak(tmp_path):
    """IRC declares no native setup prompts or informational journey.

    ``medre config native --transport irc`` must report that cleanly
    (exit 2, no file written) and never render a Matrix journey: the
    removed declaration named ``matrix-irc.yaml``, and any such filename
    in the output would send IRC operators into another transport's
    setup. A pty on stdin skips the interactive-terminal gate so the
    no-prompts refusal itself is observed.
    """
    output = tmp_path / "bridge.yaml"
    master, slave = pty.openpty()
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "medre",
                "config",
                "native",
                "--transport",
                "irc",
                "--adapter-id",
                "irc_bridge",
                "--output",
                str(output),
            ],
            check=False,
            capture_output=True,
            stdin=slave,
            timeout=15,
            text=True,
        )
    finally:
        os.close(master)
        os.close(slave)
    assert result.returncode == 2
    combined = result.stdout + result.stderr
    assert "no provider-declared native setup prompts" in combined
    assert "matrix" not in combined.lower()
    assert not output.exists()


def test_entry_point_loads_without_storage_side_modules_and_resolves_the_declaration():
    """Registration pulls no storage-side modules and core resolves the real declaration.

    R1's measurement: the shipped provider declaration was dead code (core
    resolved ``_UnsupportedDeclaration``) while registration pulled
    ``sqlite3``, ``medre.config.model``, ``medre.maintenance.stopped_declare``
    and ``medre.maintenance.stopped_snapshot`` into every entry-point
    discovery — heavier than the telegram and xmpp siblings. The declaration
    now lives in its own lazily loaded module and registration imports only
    ``medre.adapter_spec``. (``tempfile`` is preloaded by this interpreter's
    startup, so the proof compares modules the load ADDED against a
    pre-discovery baseline.)
    """
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from importlib.metadata import entry_points

FORBIDDEN = (
    "sqlite3",
    "tempfile",
    "medre.config.model",
    "medre.maintenance.stopped_declare",
    "medre.maintenance.stopped_snapshot",
    "medre.adapters.irc.config",
    "medre.core.storage",
)
baseline = frozenset(sys.modules)
entry = next(ep for ep in entry_points(group="medre.adapters") if ep.name == "irc")
spec = entry.load()()
assert spec.transport == "irc"
added = set(sys.modules) - baseline
for name in FORBIDDEN:
    assert name not in added, f"registration imported {name}"
assert "sqlite3" not in sys.modules
assert "pydle" not in sys.modules

from medre.maintenance.stopped_declare import declaration_from_spec

declaration = declaration_from_spec(spec)
assert declaration.provider == "irc"
coverage = declaration.coverage(None, adapter_id="irc")
assert coverage.files == ()
assert coverage.state_class == "stateless_local"
""",
        ],
        check=True,
        timeout=15,
    )


def test_channel_budget_is_utf8_and_folding_is_ascii_only():
    with pytest.raises(ValueError):
        IrcConfig("bridge", "irc.example.org", ("#" + "é" * 25,)).validate()
    cfg = IrcConfig("bridge", "irc.example.org", ("#É", "#é")).validate()
    assert cfg.channels == ("#É", "#é")
    assert not IrcConfig("bridge", "irc.example.org", ("#É",)).is_allowed("#é")
