import subprocess
import sys

import pytest

from medre.adapters.irc.config import IrcConfig, channel_key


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


@pytest.mark.parametrize("channel", ["#medre", "#MEDRE", "#_[a]\\]^{}|~"])
def test_valid_channel_spellings(channel):
    config = IrcConfig("bridge", "irc.example.org", (channel,)).validate()
    assert config.channels == (channel,)


def test_duplicate_channels_are_detected_across_case_folding():
    config = IrcConfig("bridge", "irc.example.org", ("#medre", "#MEDRE"))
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


def test_native_setup_prints_guidance_without_creating_config(tmp_path):
    output = tmp_path / "bridge.yaml"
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
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=15,
        text=True,
    )
    assert "IRC network account and channels" in result.stdout
    assert "medre run --config matrix-irc.yaml" in result.stdout
    assert "Classification: informational_only" in result.stdout
    assert not output.exists()
