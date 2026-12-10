"""Declarative entry point for the IRC adapter (registration stays light)."""

from medre.adapter_spec import (
    AdapterSample,
    AdapterSpec,
    NativeSetupInstructions,
    NativeSetupStep,
    SymbolRef,
)


def sample_config() -> AdapterSample:
    from .config import SAMPLE_CHANNEL

    return AdapterSample(
        config={"server": "irc.example.org", "channels": [SAMPLE_CHANNEL]},
        channel=SAMPLE_CHANNEL,
    )


def adapter_spec() -> AdapterSpec:
    package = "medre.adapters.irc"
    return AdapterSpec(
        transport="irc",
        # Declared literally; reading the core constant would hide API mismatches.
        api_version=1,
        config=SymbolRef(f"{package}.config", "IrcConfig"),
        runtime_config=None,
        adapter=SymbolRef(f"{package}.adapter", "IrcAdapter"),
        fake_adapter=SymbolRef(f"{package}.fake", "FakeIrcAdapter"),
        renderer_factory=SymbolRef(f"{package}.renderer", "build_irc_renderer"),
        dependency_probe=None,
        distribution="pydle",
        import_names=("pydle",),
        sdk_import_roots=("pydle", "puresasl"),
        native_namespace_reader=SymbolRef(f"{package}.events", "namespace"),
        versioned_namespace_reader=SymbolRef(f"{package}.events", "versioned"),
        attribution_projector=SymbolRef(f"{package}.events", "attribution"),
        native_setup_instructions=NativeSetupInstructions(
            title="IRC network account and channels",
            summary=(
                "Register a network account, enable SASL (PLAIN with a "
                "password, or EXTERNAL with a client certificate) and invite "
                "or register the bridged channels. Supply the SASL password "
                "through the bridge's environment and the client certificate "
                "paths in the adapter config."
            ),
            steps=(
                NativeSetupStep(
                    "medre run --config matrix-irc.yaml",
                    "Start the route after following the adapter setup guide and checking the configuration.",
                    "Verify the route with a text message from each side.",
                ),
            ),
        ),
        sample_config=SymbolRef(f"{package}.plugin", "sample_config"),
        stopped_state_declaration=SymbolRef(
            f"{package}.stopped_declaration", "declaration"
        ),
        support_endpoint_fields=(
            "server",
            "port",
            "channels",
            "nickname",
            "sasl_username",
            "tls_client_cert",
        ),
        support_secret_fields=("sasl_password",),
    )
