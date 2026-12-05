"""Declarative entry point and stopped-state declaration for the IRC adapter."""

from medre.adapter_spec import (
    ADAPTER_API_VERSION,
    AdapterSample,
    AdapterSpec,
    NativeSetupInstructions,
    NativeSetupStep,
    SymbolRef,
)
from medre.maintenance.stopped_declare import (
    LocalExclusion,
    ProviderCoverage,
    StoppedStateDeclaration,
    declared,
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
        api_version=ADAPTER_API_VERSION,
        config=SymbolRef(f"{package}.config", "IrcConfig"),
        runtime_config=None,
        adapter=SymbolRef(f"{package}.adapter", "IrcAdapter"),
        fake_adapter=SymbolRef(f"{package}.fake", "FakeIrcAdapter"),
        renderer_factory=SymbolRef(f"{package}.renderer", "build_irc_renderer"),
        dependency_probe=None,
        distribution="pydle",
        import_names=("pydle",),
        sdk_import_roots=("pydle", "pure_sasl"),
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


_NOTES = (
    "no local state exists to capture; the SASL credential lives in "
    "configuration or an environment override and is never selected by a "
    "state snapshot",
    "another host may connect with the same account concurrently; the IRC "
    "server enforces its own nickname and connection rules and they are not "
    "an exclusive installation ownership lock",
)


class IrcStoppedState:
    """Provider-owned declaration of one configured IRC network account."""

    provider = "irc"

    def coverage(self, config: object, *, adapter_id: str) -> ProviderCoverage:
        """Declare the honest stateless representation with zero files."""
        return declared(
            provider=self.provider,
            adapter_id=adapter_id,
            files=(),
            state_class="stateless_local",
            notes=_NOTES,
        )

    def local_exclusion(self, config: object, *, adapter_id: str) -> LocalExclusion:
        """Report that nothing local can exclude another host's session."""
        return LocalExclusion(
            self.provider,
            note=(
                "no local state and no local ownership primitive exist; server "
                "nickname and connection rules do not prove exclusive account use"
            ),
        )


def declaration() -> StoppedStateDeclaration:
    """Return the provider-owned declaration for stopped-state planning."""
    return IrcStoppedState()
