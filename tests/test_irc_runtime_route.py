"""Route-level proof: the real IRC adapter inside the MEDRE runtime.

Drives ``medre.runtime`` end to end — RuntimeBuilder, Router, pipeline,
durable ingress, renderers — with a fake Matrix adapter on one side and
the REAL IRC adapter (real session, real pydle client, production
construction with no injected seams) on the other, against the loopback
fake IRC network. Trust for the fake network's throwaway certificate is
configured through ``SSL_CERT_FILE``, which pydle's
``set_default_verify_paths()`` honours, so the production TLS path is
exercised exactly as deployed.
"""

import asyncio
import os
import pathlib

import pytest
from irc_helpers import (
    FakeIrcServer,
    build_server_tls_context,
    generate_certificate,
    openssl_available,
    wait_until,
)

if not os.environ.get("IRC_ROUTE_LANE_REQUIRED"):
    pytest.importorskip("medre.config.adapters.matrix_runtime")

from medre.config.adapters.matrix_runtime import MatrixRuntimeConfig
from medre.config.model import (
    AdapterConfigSet,
    GenericAdapterRuntimeConfig,
    LoggingConfig,
    RuntimeConfig,
    RuntimeOptions,
    StorageConfig,
)
from medre.config.paths import resolve as resolve_paths
from medre.core.events.kinds import EventKind
from medre.core.events.metadata import EventMetadata, NativeMetadata
from medre.core.routing.models import Route, RouteSource, RouteTarget
from medre.runtime.app import MedreApp, RuntimeState
from medre.runtime.builder import RuntimeBuilder
from msgspec.structs import replace

from medre.adapters.irc.config import IrcConfig

pytestmark = pytest.mark.sdk

CHANNEL = "#medre"
SECRET = "route-only-password-42"


@pytest.fixture
def tls_paths(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    if not openssl_available():
        pytest.skip("openssl CLI is not available for throwaway test certificates")
    cert, key = generate_certificate(tmp_path / "tls")
    # The production client verifies against the system store; the default
    # verify paths honour SSL_CERT_FILE, so the production TLS path trusts
    # exactly this throwaway certificate and nothing else changes.
    monkeypatch.setenv("SSL_CERT_FILE", cert)
    return cert, key


@pytest.fixture
async def server(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username="bridge-account",
        sasl_password=SECRET,
    )
    yield instance
    await instance.stop()


def irc_runtime_config(server) -> GenericAdapterRuntimeConfig:
    return GenericAdapterRuntimeConfig(
        adapter_id="irc_bridge",
        enabled=True,
        adapter_kind="real",
        config=IrcConfig(
            adapter_id="irc_bridge",
            server="127.0.0.1",
            port=server.port,
            channels=(CHANNEL,),
            nickname="medrebot",
            sasl_username="bridge-account",
            sasl_password=SECRET,
            connect_timeout_seconds=10.0,
            echo_window_seconds=1.0,
            send_pace_seconds=0.05,
            send_timeout_seconds=2.0,
        ).validate(),
    )


def make_config(server, *, backend: str = "memory") -> RuntimeConfig:
    return RuntimeConfig(
        runtime=RuntimeOptions(name="irc-route-proof"),
        logging=LoggingConfig(level="WARNING"),
        storage=StorageConfig(backend=backend),
        adapters=AdapterConfigSet(
            groups={
                "matrix": {
                    "mx_src": MatrixRuntimeConfig(
                        adapter_id="mx_src",
                        enabled=True,
                        adapter_kind="fake",
                    )
                },
                "irc": {"irc_bridge": irc_runtime_config(server)},
            }
        ),
    )


def matrix_to_irc_route() -> Route:
    return Route(
        id="mx-to-irc",
        source=RouteSource(
            adapter="mx_src",
            event_kinds=(EventKind.MESSAGE_TEXT,),
            channel=None,
        ),
        targets=[RouteTarget(adapter="irc_bridge", channel=CHANNEL)],
    )


def irc_to_matrix_route() -> Route:
    return Route(
        id="irc-to-mx",
        source=RouteSource(
            adapter="irc_bridge",
            event_kinds=(EventKind.MESSAGE_TEXT,),
            channel=CHANNEL,
        ),
        targets=[RouteTarget(adapter="mx_src")],
    )


async def start_app(server, tls_paths, *, backend: str = "memory") -> MedreApp:
    paths = resolve_paths()
    builder = RuntimeBuilder(make_config(server, backend=backend), paths)
    app = builder.build()
    await app.start()
    return app


async def wait_running(app: MedreApp) -> None:
    await wait_until(
        lambda: app.state is RuntimeState.RUNNING
        and "irc_bridge" in app.started_adapter_ids,
        timeout=15.0,
    )


async def wait_irc_healthy(app: MedreApp) -> None:
    """Await until the IRC adapter reports healthy (async health probe)."""
    irc = app.adapters["irc_bridge"]
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15.0
    while True:
        info = await irc.health_check()
        if info.health == "healthy":
            return
        if loop.time() >= deadline:
            raise TimeoutError(f"IRC adapter never became healthy: {info.health}")
        await asyncio.sleep(0.05)


async def test_route_message_each_way_through_the_runtime(server, tls_paths):
    """One message each way through the real runtime, and the exact prefix.

    The fake Matrix adapter publishes into durable ingress; the pipeline
    renders for the IRC target and the real session/client writes the
    PRIVMSG. An IRC channel line is admitted through the runtime's
    durable ingress, routed back and delivered to the fake Matrix
    adapter. The attribution prefix core composes today is recorded in
    the assertions: released medre 0.3.2 carries no IR origin code, so
    the untagged form appears.
    """
    app = await start_app(server, tls_paths)
    try:
        await wait_running(app)
        await wait_irc_healthy(app)
        app.router.add_route(matrix_to_irc_route())
        app.router.add_route(irc_to_matrix_route())

        mx = app.adapters["mx_src"]
        event = mx.make_event("hello from matrix", event_kind=EventKind.MESSAGE_TEXT)
        event = replace(
            event,
            metadata=EventMetadata(
                native=NativeMetadata(
                    data={
                        "matrix": {
                            "schema_version": 1,
                            "sender": "@river:example.org",
                            "sender_display_name": "River",
                        }
                    }
                )
            ),
        )
        await mx.simulate_inbound(event)
        await wait_until(
            lambda: len(
                [
                    line
                    for line in server.received
                    if "PRIVMSG" in line and "hello from matrix" in line
                ]
            )
            >= 1,
            timeout=10.0,
        )
        outbound = [
            line
            for line in server.received
            if "PRIVMSG" in line and "hello from matrix" in line
        ]
        assert len(outbound) == 1  # exactly one wire line per delivery
        line = (
            outbound[0].split(" ", 1)[1] if outbound[0].startswith("@") else outbound[0]
        )
        assert line == f"PRIVMSG {CHANNEL} :[MA] River: hello from matrix"

        await server.send_privmsg(CHANNEL, "river", "hello from irc")
        await wait_until(lambda: len(mx.delivered_payloads) >= 1, timeout=10.0)
        delivered = mx.delivered_payloads[0]
        rendered = str(delivered.payload)
        # A body-only check would pass even if rendering dropped the relay
        # attribution: require the sender to survive in the payload too.
        assert "hello from irc" in rendered
        assert "river" in rendered, rendered
        print("IRC TO MATRIX PAYLOAD:", rendered, flush=True)
        # Exactly one admission crossed the durable seam for that line.
        assert len(mx.delivered_payloads) == 1
    finally:
        await app.stop()
        assert app.state is RuntimeState.STOPPED


async def test_restart_against_the_same_sqlite_store_admits_no_duplicates(
    server, tls_paths, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
):
    """A replayed wire line across a runtime restart admits nothing twice."""
    monkeypatch.setenv("MEDRE_HOME", str(tmp_path / "medre-home"))
    replay_line: str | None = None

    app = await start_app(server, tls_paths, backend="sqlite")
    try:
        await wait_running(app)
        await wait_irc_healthy(app)
        app.router.add_route(irc_to_matrix_route())
        await server.send_privmsg(CHANNEL, "river", "identity line")
        mx = app.adapters["mx_src"]
        await wait_until(lambda: len(mx.delivered_payloads) >= 1, timeout=10.0)
        replay_line = next(
            item
            for item in server.sent
            if item.endswith(f"PRIVMSG {CHANNEL} :identity line")
        )
    finally:
        await app.stop()
        assert app.state is RuntimeState.STOPPED

    second = await start_app(server, tls_paths, backend="sqlite")
    try:
        await wait_running(second)
        await wait_irc_healthy(second)
        second.router.add_route(irc_to_matrix_route())
        mx = second.adapters["mx_src"]
        # The network replays the identical line (same msgid tag): the
        # durable store from the first run already holds that identity, so
        # the replay must admit nothing (this fresh fake stays at zero).
        assert replay_line is not None
        irc = second.adapters["irc_bridge"]
        ctx = irc.ctx
        assert ctx is not None and ctx.admit_inbound is not None
        admit = ctx.admit_inbound
        observed = []

        async def observe(event, provenance, attachment=None):
            result = await admit(event, provenance, attachment=attachment)
            observed.append(result)
            return result

        ctx.admit_inbound = observe
        await server.send_line(replay_line)
        await wait_until(lambda: len(observed) == 1)
        assert observed[0].duplicate
        assert len(mx.delivered_payloads) == 0  # nothing admitted twice
        # A fresh line still flows after the restart.
        await server.send_privmsg(CHANNEL, "river", "fresh after restart")
        await wait_until(lambda: len(mx.delivered_payloads) >= 1, timeout=10.0)
        assert len(mx.delivered_payloads) == 1
        assert "fresh after restart" in str(mx.delivered_payloads[0])
    finally:
        await second.stop()
        assert second.state is RuntimeState.STOPPED
