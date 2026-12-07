"""End-to-end proof: real adapter + real session + real client, one fake network.

Every scenario drives the whole stack —
:class:`~medre.adapters.irc.adapter.IrcAdapter` →
:class:`~medre.adapters.irc.session.IrcSession` →
:class:`~medre.adapters.irc.client.IrcClient` — against the loopback fake IRC
network in :mod:`tests.irc_helpers`, offline only. The client TLS factory seam
is injected through the session's ``connection_factory`` argument; scenarios
that must prove the production construction path (system trust store) omit the
factory entirely. Collectable without pydle: the client import happens behind
``importorskip``.
"""

import asyncio
import base64
import dataclasses
import functools
import json
import logging
import pathlib
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from irc_helpers import (
    FakeIrcServer,
    build_server_tls_context,
    client_tls_context_factory,
    generate_certificate,
    openssl_available,
    wait_until,
)
from medre.core.contracts import (
    AdapterPermanentError,
    AdapterSendError,
    DuplicateEventError,
)
from medre.core.contracts.adapter import AdapterContext
from medre.core.rendering.renderer import RenderingContext, RenderingResult

from medre.adapters.irc.adapter import IrcAdapter
from medre.adapters.irc.config import IrcConfig
from medre.adapters.irc.protocols import OutboundLine
from medre.adapters.irc.session import IrcSession

pytestmark = pytest.mark.sdk

#: Distinctive credential for the leak proofs; never a real secret.
SECRET = "e2e-only-password-777"
NICK = "medrebot"
FALLBACK_NICK = "medrebot2"
USER = "bridge-account"
CHANNEL = "#medre"
SASL_WORDING = "IRC SASL authentication failed; check sasl_username and sasl_password"
NO_SASL_WORDING = (
    "IRC server does not offer SASL; refusing to connect without authentication"
)
TLS_WORDING = (
    "IRC TLS certificate verification failed; check the server certificate "
    "or CA bundle"
)
NO_ECHO_NOTE = (
    "no correlated IRC echo with a message ID; recipient delivery is unconfirmed"
)


def _load_client():
    """Import the client (and thus pydle) only where pydle is installed."""
    pytest.importorskip("pydle")
    pytest.importorskip("puresasl")
    from medre.adapters.irc import client

    return client


class AdmissionSink:
    """``ctx.admit_inbound`` double mirroring core's durable dedup.

    Records ``(event, provenance)``, returns a created
    :class:`AdmissionResult` and raises :class:`DuplicateEventError` for
    an ``event_id`` it has already accepted — the two shapes core's
    durable seam can answer with. ``entered`` counts admissions that
    started, so a test can observe the in-flight line before stopping the
    stack.
    """

    def __init__(self) -> None:
        self.events: list[object] = []
        self.provenances: list[str] = []
        self._seen: set[str] = set()
        self.gate: asyncio.Event | None = None
        self.entered = 0

    async def __call__(self, event, provenance, attachment=None):
        self.entered += 1
        if self.gate is not None:
            await self.gate.wait()
        if event.event_id in self._seen:
            raise DuplicateEventError(event.event_id)
        self._seen.add(event.event_id)
        self.events.append(event)
        self.provenances.append(provenance)
        from medre.core.ingress.types import AdmissionResult

        return AdmissionResult(
            event_id=event.event_id,
            created=True,
            provenance=provenance,
            work_status="pending",
        )

    async def wait(self, count: int, timeout: float = 4.0) -> None:
        await wait_until(lambda: len(self.events) >= count, timeout=timeout)


@pytest.fixture
def tls_paths(tmp_path: pathlib.Path):
    if not openssl_available():
        pytest.skip("openssl CLI is not available for throwaway test certificates")
    return generate_certificate(tmp_path / "tls")


@pytest.fixture
async def server(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
    )
    yield instance
    await instance.stop()


def make_config(server, **overrides) -> IrcConfig:
    values: dict[str, object] = {
        "adapter_id": "irc-e2e",
        "server": "127.0.0.1",
        "port": server.port,
        "channels": (CHANNEL,),
        "nickname": NICK,
        "fallback_nicknames": (FALLBACK_NICK,),
        "sasl_mechanism": "PLAIN",
        "sasl_username": USER,
        "sasl_password": SECRET,
        "connect_timeout_seconds": 5.0,
        "echo_window_seconds": 1.0,
        "send_pace_seconds": 0.05,
        "send_timeout_seconds": 2.0,
        "reconnect_delay_seconds": 0.2,
        "reconnect_max_delay_seconds": 0.5,
    }
    values.update(overrides)
    return IrcConfig(**values)


class Stack:
    """One wired adapter lifetime plus its context, sink and server."""

    def __init__(self, adapter, ctx, config, sink, server) -> None:
        self.adapter = adapter
        self.ctx = ctx
        self.config = config
        self.sink = sink
        self.server = server

    def session(self):
        return self.adapter._session

    def reconnects(self) -> int:
        session = self.adapter._session
        return session.reconnects if session is not None else 0


def build_stack(
    server,
    tls_paths,
    *,
    sink: AdmissionSink | None = None,
    production_client: bool = False,
    **overrides,
) -> Stack:
    """Wire adapter → session → real client; ``production_client`` skips the seam."""
    config = make_config(server, **overrides)
    session_factory = None
    if not production_client:
        module = _load_client()
        factory = client_tls_context_factory(tls_paths[0])
        session_factory = functools.partial(
            IrcSession,
            connection_factory=functools.partial(
                module.IrcClient, tls_context_factory=factory
            ),
        )
    adapter = IrcAdapter(config, session_factory=session_factory)
    sink = sink if sink is not None else AdmissionSink()

    async def publish(event) -> None:  # pragma: no cover - durable path is used
        raise AssertionError("publish_inbound must not be used by the IRC adapter")

    ctx = AdapterContext(
        adapter_id=config.adapter_id,
        publish_inbound=publish,
        logger=logging.getLogger("irc-e2e"),
        clock=lambda: datetime.now(UTC),
        shutdown_event=asyncio.Event(),
        admit_inbound=sink,
    )
    return Stack(adapter, ctx, config, sink, server)


@pytest.fixture
async def stack(server, tls_paths):
    built = build_stack(server, tls_paths)
    try:
        yield built
    finally:
        await built.adapter.stop(5.0)


def rendered(text: str, target: str = CHANNEL) -> RenderingResult:
    return RenderingResult(
        f"rendered-{uuid4().hex}", "irc-e2e", target, {"text": text}, {}
    )


async def health_becomes(stack: Stack, expected: str, timeout: float = 5.0) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    observed = "unknown"
    while True:
        observed = (await stack.adapter.health_check()).health
        if observed == expected:
            return observed
        if loop.time() >= deadline:
            raise TimeoutError(f"health stayed {observed}, never {expected}")
        await asyncio.sleep(0.02)


async def healthy_within(stack: Stack, timeout: float = 5.0) -> str:
    return await health_becomes(stack, "healthy", timeout)


async def assert_stack_settled(*servers) -> None:
    """No asyncio task outlives the stack; every server socket is closing."""

    def server_sockets_closed() -> bool:
        return all(
            connection.writer.transport.is_closing()
            for instance in servers
            for connection in instance.connections
        )

    await wait_until(server_sockets_closed, timeout=3.0)
    tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
    for _ in range(100):
        if not tasks:
            break
        await asyncio.sleep(0.02)
        tasks = [
            task for task in asyncio.all_tasks() if task is not asyncio.current_task()
        ]
    assert not tasks, f"leftover asyncio tasks: {[task.get_name() for task in tasks]}"


def client_privmsgs(server) -> list[str]:
    """Wire lines the CLIENT sent as PRIVMSG (server echoes carry a nick! prefix)."""
    found = []
    for line in server.received:
        rest = line.partition(" ")[2] if line.startswith("@") else line
        if rest.startswith("PRIVMSG"):
            found.append(line)
    return found


# ---------------------------------------------------------------------------
# Scenario 1: start → ACTIVE → admit exactly once
# ---------------------------------------------------------------------------


async def test_start_reaches_active_and_admits_live_once(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    await stack.server.send_privmsg(CHANNEL, "river", "hello from the far side")
    await stack.sink.wait(1)
    (event,) = stack.sink.events
    assert stack.sink.provenances == ["live"]
    assert event.payload["text"] == "hello from the far side"
    assert event.source_adapter == "irc-e2e"
    assert event.source_channel_id == CHANNEL
    native = event.metadata.native.data["irc"]
    assert native["author_id"] == "river"
    assert native["account"] == "someone"
    assert "msg-" in event.event_id
    info = await stack.adapter.health_check()
    assert info.health == "healthy"


# ---------------------------------------------------------------------------
# Scenario 2: echo-confirmed delivery quotes the server's msgid
# ---------------------------------------------------------------------------


async def test_deliver_is_echo_confirmed_with_server_msgid(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    result = await stack.adapter.deliver(rendered("ping from core"))
    assert result.confirmation_level == "remote_service"
    assert result.native_channel_id == CHANNEL
    echo = stack.server.sent[-1]
    wire_msgid = echo.split("msgid=", 1)[1].split(";", 1)[0].split(" ", 1)[0]
    assert result.native_message_id == wire_msgid


# ---------------------------------------------------------------------------
# Scenario 3: unconfirmed delivery writes but stays local_transport
# ---------------------------------------------------------------------------


async def test_deliver_without_echo_support_is_local_transport(tls_paths):
    cert, key = tls_paths
    caps = "sasl"
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            result = await built.adapter.deliver(rendered("unconfirmed line"))
            assert result.confirmation_level == "local_transport"
            assert result.note == NO_ECHO_NOTE
            assert result.native_message_id is None
            # The write crossed the wire exactly once, and the call returned
            # normally: a local-transport write is never a failed delivery,
            # so core must not schedule a duplicate attempt.
            await wait_until(lambda: len(client_privmsgs(instance)) == 1)
            assert client_privmsgs(instance) == [f"PRIVMSG {CHANNEL} :unconfirmed line"]
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Scenario 4: own echoes and ACTION lines are never admitted
# ---------------------------------------------------------------------------


async def test_own_echo_and_action_lines_are_never_admitted(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    result = await stack.adapter.deliver(rendered("first line"))
    assert result.confirmation_level == "remote_service"  # echo already correlated
    assert stack.sink.events == []
    await stack.server.send_line(
        f":river!user@host PRIVMSG {CHANNEL} :\x01ACTION salutes\x01"
    )
    await wait_until(
        lambda: stack.adapter.diagnostics()["filtered_inbound"] == 2, timeout=4.0
    )
    assert stack.sink.events == []
    diagnostics = stack.adapter.diagnostics()
    assert diagnostics["filtered_inbound"] == 2  # own echo + action
    assert diagnostics["failed_inbound"] == 0


# ---------------------------------------------------------------------------
# ISUPPORT 005: ergo advertises CASEMAPPING=ascii and must register on it
# ---------------------------------------------------------------------------


async def test_server_advertising_ascii_casemapping_registers_and_relays(tls_paths):
    """End to end on a network advertising CASEMAPPING=ascii.

    ergo 2.7.0 sends ``CASEMAPPING=ascii`` in its 005 burst. Registration
    must succeed, the channel must join, and relaying must deliver to the
    wire. Channel identity keeps RFC1459 folding on the adapter side; the
    remaining ISUPPORT items on the same line are not lost.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
        isupport_lines=["CASEMAPPING=ascii NETWORK=FakeNet"],
    )
    try:
        built = build_stack(instance, (cert, key))
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            # pydle kept processing the rest of the 005 line.
            assert built.adapter._session is not None
            connection = built.adapter._session._connection
            assert connection._client.network == "FakeNet"
            result = await built.adapter.deliver(rendered("hello over ascii"))
            assert result.confirmation_level == "remote_service"
            await wait_until(lambda: len(client_privmsgs(instance)) == 1)
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_server_advertising_rfc1459_casemapping_registers_and_relays(
    tls_paths,
):
    """The explicitly advertised RFC1459 mapping registers and relays."""
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
        isupport_lines=["CASEMAPPING=rfc1459 NETWORK=FakeNet"],
    )
    try:
        built = build_stack(instance, (cert, key))
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            connection = built.adapter._session._connection
            assert connection._client.network == "FakeNet"
            result = await built.adapter.deliver(rendered("hello over rfc1459"))
            assert result.confirmation_level == "remote_service"
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_server_advertising_unknown_casemapping_is_refused_end_to_end(
    tls_paths,
):
    """A mapping outside {RFC1459, ASCII} fails startup permanently.

    The operator-facing reason names the advertised value and both
    supported mappings, so an operator can see exactly why the network
    was refused.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
        isupport_lines=["CASEMAPPING=cp1252 NETWORK=FakeNet"],
    )
    try:
        built = build_stack(instance, (cert, key))
        try:
            with pytest.raises(RuntimeError) as excinfo:
                await built.adapter.start(built.ctx)
            wording = str(excinfo.value).lower()
            assert "cp1252" in wording
            assert "rfc1459" in wording and "ascii" in wording
            assert built.adapter._session is None or not (
                built.adapter._session._accepting
            )
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Scenario 5: SASL failure stops with the operator reason, no retry
# ---------------------------------------------------------------------------


async def test_sasl_failure_stops_with_operator_reason_and_no_retry(server, tls_paths):
    built = build_stack(server, tls_paths, sasl_password="deliberately-wrong")
    try:
        with pytest.raises(RuntimeError) as excinfo:
            await built.adapter.start(built.ctx)
        assert excinfo.value.args == (SASL_WORDING,)
        assert excinfo.value.__suppress_context__ is True
        # Exactly one connection attempt, one 904, zero abort ping-pong.
        assert len(server.connections) == 1
        nines = [line for line in server.sent if " 904 " in line]
        assert len(nines) == 1
        assert server.abort_authenticate_count == 0
        assert built.adapter._session is None
        await assert_stack_settled(server)
    finally:
        await built.adapter.stop(5.0)
    # A correctly-configured adapter starts cleanly against the same network.
    fresh = build_stack(server, tls_paths, sink=built.sink)
    try:
        await fresh.adapter.start(fresh.ctx)
        assert await healthy_within(fresh) == "healthy"
    finally:
        await fresh.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Scenario 6: server without the SASL cap stops with its operator reason
# ---------------------------------------------------------------------------


async def test_missing_sasl_cap_stops_with_operator_reason(tls_paths):
    cert, key = tls_paths
    caps = (
        "echo-message server-time message-tags multi-prefix extended-join "
        "account-tag cap-notify"
    )
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        require_sasl=False,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            with pytest.raises(RuntimeError) as excinfo:
                await built.adapter.start(built.ctx)
            assert excinfo.value.args == (NO_SASL_WORDING,)
            assert built.adapter._session is None
            await assert_stack_settled(instance)
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Scenario 7: socket drop → bounded reconnect, transient sends meanwhile
# ---------------------------------------------------------------------------


async def test_socket_drop_reconnects_boundedly_and_sends_fail_transiently(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    await stack.server.send_privmsg(CHANNEL, "river", "before the drop")
    await stack.sink.wait(1)
    await stack.server.drop_connection()
    assert await health_becomes(stack, "degraded") == "degraded"
    with pytest.raises(AdapterSendError) as excinfo:
        await stack.adapter.deliver(rendered("while down"))
    assert excinfo.value.transient is True
    assert client_privmsgs(stack.server) == []  # nothing was written while down
    assert await health_becomes(stack, "healthy") == "healthy"
    assert stack.reconnects() == 1
    assert stack.server.join_attempts[CHANNEL] == 2
    result = await stack.adapter.deliver(rendered("after recovery"))
    assert result.confirmation_level == "remote_service"


# ---------------------------------------------------------------------------
# Scenario 8 + stop sequence: bounded stop, QUIT last, queue dropped honestly
# ---------------------------------------------------------------------------


async def test_stop_budget_quits_last_and_drops_queued_lines_honestly(
    server, tls_paths
):
    built = build_stack(server, tls_paths, inbound_queue_size=10)
    try:
        await built.adapter.start(built.ctx)
        assert await healthy_within(built) == "healthy"
        # Park the admission worker inside the sink, then queue two lines:
        # one dequeued and interrupted mid-admission, one still queued.
        built.sink.gate = asyncio.Event()
        await built.server.send_privmsg(CHANNEL, "river", "in flight")
        await wait_until(lambda: built.sink.entered == 1, timeout=4.0)
        await built.server.send_privmsg(CHANNEL, "river", "queued behind")
        await wait_until(lambda: built.session()._queue.qsize() == 1, timeout=4.0)
        session = built.session()
        loop = asyncio.get_running_loop()
        started = loop.time()
        await built.adapter.stop(5.0)
        assert loop.time() - started < 5.0  # bounded by the budget, honestly retired
        # QUIT is the last client line the fake ever received.
        await wait_until(lambda: server.received[-1].startswith("QUIT"), timeout=4.0)
        assert client_privmsgs(server) == []
        # Both unadmitted lines are counted; neither was half-admitted.
        assert session.dropped_inbound == 2
        assert built.sink.events == []
        assert built.adapter._session is None
        await server.stop()
        await assert_stack_settled()
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Scenario 9: multi-line canonical text relays as exactly one wire line
# ---------------------------------------------------------------------------


async def test_multiline_body_renders_one_wire_line(stack, render_context):
    """A multi-line canonical text relays as exactly one flattened wire line.

    The real renderer flattens line breaks before the attribution prefix
    and the byte budget, then the delivery crosses the real session and
    client as exactly one PRIVMSG; the injection-shaped tail exists only
    inside that one body.
    """
    from medre.adapters.irc.events import message_event
    from medre.adapters.irc.renderer import IrcRenderer

    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    event = message_event(
        "matrix-src",
        channel="#room",
        message_id="multiline-1",
        text="hello\r\nQUIT :injected",
        timestamp=datetime.now(UTC),
        nick="River",
    )
    renderer = IrcRenderer(configs={"irc-e2e": stack.config})
    result = await renderer.render(
        event, render_context(target_adapter="irc-e2e", target_channel=CHANNEL)
    )
    assert "\n" not in result.payload["text"] and "\r" not in result.payload["text"]
    delivered = await stack.adapter.deliver(result)
    assert delivered.confirmation_level == "remote_service"
    wire = client_privmsgs(stack.server)
    assert len(wire) == 1
    assert wire[0].endswith("PRIVMSG #medre :River: hello QUIT :injected")
    # The injected text exists only inside the one body: no second command
    # was ever placed on the wire.
    quit_lines = [line for line in stack.server.received if "QUIT" in line]
    assert quit_lines == [wire[0]]


async def test_control_characters_reaching_delivery_are_refused_before_the_wire(stack):
    """The client is the backstop: CR/LF/NUL in a delivery are refused, never written.

    A caller that bypasses the renderer (a raw RenderingResult here) cannot
    put a control character on the wire: the session/client refuses the
    delivery permanently before any write and the stack stays usable.
    """
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    for body in ("hello\r\nQUIT :injected", "nul\x00byte"):
        with pytest.raises(AdapterPermanentError) as excinfo:
            await stack.adapter.deliver(rendered(body))
        assert "control characters" in str(excinfo.value)
    assert client_privmsgs(stack.server) == []
    assert await stack.adapter.health_check()
    result = await stack.adapter.deliver(rendered("still fine"))
    assert result.confirmation_level == "remote_service"


# ---------------------------------------------------------------------------
# Scenario 10: TLS identity failure with the production client path
# ---------------------------------------------------------------------------


async def test_tls_identity_failure_is_permanent_on_production_path(server, tls_paths):
    built = build_stack(server, tls_paths, production_client=True)
    try:
        with pytest.raises(RuntimeError) as excinfo:
            await built.adapter.start(built.ctx)
        assert excinfo.value.args[0].startswith(
            "IRC TLS certificate verification failed"
        )
        assert excinfo.value.__suppress_context__ is True
        # The handshake failed before the fake's handler ever ran: no line,
        # no connection state.
        assert server.received == []
        assert built.adapter._session is None
        await assert_stack_settled(server)
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Credentials never leak: logs, diagnostics, startup info, health info
# ---------------------------------------------------------------------------


async def test_credentials_absent_from_logs_diagnostics_and_startup_info(stack, caplog):
    blob = base64.b64encode(f"\x00{USER}\x00{SECRET}".encode()).decode()
    with caplog.at_level(logging.DEBUG):
        await stack.adapter.start(stack.ctx)
        assert await healthy_within(stack) == "healthy"
        await stack.server.send_privmsg(CHANNEL, "river", "leak probe")
        await stack.sink.wait(1)
        result = await stack.adapter.deliver(rendered("leak probe out"))
        assert result.confirmation_level == "remote_service"
        diagnostics = stack.adapter.diagnostics()
        startup = stack.adapter.startup_info()
        info = await stack.adapter.health_check()
        await stack.adapter.stop(5.0)
    messages = [record.getMessage() for record in caplog.records]
    assert messages, "the run must produce log records to inspect"
    for probe in (SECRET, blob):
        for message in messages:
            assert probe not in message
        assert probe not in json.dumps(diagnostics, default=str)
        assert probe not in caplog.text
        assert probe not in json.dumps(startup, default=str)
        assert probe not in json.dumps(dataclasses.asdict(info), default=str)


# ---------------------------------------------------------------------------
# Restart against the same store admits nothing twice
# ---------------------------------------------------------------------------


async def test_adapter_restart_against_same_store_admits_nothing_twice(
    server, tls_paths
):
    sink = AdmissionSink()
    first = build_stack(server, tls_paths, sink=sink)
    try:
        await first.adapter.start(first.ctx)
        assert await healthy_within(first) == "healthy"
        await server.send_privmsg(CHANNEL, "river", "replay me")
        await sink.wait(1)
        replay_line = server.sent[-1]
    finally:
        await first.adapter.stop(5.0)
    second = build_stack(server, tls_paths, sink=sink)
    try:
        await second.adapter.start(second.ctx)
        assert await healthy_within(second) == "healthy"
        # The network replays the identical wire line (same msgid tag).
        await server.send_line(replay_line)
        await wait_until(lambda: second.sink.entered == 2, timeout=4.0)
        assert len(sink.events) == 1  # the original admission only
        assert second.adapter.diagnostics()["failed_inbound"] == 0
        assert second.adapter.diagnostics()["dropped_inbound"] == 0
        # A fresh line still flows after the restart.
        await server.send_privmsg(CHANNEL, "river", "fresh after restart")
        await sink.wait(2)
        assert sink.provenances == ["live", "live"]
    finally:
        await second.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Adversarial: reconnect during an in-flight send
# ---------------------------------------------------------------------------


async def test_send_in_flight_across_socket_drop_raises_transiently(tls_paths):
    """A write whose socket dies inside the echo window is retried, never lied about.

    The server negotiates echo-message but withholds its echo, so the write
    is guaranteed to sit in its echo window when the socket drops: the
    write and its drain completed, but the server provably or possibly
    never processed the line, so the send must raise a transient
    ``AdapterSendError`` (core retries; an at-least-once duplicate is
    safer than a silently lost line) instead of recording an unconfirmed
    local handoff. The recovered connection must accept writes again.
    """
    cert, key = tls_paths
    caps = (
        "sasl echo-message server-time message-tags multi-prefix extended-join "
        "account-tag cap-notify"
    )
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            delivery = asyncio.create_task(built.adapter.deliver(rendered("in-flight")))
            await wait_until(lambda: len(client_privmsgs(instance)) == 1, timeout=4.0)
            assert not delivery.done()
            await instance.drop_connection()
            with pytest.raises(AdapterSendError):
                await delivery
            assert await health_becomes(built, "healthy") == "healthy"
            result = await built.adapter.deliver(rendered("after the storm"))
            assert result.confirmation_level == "local_transport"
            assert len(client_privmsgs(instance)) == 2  # recovery writes again
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Adversarial: server accepts then drops during registration — start bounded
# ---------------------------------------------------------------------------


async def test_drop_during_registration_bounds_start_without_spinning(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        close_on_first_line=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths, connect_timeout_seconds=2.0)
        try:
            loop = asyncio.get_running_loop()
            started = loop.time()
            with pytest.raises(RuntimeError, match="network is unreachable"):
                await built.adapter.start(built.ctx)
            assert loop.time() - started < 2.0 * built.config.connect_timeout_seconds
            assert len(instance.connections) <= 8  # bounded attempts, no spin
            assert built.adapter._session is None
            await assert_stack_settled(instance)
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Adversarial: 433 with no fallback left stops permanently
# ---------------------------------------------------------------------------


async def test_nick_exhaustion_stops_adapter_permanently(server, tls_paths):
    server.taken_nicks.add(NICK)
    built = build_stack(server, tls_paths, fallback_nicknames=())
    try:
        with pytest.raises(RuntimeError, match="no fallback nickname was accepted"):
            await built.adapter.start(built.ctx)
        assert len(server.connections) == 1
        assert built.adapter._session is None
        await assert_stack_settled(server)
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Adversarial: kick and refused rejoin degrade health, no retry storm
# ---------------------------------------------------------------------------


async def test_kick_refused_rejoin_retries_boundedly_and_recovers(stack):
    """A refused rejoin retries at a bounded rate and rejoins once allowed.

    The wedge this replaces (M-3): one refused rejoin used to leave the
    channel unjoined forever, wedging outbound delivery until the socket
    died or the process restarted. Health stays degraded the whole time,
    and a kick never replaces the connection.
    """
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    stack.server.refused_channels[CHANNEL] = "473"
    await stack.server.kick(CHANNEL, reason="make room")
    assert await health_becomes(stack, "degraded") == "degraded"
    await wait_until(
        lambda: stack.server.join_attempts.get(CHANNEL, 0) >= 3, timeout=4.0
    )
    # Retries continue but at a bounded rate: the doubling backoff with a
    # 0.2 s floor and a 0.5 s cap admits at most three attempts in 0.5 s.
    attempts_mid = stack.server.join_attempts[CHANNEL]
    await asyncio.sleep(0.5)
    attempts_later = stack.server.join_attempts[CHANNEL]
    assert attempts_later > attempts_mid  # still retrying
    assert attempts_later <= attempts_mid + 3  # bounded, no storm
    info = await stack.adapter.health_check()
    assert info.health == "degraded"
    assert stack.reconnects() == 0  # a kick never replaces the connection
    # The ban lifts: the next retry rejoins and health returns.
    stack.server.refused_channels.clear()
    assert await health_becomes(stack, "healthy") == "healthy"
    result = await stack.adapter.deliver(rendered("back on the wire"))
    assert result.confirmation_level == "remote_service"


async def test_partial_membership_delivers_to_still_joined_channels(tls_paths):
    """Outbound granularity is per destination while health stays degraded.

    With #second kicked and its rejoin refused, deliveries to #medre keep
    going out and ingress from #medre continues; a delivery aimed at the
    unjoined channel is refused transiently until its join retry succeeds.
    The old all-or-nothing rule wedged every channel on one kick (M-3).
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, (cert, key), channels=(CHANNEL, "#second"))
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            instance.refused_channels["#second"] = "473"
            await instance.kick("#second", reason="enforced")
            assert await health_becomes(built, "degraded") == "degraded"
            result = await built.adapter.deliver(rendered("to the joined one"))
            assert result.confirmation_level == "remote_service"
            with pytest.raises(AdapterSendError):
                await built.adapter.deliver(
                    rendered("to the kicked one", target="#second")
                )
            await instance.send_privmsg(CHANNEL, "river", "still admitted")
            await wait_until(
                lambda: any(
                    event.payload["text"] == "still admitted"
                    for event in built.sink.events
                ),
                timeout=4.0,
            )
            info = await built.adapter.health_check()
            assert info.health == "degraded"
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Adversarial: escaped tag values decode once; text stays verbatim
# ---------------------------------------------------------------------------


async def test_escaped_tag_values_decode_once_text_stays_verbatim(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    await stack.server.send_line(
        "@msgid=esc-1;account=x\\:y :eve!user@host PRIVMSG #medre :a\\nb\\:c"
    )
    await stack.sink.wait(1)
    (event,) = stack.sink.events
    assert event.payload["text"] == "a\\nb\\:c"  # literal backslashes preserved
    native = event.metadata.native.data["irc"]
    assert native["account"] == "x;y"  # the TAG value was unescaped exactly once
    assert event.event_id.endswith(":esc-1")  # the msgid became the identity


# ---------------------------------------------------------------------------
# Adversarial: an inbound line longer than the budget is still honest
# ---------------------------------------------------------------------------


async def test_oversize_inbound_line_is_admitted_without_breaking_the_stack(stack):
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    await stack.server.send_line(
        f"@msgid=big-1 :big!user@host PRIVMSG {CHANNEL} :{'x' * 2000}"
    )
    await stack.sink.wait(1)
    (event,) = stack.sink.events
    assert len(event.payload["text"]) == 2000
    await stack.adapter.health_check()
    result = await stack.adapter.deliver(rendered("still alive"))
    assert result.confirmation_level == "remote_service"


# ---------------------------------------------------------------------------
# Adversarial: two deliveries inside one pace slot are paced, both confirmed
# ---------------------------------------------------------------------------


async def test_two_deliveries_in_one_pace_slot_are_paced_and_both_confirmed(
    server, tls_paths
):
    built = build_stack(server, tls_paths, send_pace_seconds=0.3)
    try:
        await built.adapter.start(built.ctx)
        assert await healthy_within(built) == "healthy"
        first = asyncio.create_task(built.adapter.deliver(rendered("one")))
        second = asyncio.create_task(built.adapter.deliver(rendered("two")))
        first_result, second_result = await asyncio.gather(first, second)
        assert first_result.confirmation_level == "remote_service"
        assert second_result.confirmation_level == "remote_service"
        times = built.server.received_times
        writes = [
            times[i]
            for i, line in enumerate(built.server.received)
            if line.startswith("@+medre=") and " PRIVMSG " in line
        ]
        assert len(writes) == 2
        assert writes[1] - writes[0] >= 0.25
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Adversarial: stop() during start()
# ---------------------------------------------------------------------------


async def test_stop_during_start_retires_bounded_and_clean(tls_paths):
    """stop() while start() is parked mid-SASL retires everything, bounded.

    The silent server answers nothing, so start() cannot leave the
    STARTING phase on its own; the stop must cancel the parked open,
    close the one connection, and leave no replacement or task behind.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        silent=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            task = asyncio.create_task(built.adapter.start(built.ctx))
            await wait_until(
                lambda: "AUTHENTICATE PLAIN" in instance.received,
                timeout=4.0,
            )
            loop = asyncio.get_running_loop()
            started = loop.time()
            await built.adapter.stop(5.0)
            assert loop.time() - started < 5.0
            # The stop is the adapter's own typed outcome: a leaked
            # CancelledError from the parked startup must not satisfy
            # this assertion, and neither may an unrelated runtime error.
            with pytest.raises(RuntimeError, match="interrupted by a stop"):
                await asyncio.wait_for(asyncio.shield(task), 5.0)
            assert task.done()
            assert built.adapter._session is None
            # No replacement connection ever appears after the stop.
            connections_after = len(instance.connections)
            await asyncio.sleep(0.3)
            assert len(instance.connections) == connections_after
            await instance.stop()
            await assert_stack_settled()
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Adversarial: stop() during reconnect
# ---------------------------------------------------------------------------


async def test_stop_during_reconnect_builds_no_replacement(server, tls_paths):
    built = build_stack(server, tls_paths)
    try:
        await built.adapter.start(built.ctx)
        assert await healthy_within(built) == "healthy"
        await built.server.drop_connection()
        assert await health_becomes(built, "degraded") == "degraded"
        connections_before = len(server.connections)
        await built.adapter.stop(5.0)
        assert len(server.connections) == connections_before
        assert built.adapter._session is None
        await server.stop()
        await assert_stack_settled()
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Adversarial: second start() after a completed stop (real session+client)
# ---------------------------------------------------------------------------


async def test_second_session_start_after_completed_stop_is_clean(server, tls_paths):
    module = _load_client()
    factory = client_tls_context_factory(tls_paths[0])
    lines: list[object] = []

    async def receive(line) -> None:
        lines.append(line)

    config = make_config(server)
    session = IrcSession(
        config,
        receive,
        connection_factory=functools.partial(
            module.IrcClient, tls_context_factory=factory
        ),
    )
    try:
        await session.start()
        assert await session.health() == "healthy"
        await server.send_privmsg(CHANNEL, "river", "first lifetime")
        await wait_until(lambda: len(lines) >= 1, timeout=4.0)
        await session.stop(5.0)
        assert await session.health() == "unknown"

        await session.start()
        assert await session.health() == "healthy"
        assert session.dropped_inbound == 0
        await server.send_privmsg(CHANNEL, "river", "second lifetime")
        await wait_until(lambda: len(lines) >= 2, timeout=4.0)
        msgid = await session.send(OutboundLine(CHANNEL, "paced reply"))
        assert msgid is not None
    finally:
        await session.stop(5.0)


# ---------------------------------------------------------------------------
# Bad server-time tags are counted, never lose a line
# ---------------------------------------------------------------------------


async def test_naive_unparsable_and_missing_time_tags_never_lose_a_line(stack):
    """A ``time`` tag that cannot yield an aware timestamp must not drop the line.

    R1's P1-3 chain: a naive tag reached CanonicalEvent, which refuses naive
    timestamps, and the session counted the line as a FAILED admission —
    silently lost. The policy: parse the tag per IRCv3 server-time; missing,
    unparsable or naive tags are ignored, the session admits the line on its
    own clock, and ``invalid_time_tag`` counts the fact in diagnostics.
    """
    fixed_clock = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    stack.ctx.clock = lambda: fixed_clock
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    await stack.server.send_line(
        "@msgid=badtime-1;account=x;time=2026-12-04T12:00:00 "
        ":eve!user@host PRIVMSG #medre :naive tag"
    )
    await stack.server.send_line(
        "@msgid=badtime-2;time=not-a-timestamp "
        ":eve!user@host PRIVMSG #medre :unparsable tag"
    )
    await stack.server.send_line(
        "@msgid=goodtime-1 :eve!user@host PRIVMSG #medre :no tag"
    )
    await stack.sink.wait(3)
    assert [event.payload["text"] for event in stack.sink.events] == [
        "naive tag",
        "unparsable tag",
        "no tag",
    ]
    for event in stack.sink.events:
        assert event.timestamp.tzinfo is not None  # always aware
        assert event.timestamp == fixed_clock
    assert stack.sink.provenances == ["live", "live", "live"]
    diagnostics = stack.adapter.diagnostics()
    assert diagnostics["invalid_time_tag"] == 2
    assert diagnostics["failed_inbound"] == 0


# ---------------------------------------------------------------------------
# The hard ceiling renders, delivers and fits one 512-byte wire line
# ---------------------------------------------------------------------------


async def test_hard_ceiling_body_fits_one_wire_line(server, tls_paths):
    """A body at the hard ceiling must survive renderer → session → wire.

    The optional correlation tag is omitted when the longest
    legal channel (50 bytes) leave at most 440 body bytes; the previous
    450 ceiling let the renderer approve a body the client then refused
    permanently on a maxed configuration. The ceiling test drives a
    440-byte body at a 50-byte channel through deliver to the real client
    and asserts the single wire line stayed within 512 bytes.
    """
    from medre.adapters.irc.config import TEXT_BYTES_LIMIT
    from medre.adapters.irc.events import message_event
    from medre.adapters.irc.profile import CAPABILITIES
    from medre.adapters.irc.renderer import TEXT_BYTES_LIMIT as RENDERER_LIMIT
    from medre.adapters.irc.renderer import IrcRenderer

    # The three declared ceilings agree (config, renderer, capabilities).
    assert TEXT_BYTES_LIMIT == RENDERER_LIMIT == CAPABILITIES.max_text_bytes

    long_channel = "#" + "a" * 49  # 50 bytes: the channel pattern maximum
    built = build_stack(
        server,
        tls_paths,
        channels=(long_channel,),
        max_text_bytes=TEXT_BYTES_LIMIT,
    )
    try:
        await built.adapter.start(built.ctx)
        assert await healthy_within(built) == "healthy"
        body = "x" * TEXT_BYTES_LIMIT
        renderer = IrcRenderer(
            configs={
                built.config.adapter_id: dataclasses.replace(
                    built.config, relay_prefix=""
                )
            }
        )
        event = message_event(
            "source",
            channel="#source",
            message_id="ceiling",
            text=body,
            timestamp=built.ctx.clock(),
            nick="river",
        )
        rendering = await renderer.render(
            event,
            RenderingContext(
                target_adapter=built.config.adapter_id,
                target_channel=long_channel,
                target_platform="irc",
                delivery_strategy="direct",
            ),
        )
        assert rendering.payload["text"] == body and not rendering.truncated
        result = await built.adapter.deliver(rendering)
        assert result.confirmation_level == "local_transport"
        await wait_until(lambda: len(client_privmsgs(server)) == 1)
        wire = client_privmsgs(server)
        assert len(wire) == 1
        encoded = wire[0].encode("utf-8")
        # pydle 1.2.0 serializes the trailing " :" form only when the final
        # parameter is empty, starts with ":" or contains a space
        # (features/rfc1459/parsing.py, construct()); a spaceless body is a
        # regular parameter and travels as "PRIVMSG #chan <body>" — equally
        # RFC-legal. What matters: exactly one wire line, the CRLF included
        # line within 512 bytes, and the body intact.
        assert wire[0] in (
            f"PRIVMSG {long_channel} :{body}",
            f"PRIVMSG {long_channel} {body}",
        )
        assert len(encoded) + 2 <= 512  # the line plus CRLF fits RFC 1459
        # A body with a space takes pydle's trailing-parameter form.
        spaced = "y" * 200 + " " + "z" * (TEXT_BYTES_LIMIT - 201)
        assert len(spaced.encode("utf-8")) == TEXT_BYTES_LIMIT
        space_rendering = await renderer.render(
            message_event(
                "source",
                channel="#source",
                message_id="ceiling-2",
                text=spaced,
                timestamp=built.ctx.clock(),
                nick="river",
            ),
            RenderingContext(
                target_adapter=built.config.adapter_id,
                target_channel=long_channel,
                target_platform="irc",
                delivery_strategy="direct",
            ),
        )
        assert space_rendering.payload["text"] == spaced
        assert await built.adapter.deliver(space_rendering) is not None
        await wait_until(lambda: len(client_privmsgs(server)) == 2)
        spaced_wire = client_privmsgs(server)[1]
        assert spaced_wire == f"PRIVMSG {long_channel} :{spaced}"
        assert len(spaced_wire.encode("utf-8")) + 2 <= 512
        # One byte over the ceiling is refused before any write.
        with pytest.raises(AdapterPermanentError):
            await built.adapter.deliver(rendered(body + "x", target=long_channel))
        assert len(client_privmsgs(server)) == 2
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# P1-A proof: bounded admission never blocks the wire
# ---------------------------------------------------------------------------


async def test_slow_admission_queues_lines_and_never_stalls_the_wire(
    server, tls_paths, caplog
):
    """N inbound lines are N admissions, with the wire alive throughout.

    R2's P1-A proof obligations, through the real session + client: the
    ingress worker parked inside a slow ``admit_inbound`` fills the
    bounded queue, the reader loop keeps negotiating (a delivery is
    echo-confirmed while admission is parked), every queued line is
    admitted in order once the sink unblocks, and no
    "Failed to process inbound IRC line" record exists at any level.
    The line count (three) is chosen so no interleaving can drop a line:
    one is parked inside admission, two fit the bounded queue.
    """
    built = build_stack(server, tls_paths, inbound_queue_size=3)
    try:
        with caplog.at_level(logging.DEBUG):
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            gate = asyncio.Event()
            built.sink.gate = gate
            # Three lines: one parked inside the slow admission, two filling
            # the bounded queue — no line can be dropped on any interleaving.
            for index in range(3):
                await server.send_privmsg(CHANNEL, "river", f"backlog {index}")
            await wait_until(lambda: built.sink.entered >= 1, timeout=4.0)
            await wait_until(lambda: built.session()._queue.qsize() == 2, timeout=4.0)
            # The reader loop keeps working while admission is parked.
            result = await built.adapter.deliver(rendered("wire still alive"))
            assert result.confirmation_level == "remote_service"
            gate.set()
            await built.sink.wait(3)
            assert [event.payload["text"] for event in built.sink.events] == [
                "backlog 0",
                "backlog 1",
                "backlog 2",
            ]
            diagnostics = built.adapter.diagnostics()
            assert diagnostics["failed_inbound"] == 0
            assert diagnostics["dropped_inbound"] == 0
        false_failures = [
            record
            for record in caplog.records
            if "Failed to process inbound IRC line" in record.getMessage()
        ]
        assert false_failures == []
    finally:
        await built.adapter.stop(5.0)


# ---------------------------------------------------------------------------
# Session stop tolerates ugly server teardowns (real-ergo shutdown fix)
# ---------------------------------------------------------------------------


async def test_normal_stop_with_reset_quit_reaches_stopped(server, tls_paths):
    """stop() after a QUIT answered with an abrupt RST reaches STOPPED.

    Real ergo (campaign fix-T6VhP6): the teardown after the bridge's QUIT
    killed the read task with ssl.SSLError APPLICATION_DATA_AFTER_CLOSE_
    NOTIFY; close() re-raised it, the session kept the connection and
    stop() failed on all three runtime sessions. The socket being gone in
    an ugly way is a successful close: the session reaches STOPPED.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
        rst_on_quit=True,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            loop = asyncio.get_running_loop()
            started = loop.time()
            await built.adapter.stop(5.0)  # raises nothing on the fixed tree
            assert loop.time() - started < 5.0
            assert await health_becomes(built, "unknown") == "unknown"
            assert built.adapter._session is None
            await instance.stop()
            await assert_stack_settled()
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_stop_during_backoff_after_loss_reaches_stopped(server, tls_paths):
    """Loss mid-session, then stop() during the reconnect backoff: STOPPED.

    While ACTIVE the loss still degrades and schedules its reconnect
    exactly as before; only the close path absorbs teardown errors. (The
    loopback delivers this loss as a clean EOF — pydle processes it
    itself — so this scenario pins the reconnect-and-stop contract; the
    ugly-teardown variants live at the client level where they fail on
    the pre-fix tree.)
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        built = build_stack(instance, tls_paths)
        try:
            await built.adapter.start(built.ctx)
            assert await healthy_within(built) == "healthy"
            await instance.drop_connection()
            assert await health_becomes(built, "degraded") == "degraded"
            # The runner is now asleep in its bounded backoff.
            await wait_until(lambda: built.reconnects() == 1, timeout=4.0)
            await built.adapter.stop(5.0)
            assert await health_becomes(built, "unknown") == "unknown"
            assert built.adapter._session is None
            connections_before = len(instance.connections)
            await asyncio.sleep(0.3)
            assert len(instance.connections) == connections_before
            await instance.stop()
            await assert_stack_settled()
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_server_error_line_reports_degraded_and_recovers(stack, server, caplog):
    """The oper-KILL shape at session level: degraded, never failed.

    The server sends its ERROR reason and closes; the session reports the
    loss as degraded (not failed), the operator log carries exactly one
    WARNING with the server's reason, no false pydle narrative appears at
    ERROR, and the session reconnects to healthy.
    """
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    with caplog.at_level(logging.DEBUG):
        await server.send_line("ERROR :Killed (qualification test)")
        await server.drop_connection()
        assert await health_becomes(stack, "degraded") == "degraded"
        assert await health_becomes(stack, "healthy") == "healthy"
    false_stories = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
        and (
            "Giving up" in record.getMessage()
            or "Attempting to reconnect" in record.getMessage()
            or "Encountered error on socket" in record.getMessage()
        )
    ]
    assert false_stories == []
    reasons = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
        and "Killed (qualification test)" in record.getMessage()
    ]
    assert len(reasons) == 1, reasons


async def test_oper_kill_ordering_records_the_server_reason_once(stack, server, caplog):
    """The exact real-KILL wire ordering: own-QUIT echo, ERROR, then EOF.

    ergo routes a killed client's own QUIT line back before the ERROR line,
    and the connection then dies (paid round-1 fact 4). pydle's disconnect
    chain runs synchronously (Connection.disconnect only closes the
    writer), so the per-message tasks for the echoed QUIT and the ERROR can
    be queued before a single one of them starts — the reason must still be
    recorded exactly once, with no false pydle narrative at ERROR, and the
    session must reconnect to healthy.
    """
    await stack.adapter.start(stack.ctx)
    assert await healthy_within(stack) == "healthy"
    with caplog.at_level(logging.DEBUG):
        await server.send_line(
            ":medrebot!bridge@fake QUIT :Killed (qualification test)"
        )
        await server.send_line("ERROR :Killed (qualification test)")
        await server.drop_connection()
        assert await health_becomes(stack, "degraded") == "degraded"
        assert await health_becomes(stack, "healthy") == "healthy"
    false_stories = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
        and (
            "Giving up" in record.getMessage()
            or "Attempting to reconnect" in record.getMessage()
            or "Encountered error on socket" in record.getMessage()
        )
    ]
    assert false_stories == []
    reasons = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
        and "Killed (qualification test)" in record.getMessage()
    ]
    assert len(reasons) == 1, reasons
