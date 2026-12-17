"""Fault-injection fixtures for the IRC native-outcome decision table.

Every outcome class introduced by the post-write ownership fence (#8) is
pinned here against the loopback fake IRC network in
:mod:`tests.irc_helpers`, offline only, at the seam that owns the
classification: :meth:`IrcClient.send` plus the adapter's cancelled-send
checkpoint. The fixtures inject deterministic faults — a held drain, a
write that fails after starting, a socket that drops or resets after the
server observed the line, a server that echoes without a message id, and
cancellation aimed immediately before or after the write — and assert the
classified outcome together with the preserved attempt identity (at most
one wire write, the correlation token round trip, the echo-borne msgid,
the attempt provenance echoed back to core). Asserting "delivered" or
"server rejected" for an absent echo would be a fixture bug: absent echo
stays uncertain, never a proven outcome.

Collectable without pydle: the client import happens behind
``importorskip``.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import pathlib
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from irc_helpers import (
    FakeIrcServer,
    FaultedWriter,
    WriteGate,
    build_server_tls_context,
    client_tls_context_factory,
    generate_certificate,
    openssl_available,
    wait_until,
)
from medre.core.contracts import (
    AdapterPermanentError,
    AdapterSendError,
    DeferredHandoffCompleted,
)
from medre.core.contracts.adapter import AdapterContext
from medre.core.events.delivery import DeliveryAttemptProvenance
from medre.core.rendering.renderer import RenderingResult

from medre.adapters.irc.adapter import IrcAdapter
from medre.adapters.irc.config import IrcConfig
from medre.adapters.irc.protocols import OutboundLine, SendCancelled
from medre.adapters.irc.session import IrcSession

pytestmark = pytest.mark.sdk

NICK = "medrebot"
USER = "bridge-account"
SECRET = "fixture-only-password-555"
CHANNEL = "#medre"


def _load():
    """Import the client (and thus pydle) only where pydle is installed."""
    pytest.importorskip("pydle")
    pytest.importorskip("puresasl")
    from medre.adapters.irc import client

    return client


class Recorder:
    """Receive callback recording every inbound fact handed upward."""

    def __init__(self) -> None:
        self.lines: list[object] = []

    async def __call__(self, line) -> None:
        self.lines.append(line)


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


def make_config(instance, **overrides) -> IrcConfig:
    values: dict[str, object] = {
        "adapter_id": "irc-fix",
        "server": "127.0.0.1",
        "channels": (CHANNEL,),
        "port": instance.port,
        "nickname": NICK,
        "sasl_mechanism": "PLAIN",
        "sasl_username": USER,
        "sasl_password": SECRET,
        "connect_timeout_seconds": 5.0,
        "echo_window_seconds": 1.0,
        "send_pace_seconds": 0.05,
        "send_timeout_seconds": 2.0,
    }
    values.update(overrides)
    return IrcConfig(**values)


def make_connection(instance, tls_paths, **overrides):
    module = _load()
    recorder = Recorder()
    connection = module.IrcClient(
        make_config(instance, **overrides),
        recorder,
        tls_context_factory=client_tls_context_factory(tls_paths[0]),
    )
    return connection, recorder


def _outbound(target: str, text: str) -> OutboundLine:
    return OutboundLine(target=target, text=text)


def client_privmsg_lines(instance) -> list[str]:
    """Wire lines the CLIENT sent as PRIVMSG (server echoes carry a prefix)."""
    found = []
    for line in instance.received:
        rest = line.partition(" ")[2] if line.startswith("@") else line
        if rest.startswith("PRIVMSG"):
            found.append(line)
    return found


def _correlation_token(wire_line: str) -> str:
    """Extract the client-only correlation token from one client wire line."""
    assert wire_line.startswith("@+medre="), f"write carried no token: {wire_line}"
    return wire_line.split("@+medre=", 1)[1].split(" ", 1)[0]


async def assert_no_leftover_tasks(*servers) -> None:
    """Prove no asyncio task outlives the connection (server side settles too)."""

    def server_sockets_closed() -> bool:
        return all(
            connection.writer.transport.is_closing()
            for instance in servers
            for connection in instance.connections
        )

    if servers:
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


async def collect_send(task: asyncio.Future | None) -> None:
    """Collect a background send's outcome so teardown never leaks it.

    Cleanup also runs on assertion-failure paths where the body never
    reached its own ``await task``: a still-running send is cancelled
    first (``SendCancelled`` is a ``CancelledError`` subclass), and an
    already-finished one is awaited so its exception is collected instead
    of surfacing as uncollected-task noise.
    """
    if task is None:
        return
    if not task.done():
        task.cancel()
    with contextlib.suppress(asyncio.CancelledError, AdapterSendError):
        await task


async def close_client(connection, *tasks: asyncio.Future | None) -> None:
    """Close a fixture client on every teardown path, sends collected first."""
    for task in tasks:
        await collect_send(task)
    await connection.close()


# ---------------------------------------------------------------------------
# Refusal before any write
# ---------------------------------------------------------------------------


async def test_pre_write_refusal_classifies_refusal_without_post_write_ownership(
    server, tls_paths
):
    """Every pre-write refusal is a refusal — transient or permanent — and
    never engages the post-write ownership fence: nothing was written, so
    no unknown outcome exists and no ownership note may appear.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        refused_channels={"#ghost": "403"},
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(
            instance, tls_paths, channels=(CHANNEL, "#ghost")
        )
        await connection.open()
        # Unjoined configured destination: transient refusal before the write.
        with pytest.raises(AdapterSendError) as excinfo:
            await connection.send(_outbound("#ghost", "unjoined destination"))
        assert excinfo.value.transient is True
        assert client_privmsg_lines(instance) == []
        assert connection._pending_echoes == []
        # Validation refusal: permanent, still nothing on the wire.
        with pytest.raises(AdapterPermanentError):
            await connection.send(_outbound(CHANNEL, ""))
        assert client_privmsg_lines(instance) == []
        assert connection._pending_echoes == []
        # Closed link: transient refusal again, still no ownership fence.
        await connection.close()
        with pytest.raises(AdapterSendError) as closed_exc:
            await connection.send(_outbound(CHANNEL, "too late"))
        assert closed_exc.value.transient is True
        assert "post-write" not in str(closed_exc.value)
        assert client_privmsg_lines(instance) == []
    finally:
        await close_client(connection)
        await instance.stop()


# ---------------------------------------------------------------------------
# Fault between write start and drain completion
# ---------------------------------------------------------------------------


async def test_write_fault_after_start_classifies_unknown_preserving_one_attempt(
    server, tls_paths
):
    """Once the native write is invoked, a synchronous write fault cannot
    prove no bytes reached the socket: the outcome is unknown (non-
    transient), and the failed attempt is never silently retried by a
    second automatic write.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    original = connection._client.connection.writer
    wrapper = FaultedWriter(
        original, fail_write=lambda: OSError("write fault after start")
    )
    connection._client.connection.writer = wrapper
    try:
        with pytest.raises(AdapterSendError) as excinfo:
            await connection.send(_outbound(CHANNEL, "handed off"))
        assert excinfo.value.transient is False
        assert len(wrapper.written) == 1
        assert b"PRIVMSG #medre :handed off" in wrapper.written[0]
        assert connection._pending_echoes == []
    finally:
        connection._client.connection.writer = original
        await connection.close()
    await assert_no_leftover_tasks(server)
    assert len(client_privmsg_lines(server)) <= 1


async def test_drain_fault_after_server_observation_classifies_unknown(tls_paths):
    """The server provably received the line, yet the drain failed: the
    write started and no echo arrived, so the outcome stays unknown and
    fenced — server-side receipt is not client-side confirmation.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        original = connection._client.connection.writer
        wrapper = FaultedWriter(
            original,
            fail_drain=lambda: ConnectionResetError("drain fault after observation"),
            gate=gate,
        )
        connection._client.connection.writer = wrapper
        try:
            send_task = asyncio.ensure_future(
                connection.send(_outbound(CHANNEL, "observed"))
            )
            await wait_until(lambda: len(client_privmsg_lines(instance)) == 1)
            assert not send_task.done()
            gate.set_result(None)
            with pytest.raises(AdapterSendError) as excinfo:
                await send_task
            assert excinfo.value.transient is False
        finally:
            if not gate.done():
                gate.set_result(None)
            connection._client.connection.writer = original
            await close_client(connection, send_task)
        await assert_no_leftover_tasks(instance)
        # Exactly one wire attempt; the fence never duplicated it.
        assert len(client_privmsg_lines(instance)) == 1
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Socket loss after the write
# ---------------------------------------------------------------------------


async def test_fin_after_drain_without_echo_classifies_unknown(tls_paths):
    """A clean server-side close after the write leaves the outcome unknown:
    the line crossed, no echo came back, and a lost echo is never mapped to
    a retryable failure.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        send_task: asyncio.Future | None = None
        await connection.open()
        send_task = asyncio.ensure_future(
            connection.send(_outbound(CHANNEL, "in flight"))
        )
        await wait_until(lambda: len(client_privmsg_lines(instance)) == 1)
        assert not send_task.done()
        await instance.drop_connection()
        with pytest.raises(AdapterSendError) as excinfo:
            await send_task
        assert excinfo.value.transient is False
        assert len(client_privmsg_lines(instance)) == 1
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await close_client(connection, send_task)
        await instance.stop()


async def test_rst_after_drain_without_echo_classifies_unknown(tls_paths):
    """An abrupt reset after the write classifies the same way as a clean
    close: unknown, non-transient, one wire attempt.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        send_task: asyncio.Future | None = None
        await connection.open()
        send_task = asyncio.ensure_future(
            connection.send(_outbound(CHANNEL, "reset after write"))
        )
        await wait_until(lambda: len(client_privmsg_lines(instance)) == 1)
        assert not send_task.done()
        instance.abort_connection()
        with pytest.raises(AdapterSendError) as excinfo:
            await send_task
        assert excinfo.value.transient is False
        assert len(client_privmsg_lines(instance)) == 1
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await close_client(connection, send_task)
        await instance.stop()


# ---------------------------------------------------------------------------
# Echo correlation
# ---------------------------------------------------------------------------


async def test_echo_with_msgid_binds_the_native_id_to_the_attempt_token(
    server, tls_paths
):
    """The correlated echo carries the write's own correlation token back,
    and the returned msgid is exactly the server's id from that echo: the
    native id is bound to this attempt, not to body equality.
    """
    connection, _ = make_connection(server, tls_paths)
    try:
        await connection.open()
        msgid = await connection.send(_outbound(CHANNEL, "confirmed line"))
        assert isinstance(msgid, str) and msgid
        sent = client_privmsg_lines(server)
        assert len(sent) == 1
        token = _correlation_token(sent[0])
        echoes = [
            line
            for line in server.sent
            if " PRIVMSG " in line and f"+medre={token}" in line
        ]
        assert len(echoes) == 1
        wire_msgid = echoes[0].split("msgid=", 1)[1].split(";", 1)[0].split(" ", 1)[0]
        assert msgid == wire_msgid
        assert connection._pending_echoes == []
    finally:
        await close_client(connection)
    await assert_no_leftover_tasks(server)


async def test_echo_without_msgid_confirms_handoff_and_never_invents_an_id(tls_paths):
    """A server that echoes the token but grants no msgid leaves the write
    locally evidenced: the handoff stands, the result stays without a
    native id (never a fabricated one), and the link keeps delivering.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        echo_without_msgid=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        try:
            await connection.open()
            first = await connection.send(_outbound(CHANNEL, "token only"))
            assert first is None
            sent = client_privmsg_lines(instance)
            assert len(sent) == 1
            token = _correlation_token(sent[0])
            echoes = [
                line
                for line in instance.sent
                if " PRIVMSG " in line and f"+medre={token}" in line
            ]
            assert len(echoes) == 1
            assert "msgid=" not in echoes[0]
            assert connection.ready is True
            # The next attempt correlates the same way, independently.
            second = await connection.send(_outbound(CHANNEL, "still local"))
            assert second is None
            assert len(client_privmsg_lines(instance)) == 2
        finally:
            await close_client(connection)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_absent_echo_stays_uncertain_and_never_becomes_rejection(tls_paths):
    """No echo inside the window is not a refusal and not a server
    rejection: the write crossed once, the call returns normally without a
    native id, and the link stays healthy for the next attempt.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, _ = make_connection(instance, tls_paths, echo_window_seconds=0.3)
        try:
            await connection.open()
            started = asyncio.get_running_loop().time()
            result = await connection.send(_outbound(CHANNEL, "unconfirmed"))
            elapsed = asyncio.get_running_loop().time() - started
            assert result is None
            assert elapsed >= 0.3
            assert len(client_privmsg_lines(instance)) == 1
            assert connection.ready is True
            assert connection.failed is False
        finally:
            await close_client(connection)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Cancellation
# ---------------------------------------------------------------------------


async def test_cancellation_before_write_is_not_a_post_write_outcome(server, tls_paths):
    """Cancellation delivered immediately before the transport write leaves
    the attempt unsent: a bare cancellation propagates — never a cancelled
    after-handoff report — nothing crossed the wire, no echo state leaks,
    and the link delivers the next attempt.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    gate = WriteGate(connection._client)
    try:
        send_task = asyncio.ensure_future(
            connection.send(_outbound(CHANNEL, "never written"))
        )
        await wait_until(lambda: connection._pending_echoes)
        assert not send_task.done()
        send_task.cancel()
        with pytest.raises(asyncio.CancelledError) as excinfo:
            await send_task
        assert type(excinfo.value) is asyncio.CancelledError
        assert client_privmsg_lines(server) == []
        assert connection._pending_echoes == []
        gate.release()
        follow_up = await asyncio.wait_for(
            connection.send(_outbound(CHANNEL, "after the cancel")), 4.0
        )
        assert isinstance(follow_up, str) and follow_up
    finally:
        gate.release()
        await close_client(connection, send_task)
    await assert_no_leftover_tasks(server)


async def test_cancellation_after_write_preserves_the_echoborne_msgid(
    server, tls_paths
):
    """Cancellation delivered after the write carries the echo evidence that
    already existed: the cancelled-attempt report keeps the server's msgid,
    so the attempt identity survives the cancellation.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    original = connection._client.connection.writer
    wrapper = FaultedWriter(original, gate=gate)
    connection._client.connection.writer = wrapper
    try:
        send_task = asyncio.ensure_future(
            connection.send(_outbound(CHANNEL, "evidenced cancel"))
        )
        await wait_until(
            lambda: connection._pending_echoes
            and connection._pending_echoes[0].future.done()
            and connection._pending_echoes[0].future.result() is not None
        )
        msgid = connection._pending_echoes[0].future.result()
        send_task.cancel()
        with pytest.raises(asyncio.CancelledError) as excinfo:
            await send_task
        assert isinstance(excinfo.value, SendCancelled)
        assert excinfo.value.msgid == msgid
    finally:
        if not gate.done():
            gate.set_result(None)
        connection._client.connection.writer = original
        await close_client(connection, send_task)
    await assert_no_leftover_tasks(server)


async def test_cancellation_after_write_and_a_late_echo_cannot_flip_the_outcome(
    tls_paths,
):
    """A correlated echo that arrives only after the cancelled outcome was
    reported is processed as an ordinary own line and cannot retcon the
    already-preserved outcome: the report keeps no msgid.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    try:
        connection, recorder = make_connection(instance, tls_paths)
        await connection.open()
        gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        original = connection._client.connection.writer
        wrapper = FaultedWriter(original, gate=gate)
        connection._client.connection.writer = wrapper
        try:
            send_task = asyncio.ensure_future(
                connection.send(_outbound(CHANNEL, "cancelled, then echoed"))
            )
            await wait_until(lambda: len(client_privmsg_lines(instance)) == 1)
            assert not send_task.done()
            send_task.cancel()
            with pytest.raises(asyncio.CancelledError) as excinfo:
                await send_task
            assert isinstance(excinfo.value, SendCancelled)
            assert excinfo.value.msgid is None
            # The server echoes only now, correlating by the write's token.
            token = _correlation_token(client_privmsg_lines(instance)[0])
            await instance.send_line(
                f"@msgid=late-1;+medre={token} "
                f":{NICK}!bridge@fake PRIVMSG {CHANNEL} :cancelled, then echoed"
            )
            await wait_until(lambda: len(recorder.lines) >= 1)
            late = recorder.lines[-1]
            assert late.own is True
            assert late.msgid == "late-1"
            # The reported outcome is unchanged by the late echo.
            assert excinfo.value.msgid is None
        finally:
            if not gate.done():
                gate.set_result(None)
            connection._client.connection.writer = original
            await close_client(connection, send_task)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Adapter seam: the cancelled send checkpoint
# ---------------------------------------------------------------------------


class _Sink:
    """Minimal ``ctx.admit_inbound`` double; the fixtures deliver only."""

    def __init__(self) -> None:
        self.events: list[object] = []

    async def __call__(self, event, provenance, attachment=None):
        from medre.core.ingress.types import AdmissionResult

        self.events.append(event)
        return AdmissionResult(
            event_id=event.event_id,
            created=True,
            provenance=provenance,
            work_status="pending",
        )


class _Stack:
    """One wired adapter lifetime with its context, sink and server."""

    def __init__(self, adapter, ctx, sink, server) -> None:
        self.adapter = adapter
        self.ctx = ctx
        self.sink = sink
        self.server = server

    def session(self):
        return self.adapter._session

    def client_writer(self):
        return self.session()._connection._client.connection.writer


async def build_stack(
    instance,
    tls_paths,
    *,
    report=None,
    **overrides,
) -> _Stack:
    module = _load()
    config = make_config(instance, **overrides)
    session_factory = functools.partial(
        IrcSession,
        connection_factory=functools.partial(
            module.IrcClient,
            tls_context_factory=client_tls_context_factory(tls_paths[0]),
        ),
    )
    adapter = IrcAdapter(config, session_factory=session_factory)
    sink = _Sink()

    async def publish(event) -> None:
        raise AssertionError("publish_inbound must not be used by the IRC adapter")

    ctx = AdapterContext(
        adapter_id=config.adapter_id,
        publish_inbound=publish,
        logger=logging.getLogger("irc-fix"),
        clock=lambda: datetime.now(UTC),
        shutdown_event=asyncio.Event(),
        admit_inbound=sink,
        report_delivery_feedback=report,
    )
    return _Stack(adapter, ctx, sink, instance)


async def healthy_within(stack: _Stack, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        if (await stack.adapter.health_check()).health == "healthy":
            return
        if loop.time() >= deadline:
            raise TimeoutError("adapter never became healthy")
        await asyncio.sleep(0.02)


def _provenance():
    event_id = f"ev-{uuid4().hex}"
    return DeliveryAttemptProvenance(
        event_id=event_id,
        delivery_plan_id=f"dp-{uuid4().hex}",
        target_adapter="irc-fix",
        target_channel=CHANNEL,
        outbox_id=f"ob-{uuid4().hex}",
        attempt_number=1,
        source="live",
        replay_run_id=None,
    )


def _rendered(text: str, provenance):
    return RenderingResult(
        event_id=provenance.event_id,
        target_adapter="irc-fix",
        target_channel=CHANNEL,
        payload={"text": text},
        metadata={},
        attempt_provenance=provenance,
    )


def _feedback_recorder():
    events: list[object] = []

    async def report(feedback) -> str:
        events.append(feedback)
        return "committed"

    return report, events


async def test_cancelled_delivery_reports_local_transport_evidence(tls_paths):
    """A cancelled delivery whose write already crossed reports the attempt
    to core as a completed deferred hand-off: the same attempt provenance
    comes back, with local-transport evidence — never a failed send.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        suppress_echo=True,
        sasl_username=USER,
        sasl_password=SECRET,
    )
    report, events = _feedback_recorder()
    try:
        built = await build_stack(instance, tls_paths, report=report)
        try:
            await built.adapter.start(built.ctx)
            await healthy_within(built)
            provenance = _provenance()
            gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            original = built.client_writer()
            wrapper = FaultedWriter(original, gate=gate)
            built.session()._connection._client.connection.writer = wrapper
            try:
                delivery = asyncio.create_task(
                    built.adapter.deliver(
                        _rendered("cancelled after write", provenance)
                    )
                )
                await wait_until(lambda: len(client_privmsg_lines(instance)) == 1)
                assert not delivery.done()
                delivery.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await delivery
                assert len(events) == 1
                event = events[0]
                assert isinstance(event, DeferredHandoffCompleted)
                assert event.attempt_provenance is provenance
                assert event.handoff.native_message_id is None
                assert event.handoff.confirmation_level == "local_transport"
            finally:
                if not gate.done():
                    gate.set_result(None)
                built.session()._connection._client.connection.writer = original
                await collect_send(delivery)
            # Exactly one wire attempt: the cancelled write was never retried.
            assert len(client_privmsg_lines(instance)) == 1
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_cancelled_delivery_reports_the_echoborne_native_id(tls_paths):
    """When the echo already named the server's msgid before the caller
    cancelled, the checkpoint reports that native id with remote-service
    confirmation: cancellation never demotes existing echo evidence.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
    )
    report, events = _feedback_recorder()
    try:
        built = await build_stack(instance, tls_paths, report=report)
        try:
            await built.adapter.start(built.ctx)
            await healthy_within(built)
            provenance = _provenance()
            gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            original = built.client_writer()
            wrapper = FaultedWriter(original, gate=gate)
            built.session()._connection._client.connection.writer = wrapper
            try:
                delivery = asyncio.create_task(
                    built.adapter.deliver(_rendered("evidenced cancel", provenance))
                )
                client = built.session()._connection
                await wait_until(
                    lambda: client._pending_echoes
                    and client._pending_echoes[0].future.done()
                    and client._pending_echoes[0].future.result() is not None
                )
                msgid = client._pending_echoes[0].future.result()
                delivery.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await delivery
                assert len(events) == 1
                event = events[0]
                assert isinstance(event, DeferredHandoffCompleted)
                assert event.attempt_provenance is provenance
                assert event.handoff.native_message_id == msgid
                assert event.handoff.confirmation_level == "remote_service"
            finally:
                if not gate.done():
                    gate.set_result(None)
                built.session()._connection._client.connection.writer = original
                await collect_send(delivery)
        finally:
            await built.adapter.stop(5.0)
    finally:
        await instance.stop()


async def test_cancelled_delivery_before_the_write_reports_no_checkpoint(tls_paths):
    """A cancellation landing immediately before the transport write reports
    nothing to core — the attempt never handed off, so no deferred
    completion may exist — and the adapter keeps delivering afterwards.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username=USER,
        sasl_password=SECRET,
    )
    report, events = _feedback_recorder()
    try:
        built = await build_stack(instance, tls_paths, report=report)
        try:
            await built.adapter.start(built.ctx)
            await healthy_within(built)
            client = built.session()._connection
            gate = WriteGate(client._client)
            try:
                delivery = asyncio.create_task(
                    built.adapter.deliver(_rendered("never written", _provenance()))
                )
                await wait_until(lambda: client._pending_echoes)
                assert not delivery.done()
                delivery.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await delivery
                assert events == []
                assert client_privmsg_lines(instance) == []
                assert client._pending_echoes == []
            finally:
                gate.release()
                await collect_send(delivery)
            # The cancelled attempt left the adapter fully serviceable.
            result = await asyncio.wait_for(
                built.adapter.deliver(_rendered("after the cancel", _provenance())),
                4.0,
            )
            assert result.confirmation_level == "remote_service"
            assert result.native_message_id
        finally:
            await built.adapter.stop(5.0)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()
