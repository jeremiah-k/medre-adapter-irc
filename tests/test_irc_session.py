"""IRC session lifecycle, bounded ingress and paced egress (SDK-free).

Every test drives the frozen ``IrcConnection`` seam through the
instrumented double from ``irc_session_helpers``; lifecycle order is
asserted from the double's ``(event, loop_time)`` log, never from sleeps.
"""

import asyncio
import logging

import pytest
from irc_session_helpers import Factory, FakeConnection, eventually, make_config
from medre.core.contracts.adapter import AdapterPermanentError, AdapterSendError

from medre.adapters.irc.protocols import InboundLine, OutboundLine
from medre.adapters.irc.session import IrcSession, _SessionPhase

PERMANENT = AdapterPermanentError(
    "IRC SASL authentication failed; check sasl_username and sasl_password"
)


def line(**overrides) -> InboundLine:
    values: dict[str, object] = {"channel": "#medre", "nick": "alice", "text": "hi"}
    values.update(overrides)
    return InboundLine(**values)


def outbound(text: str) -> OutboundLine:
    return OutboundLine(target="#medre", text=text)


def make_session(factory, config=None, receive=None) -> IrcSession:
    if receive is None:

        async def receive(item):  # pragma: no cover - default sink
            pass

    return IrcSession(config or make_config(), receive, connection_factory=factory)


def log_times(log, name):
    return [t for event, t in log if event == name]


# ---------------------------------------------------------------------------
# start: NEW/STARTING -> ACTIVE, bounded by connect_timeout_seconds
# ---------------------------------------------------------------------------


class DiesAfterReadiness(Factory):
    """Factory whose first connection dies as readiness is signalled.

    The death callback is queued ahead of start()'s waiter, reproducing
    the reader-task ordering of a real socket loss: readiness resolves
    for a connection that is already gone by the time start() checks it.
    Every replacement connection fails to open immediately.
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._first: FakeConnection | None = None

    def __call__(self, config, enqueue):
        if self._first is None:

            class LossAtReadiness(FakeConnection):
                async def wait_closed(self):
                    # Queue the loss during the runner's own step, behind
                    # the readiness signal: start()'s waiter and the loss
                    # then run in the reader-task ordering of a real
                    # socket that dies as readiness is signalled.
                    asyncio.get_running_loop().call_soon(self.closed.set)
                    await self.closed.wait()

            connection = LossAtReadiness(config, enqueue)
            self._first = connection
        else:
            connection = FakeConnection(
                config, enqueue, open_error=self.kwargs.get("open_error")
            )
        self.connections.append(connection)
        return connection


async def test_startup_socket_loss_waits_out_replacement_as_transient():
    """A loss at readiness is transport failure, never an operator stop.

    The connection can die between the runner's readiness signal and
    start()'s own check. Nobody called stop(), so start() waits for the
    replacement inside the startup budget and surfaces the transient
    timeout wording — never the stopped-before-readiness record — while
    the session keeps owning its own recovery.
    """
    factory = DiesAfterReadiness(open_error=AdapterSendError("refused"))
    config = make_config(
        connect_timeout_seconds=0.5,
        reconnect_delay_seconds=0.02,
        reconnect_max_delay_seconds=0.05,
    )
    session = make_session(factory, config)
    task = asyncio.create_task(session.start())
    with pytest.raises(
        AdapterSendError, match="Timed out waiting for IRC registration"
    ):
        await asyncio.wait_for(task, 5.0)
    assert factory._first.close_count == 1  # the dead connection was retired
    await session.stop()
    assert session._phase is _SessionPhase.STOPPED


async def test_start_reaches_active_and_reports_healthy():
    factory = Factory()
    session = make_session(factory)
    assert await session.health() == "unknown"
    await session.start()
    assert session._phase is _SessionPhase.ACTIVE
    assert session.state == "healthy"
    assert await session.health() == "healthy"
    assert session.reconnects == 0
    await session.stop()
    assert await session.health() == "unknown"


async def test_stop_reports_to_the_startup_it_interrupted_not_a_later_start():
    """A stop attributes its interruption to the startup it cancelled.

    stop() retires startup A; the caller may start B before A's task
    resumes. B resets the shared stop-requested flag, so A must identify
    the interruption through its own cancelled readiness future and
    surface the stopped record — never a bare CancelledError the caller
    of A never sent.
    """
    factory = Factory(open_delay=30.0)
    session = make_session(factory)
    first = asyncio.create_task(session.start())
    await eventually(lambda: session._phase is _SessionPhase.STARTING)
    await session.stop(timeout=0.5)
    second = asyncio.create_task(session.start())
    await eventually(lambda: session._phase is _SessionPhase.STARTING)
    with pytest.raises(AdapterSendError, match="stopped before readiness"):
        await first
    assert not second.done()  # the later startup still owns the session
    assert factory.connections[0].close_count == 1
    await session.stop()
    assert session._phase is _SessionPhase.STOPPED


async def test_second_concurrent_start_is_refused():
    entered = asyncio.Event()
    release = asyncio.Event()

    class Slow(Factory):
        def __call__(self, config, enqueue):
            connection = Factory.__call__(self, config, enqueue)
            original = connection.open

            async def open():
                entered.set()
                await release.wait()
                await original()

            connection.open = open
            return connection

    factory = Slow()
    session = make_session(factory)
    first = asyncio.create_task(session.start())
    await eventually(entered.is_set)
    with pytest.raises(RuntimeError, match="already active"):
        await session.start()
    assert len(factory.connections) == 1
    release.set()
    await first
    await session.stop()


async def test_start_timeout_raises_adapter_send_error_and_cleans_up():
    factory = Factory(open_delay=5.0)
    session = make_session(factory, make_config(connect_timeout_seconds=0.05))
    with pytest.raises(AdapterSendError, match="Timed out waiting for IRC"):
        await session.start()
    # Bounded startup stop retired the in-flight connection: closed once.
    assert factory.connections[0].close_count == 1
    assert session._phase is _SessionPhase.STOPPED
    assert await session.health() == "unknown"


async def test_permanent_failure_is_terminal_no_replacement_start_raises_reason():
    factory = Factory(open_error=PERMANENT)
    session = make_session(factory)
    with pytest.raises(AdapterPermanentError, match="SASL authentication failed"):
        await session.start()
    assert len(factory.connections) == 1, "a terminal failure must not be replaced"
    assert await session.health() == "failed"
    assert session.reconnects == 0


async def test_midrun_permanent_failure_stops_replacement_and_reports_failed():
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]
    connection._failed = True
    connection.closed.set()
    await eventually(lambda: session.state == "failed")
    assert len(factory.connections) == 1, "failed=True never self-corrects"
    assert session.reconnects == 0
    assert await session.health() == "failed"
    await session.stop()
    assert await session.health() == "failed"


# ---------------------------------------------------------------------------
# reconnect: bounded exponential backoff, counted, sends refuse while down
# ---------------------------------------------------------------------------


async def test_connection_loss_replaces_connection_with_bounded_backoff():
    log: list = []
    factory = Factory(log=log)
    config = make_config(reconnect_delay_seconds=0.05, reconnect_max_delay_seconds=0.1)
    session = make_session(factory, config)
    await session.start()
    assert session.state == "healthy"
    factory.connections[0].closed.set()
    await eventually(lambda: len(factory.connections) >= 2)
    await eventually(lambda: session.state == "healthy")
    assert session.reconnects == 1
    # First backoff slot equals the configured base delay.
    gap = log_times(log, "open_start")[1] - log_times(log, "close_end")[0]
    assert gap >= 0.05
    # Sends while disconnected are refused transiently, never queued.
    factory.connections[1].closed.set()
    await eventually(lambda: session.state == "degraded")
    with pytest.raises(AdapterSendError, match="not ready"):
        await session.send(outbound("too late"))
    assert factory.connections[1].send_calls == []
    await session.stop()


async def test_backoff_doubles_and_clamps_at_the_maximum(caplog):
    # k counts consecutive reconnection attempts that never reached
    # registered-and-joined; a successful open resets k, so doubling is
    # proven against a network that accepts the first registration and
    # then refuses every replacement.
    log: list = []
    factory = Factory(
        log=log,
        first_open_succeeds=True,
        open_error=AdapterSendError("IRC connection refused"),
    )
    config = make_config(reconnect_delay_seconds=0.05, reconnect_max_delay_seconds=0.1)
    session = make_session(factory, config)
    await session.start()
    factory.connections[0].closed.set()
    for expected_connections in (3, 4, 5):
        await eventually(lambda n=expected_connections: len(factory.connections) >= n)
    await eventually(lambda: session.state == "degraded")
    starts = log_times(log, "open_start")
    closes = log_times(log, "close_end")
    first_gap = starts[1] - closes[0]  # base delay: 0.05
    second_gap = starts[2] - closes[1]  # doubled: 0.10
    third_gap = starts[3] - closes[2]  # clamped: no overshoot past 0.10
    # Wall-clock gaps only bound from below: loop lateness can inflate
    # any measured gap. The requested delays below are the proof.
    assert first_gap >= 0.05
    assert second_gap >= 0.10
    assert third_gap >= 0.10
    requested = [
        float(match)
        for record in caplog.records
        if record.levelno == logging.WARNING
        for match in __import__("re").findall(
            r"reconnecting in (\S+) s", record.getMessage()
        )
    ]
    assert requested[:3] == [0.05, 0.1, 0.1], requested
    assert session.reconnects >= 3
    await session.stop()


# ---------------------------------------------------------------------------
# ingress: bounded queue, overflow drop, own/action filter, admission counting
# ---------------------------------------------------------------------------


async def test_queue_overflow_drops_and_counts_with_warning(caplog):
    release = asyncio.Event()
    received = []

    async def receive(item):
        await release.wait()
        received.append(item)

    factory = Factory()
    session = make_session(factory, make_config(inbound_queue_size=2), receive)
    await session.start()
    session._enqueue(line(text="first"))
    await eventually(lambda: session._queue.qsize() == 0 and bool(received) is False)
    # The worker is now blocked inside receive; the queue can be filled.
    session._enqueue(line(text="q1"))
    session._enqueue(line(text="q2"))
    with caplog.at_level(logging.WARNING, logger="medre.adapters.irc.session"):
        session._enqueue(line(text="q3"))
    assert session.dropped_inbound == 1
    assert any(
        record.getMessage() == "IRC inbound queue is full; message was not admitted"
        for record in caplog.records
    )
    release.set()
    await eventually(lambda: len(received) == 3)
    assert [item.text for item in received] == ["first", "q1", "q2"]
    await session.stop()


async def test_own_and_action_lines_are_filtered_before_admission():
    received = []

    async def receive(item):
        received.append(item)

    factory = Factory()
    session = make_session(factory, receive=receive)
    await session.start()
    session._enqueue(line(nick="medre", text="own echo", own=True))
    session._enqueue(line(text="/me smiles", action=True))
    assert session.filtered_inbound == 2
    assert received == []
    session._enqueue(line(text="real"))
    await eventually(lambda: len(received) == 1)
    assert received[0].text == "real"
    await session.stop()


async def test_failed_admission_is_counted_never_silently_lost():
    async def receive(item):
        raise RuntimeError("core storage unavailable")

    factory = Factory()
    session = make_session(factory, receive=receive)
    await session.start()
    session._enqueue(line(text="will fail"))
    await eventually(lambda: session.failed_inbound == 1)
    assert session.dropped_inbound == 0
    await session.stop()


async def test_degraded_health_while_an_allowed_channel_is_unjoined():
    factory = Factory(healthy=False)
    session = make_session(factory)
    await session.start()
    assert await session.health() == "degraded"
    await session.stop()
    assert await session.health() == "unknown"


# ---------------------------------------------------------------------------
# egress: budget re-check, pace gate, honest transport refusals
# ---------------------------------------------------------------------------


async def test_send_refuses_oversize_body_before_any_write():
    factory = Factory()
    session = make_session(factory, make_config(max_text_bytes=400))
    await session.start()
    with pytest.raises(AdapterPermanentError, match="at most 400 bytes"):
        await session.send(outbound("x" * 401))
    with pytest.raises(AdapterPermanentError, match="nonempty"):
        await session.send(outbound(""))
    assert factory.connections[0].send_calls == []
    await session.stop()


async def test_send_enforces_the_configured_budget_not_the_wire_ceiling():
    factory = Factory()
    session = make_session(factory, make_config(max_text_bytes=60))
    await session.start()
    with pytest.raises(AdapterPermanentError, match="at most 60 bytes"):
        await session.send(outbound("x" * 61))
    assert factory.connections[0].send_calls == []
    assert await session.send(outbound("x" * 60)) == "echo-msgid"
    await session.stop()


async def test_send_paces_lines_at_least_send_pace_seconds_apart():
    log: list = []
    factory = Factory(log=log)
    session = make_session(factory, make_config(send_pace_seconds=0.05))
    await session.start()
    first = await session.send(outbound("one"))
    second = await session.send(outbound("two"))
    assert first == "echo-msgid" and second == "echo-msgid"
    sends = log_times(log, "send")
    assert sends[1] - sends[0] >= 0.05
    await session.stop()


async def test_pace_gate_fails_transiently_without_writing():
    factory = Factory()
    config = make_config(send_pace_seconds=0.5, send_timeout_seconds=0.05)
    session = make_session(factory, config)
    await session.start()
    await session.send(outbound("first"))
    with pytest.raises(AdapterSendError, match="pace slot was not available"):
        await session.send(outbound("second"))
    assert [item.text for item in factory.connections[0].send_calls] == ["first"]
    await session.stop()


async def test_stop_during_startup_is_a_typed_error_not_cancellation():
    """A stop racing startup surfaces a typed error, never CancelledError.

    stop() cancels the readiness future from its own cleanup; the caller
    of start() cancelled nothing, so start() must report the retired
    startup as a transient AdapterSendError instead of a bare
    CancelledError that a structured supervisor would misread as
    cancellation of the caller's own scope (M-2, probe p48 part A).
    """
    factory = Factory(open_delay=30.0)
    session = make_session(factory)
    task = asyncio.create_task(session.start())
    await eventually(lambda: session._phase is _SessionPhase.STARTING)
    await session.stop(timeout=0.5)
    with pytest.raises(AdapterSendError, match="stopped before readiness"):
        await task
    assert factory.connections[0].close_count == 1
    await session.stop()


async def test_replacement_during_a_paced_send_refuses_transiently():
    """The pace slot never hides a dead connection: re-check at wake.

    A send sleeping in its pace slot when its connection dies must raise a
    transient ``AdapterSendError`` at the wake-time gate and must never
    write through either the dead or the replacement connection (review
    thread 28; the actual-replacement-during-pace regression).
    """
    factory = Factory(open_delay=0.5)
    session = make_session(factory, make_config(send_pace_seconds=0.2))
    await session.start()
    await session.send(outbound("first"))
    first = factory.connections[0]
    paced = asyncio.create_task(session.send(outbound("paced")))
    await eventually(lambda: session._send_lock.locked())
    first.closed.set()  # the connection dies while the send is pacing
    with pytest.raises(AdapterSendError, match="session is not ready"):
        await paced
    assert all(connection.send_calls == [] for connection in factory.connections[1:])
    assert first.send_calls == [outbound("first")]
    await session.stop()


async def test_native_transport_error_raises_transiently():
    factory = Factory(send_error=RuntimeError("socket went away"))
    session = make_session(factory)
    await session.start()
    with pytest.raises(AdapterSendError, match="transport write failed"):
        await session.send(outbound("lost"))
    await session.stop()


# ---------------------------------------------------------------------------
# stop: the numbered sequence and its order proofs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("timeout", [True, float("nan"), float("inf"), -1])
async def test_invalid_stop_timeout_rejected_before_touching_ownership(
    timeout,
):
    factory = Factory()
    session = make_session(factory)
    with pytest.raises(ValueError, match="finite and nonnegative"):
        await session.stop(timeout=timeout)
    assert session._phase is _SessionPhase.NEW, "budget validation precedes ownership"
    assert factory.connections == []


async def test_stop_closes_connection_exactly_once_when_runner_is_mid_reconnect():
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]
    connection.closed.set()
    await eventually(lambda: session.state == "degraded")
    # Pin the cancel ORDER (R1 H9: swapping the tuple survived the whole
    # suite): the reconnect runner owns connection replacement, so its
    # cancellation must be requested before the worker's.
    order: list[str] = []
    runner = session._runner
    worker = session._worker
    assert runner is not None and worker is not None
    original_runner_cancel = runner.cancel
    original_worker_cancel = worker.cancel

    def instrumented_runner_cancel(*args: object) -> None:
        order.append("runner")
        original_runner_cancel(*args)

    def instrumented_worker_cancel(*args: object) -> None:
        order.append("worker")
        original_worker_cancel(*args)

    runner.cancel = instrumented_runner_cancel  # type: ignore[method-assign]
    worker.cancel = instrumented_worker_cancel  # type: ignore[method-assign]
    try:
        await session.stop(timeout=1.0)
    finally:
        runner.cancel = original_runner_cancel  # type: ignore[method-assign]
        worker.cancel = original_worker_cancel  # type: ignore[method-assign]
    assert order.index("runner") < order.index("worker"), order
    assert connection.close_count == 1, "close is awaited exactly once"
    assert len(factory.connections) == 1, "no replacement may appear after cancel"
    assert session._phase is _SessionPhase.STOPPED
    assert await session.health() == "unknown"


async def test_stop_order_no_receive_callback_runs_after_close_is_awaited():
    log: list = []
    factory = Factory(log=log)
    release = asyncio.Event()
    received = []
    receive_starts = []

    async def receive(item):
        receive_starts.append(asyncio.get_running_loop().time())
        try:
            await release.wait()
        except asyncio.CancelledError:
            log.append(("receive_cancelled", asyncio.get_running_loop().time()))
            raise
        received.append(item)

    session = make_session(factory, make_config(inbound_queue_size=8), receive)
    await session.start()
    session._enqueue(line(text="in-flight"))
    await eventually(lambda: len(receive_starts) == 1)
    session._enqueue(line(text="queued"))
    await session.stop(timeout=1.0)
    # Order proof: the worker was cancelled BEFORE close was awaited.
    close_starts = log_times(log, "close_start")
    assert len(close_starts) == 1
    cancelled = log_times(log, "receive_cancelled")[0]
    assert receive_starts[-1] <= cancelled <= close_starts[0]
    # The in-flight line never completed admission and the queued one was
    # never half-admitted; both are counted, not faked.
    assert received == []
    assert session.dropped_inbound == 2
    assert factory.connections[0].close_count == 1
    assert session._phase is _SessionPhase.STOPPED
    release.set()


async def test_stop_with_stubborn_close_ends_abandoned_never_fake_stopped():
    factory = Factory(stubborn_close=True)
    session = make_session(factory)
    await session.start()
    # The deadline is an upper bound on waiting only: stop must NOT report
    # success while the connection ignores cancellation, and it must not
    # leak a CancelledError outward (RuntimeError is the honest signal).
    with pytest.raises(RuntimeError, match="cancellation-resistant"):
        await asyncio.wait_for(session.stop(timeout=0.05), 2.0)
    assert session._phase is _SessionPhase.ABANDONED
    assert await session.health() == "failed"
    with pytest.raises(RuntimeError, match="not fully retired"):
        await session.start()
    with pytest.raises(AdapterSendError):
        await session.send(outbound("refused"))
    factory.connections[0].release_close.set()
    await asyncio.wait([session._cleanup], timeout=2.0)
    assert factory.connections[0].close_count == 1
    await session.stop()
    assert session._phase is _SessionPhase.STOPPED
    assert await session.health() == "unknown"


async def test_second_stop_after_clean_retirement_is_a_noop():
    factory = Factory()
    session = make_session(factory)
    await session.start()
    await session.stop(timeout=1.0)
    assert factory.connections[0].close_count == 1
    await session.stop(timeout=1.0)
    assert factory.connections[0].close_count == 1, "close is never repeated"
    assert session._phase is _SessionPhase.STOPPED


async def test_restart_after_completed_stop_reaches_active_with_fresh_queue():
    received = []

    async def receive(item):
        received.append(item)

    factory = Factory()
    session = make_session(factory, receive=receive)
    await session.start()
    session._enqueue(line(text="unconsumed"))
    await session.stop(timeout=1.0)
    assert session.dropped_inbound == 1
    await session.start()
    assert session._phase is _SessionPhase.ACTIVE
    assert await session.health() == "healthy"
    assert len(factory.connections) == 2
    session._enqueue(line(text="fresh"))
    await eventually(lambda: len(received) == 1)
    assert received[0].text == "fresh"
    assert session.dropped_inbound == 1, "counters belong to the previous lifetime"
    await session.stop()


async def test_lines_arriving_after_stopping_are_counted_not_silent():
    """An enqueue during the stopping window counts as dropped (R1 H7).

    The client's inbound handlers can outlive the stop cancellation (pydle
    does not cancel on_raw tasks at disconnect), so ``_enqueue`` can fire
    after the phase left STARTING/ACTIVE. The line is lost either way —
    the session must say so in its counter instead of returning silently.
    """
    factory = Factory(stubborn_close=True)
    session = make_session(factory)
    await session.start()
    stopping = asyncio.create_task(session.stop(timeout=1.0))
    await eventually(lambda: session._phase is _SessionPhase.STOPPING)
    before = session.dropped_inbound
    session._enqueue(InboundLine(channel="#medre", nick="eve", text="during stopping"))
    assert session.dropped_inbound == before + 1
    factory.connections[0].release_close.set()
    await stopping


async def test_cleanup_failure_logs_one_warning_and_stays_abandoned(
    monkeypatch, caplog
):
    """A close() that genuinely fails stays ABANDONED and is logged.

    The committed form of the shutdown instrumentation (round of
    2026-12-05): stop() used to retrieve the cleanup task's exception and
    discard it silently, so an operator could never read WHY a stop
    failed. One WARNING carries the cause; the honest ABANDONED outcome
    is unchanged.
    """
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]

    async def failing_close() -> None:
        raise ConnectionResetError("the socket is already gone")

    connection.close = failing_close  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        # The honest raise is preserved: a stop whose cleanup genuinely
        # failed never claims success.
        with pytest.raises(RuntimeError, match="failed native connection cleanup"):
            await session.stop(timeout=1.0)
    assert session._phase is _SessionPhase.ABANDONED
    assert await session.health() == "failed"
    warnings = [
        record
        for record in caplog.records
        if record.levelno == logging.WARNING
        and "cleanup" in record.getMessage().lower()
    ]
    assert len(warnings) == 1
    assert "ConnectionResetError" in "".join(
        record.getMessage() for record in warnings
    ) or any("ConnectionResetError" in str(record.exc_info) for record in warnings)


# ---------------------------------------------------------------------------
# One failure, one WARNING: the operator can read why a stop failed
# ---------------------------------------------------------------------------


async def test_close_failure_during_active_replacement_logs_one_warning(caplog):
    """Loss while ACTIVE + failing cleanup: exactly one WARNING, ABANDONED."""
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]

    async def failing_close() -> None:
        raise ConnectionResetError("the socket is already gone")

    connection.close = failing_close  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        connection.closed.set()
        await eventually(lambda: session._phase is _SessionPhase.ABANDONED)
    assert await session.health() == "failed"
    cleanup_warnings = [
        record
        for record in caplog.records
        if record.levelno == logging.WARNING and "cleanup failed" in record.getMessage()
    ]
    assert len(cleanup_warnings) == 1, caplog.records
    assert "ConnectionResetError" in cleanup_warnings[0].getMessage()


async def test_close_failure_on_stop_while_active_logs_one_warning(caplog):
    """stop() while ACTIVE + failing cleanup: one WARNING, honest raise."""
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]

    async def failing_close() -> None:
        raise ConnectionResetError("the socket is already gone")

    connection.close = failing_close  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        with pytest.raises(RuntimeError, match="failed native connection cleanup"):
            await session.stop(timeout=1.0)
    assert session._phase is _SessionPhase.ABANDONED
    cleanup_warnings = [
        record
        for record in caplog.records
        if record.levelno == logging.WARNING
        and (
            "cleanup failed" in record.getMessage()
            or "shutdown task" in record.getMessage()
        )
    ]
    assert len(cleanup_warnings) == 1, caplog.records
    assert "ConnectionResetError" in cleanup_warnings[0].getMessage()


async def test_followup_stop_waits_for_the_same_native_close():
    factory = Factory(stubborn_close=True)
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]
    connection.closed.set()
    await eventually(lambda: session._cleanup is not None)
    with pytest.raises(RuntimeError, match="cancellation-resistant"):
        await session.stop(timeout=0.01)
    cleanup = session._cleanup
    second = asyncio.create_task(session.stop(timeout=1.0))
    await eventually(lambda: session._phase is _SessionPhase.STOPPING)
    assert session._cleanup is cleanup
    assert not cleanup.cancelled()
    connection.release_close.set()
    await second
    assert connection.close_count == 1
    assert session._phase is _SessionPhase.STOPPED


async def test_healthy_connection_loss_logs_one_warning_with_the_delay():
    """A lost healthy connection warns exactly once, naming the delay.

    wait_closed() returning normally used to fall through to the backoff
    without any record above DEBUG: an operator watching WARNING and above
    saw the loss only through pydle's false ERROR narrative. The session
    owns the story: exactly one WARNING with the computed reconnect delay,
    and a successful reconnect adds no further WARNING. A direct collector
    on the session logger keeps the proof independent of root-handler
    timing.
    """
    factory = Factory()
    session = make_session(
        factory,
        make_config(reconnect_delay_seconds=0.1, reconnect_max_delay_seconds=0.1),
    )
    await session.start()
    connection = factory.connections[0]
    session_logger = logging.getLogger("medre.adapters.irc.session")
    records: list[logging.LogRecord] = []

    class Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    collector = Collector(level=logging.DEBUG)
    session_logger.addHandler(collector)
    previous_level = session_logger.level
    session_logger.setLevel(logging.INFO)
    try:
        connection.closed.set()
        # `reconnects` advances right past the warning site, so this
        # conjunction is only true once the loss record exists; waiting on
        # the state alone would race the still-healthy pre-loss value.
        await eventually(lambda: session.reconnects >= 1 and session.state == "healthy")
        assert await session.health() == "healthy"
    finally:
        session_logger.removeHandler(collector)
        session_logger.setLevel(previous_level)
        # Retire the session before asserting: a live reconnect loop must
        # never outlive the test's event loop.
        await session.stop(timeout=2.0)

    lost = [
        record
        for record in records
        if record.levelno == logging.WARNING
        and "IRC connection lost; reconnecting in" in record.getMessage()
    ]
    assert len(lost) == 1, [r.getMessage() for r in records]
    assert lost[0].getMessage() == "IRC connection lost; reconnecting in 0.1 s"
    assert len([r for r in records if r.levelno == logging.WARNING]) == 1


async def test_degraded_membership_keeps_a_live_connection_delivering():
    """Partial membership is degraded, never a bridge-wide send wedge (M-3).

    The session requires a live registered connection; per-destination
    admission happens on the connection, so a configured channel that lost
    membership no longer blocks delivery to the channels that are still
    joined. Health reads degraded so operators still see the gap.
    """
    factory = Factory()
    session = make_session(factory)
    await session.start()
    connection = factory.connections[0]
    connection._healthy = False
    assert session.health_snapshot() == "degraded"
    assert session.diagnostics()["health"] == "degraded"
    msgid = await session.send(outbound("still flows"))
    assert msgid == "echo-msgid"
    assert [item.text for item in connection.send_calls] == ["still flows"]
    await session.stop()


async def test_retired_connection_callback_cannot_admit_after_restart():
    received = []
    factory = Factory()

    async def receive(item):
        received.append(item)

    session = make_session(factory, receive=receive)
    await session.start()
    old = factory.connections[0]
    await session.stop()
    await session.start()
    old.enqueue(line(text="retired"))
    factory.connections[1].enqueue(line(text="current"))
    await eventually(lambda: len(received) == 1)
    assert received[0].text == "current"
    await session.stop()


async def test_native_uncertain_outcome_remains_nonretryable():
    failure = AdapterSendError("IRC post-write outcome is unknown", transient=False)
    factory = Factory(send_error=failure)
    session = make_session(factory)
    await session.start()
    try:
        with pytest.raises(AdapterSendError) as exc:
            await session.send(outbound("unknown"))
        assert exc.value is failure
        assert exc.value.transient is False
    finally:
        await session.stop()
