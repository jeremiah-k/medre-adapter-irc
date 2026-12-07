"""Shared SDK-free doubles for the IRC session and adapter tests.

This module is deliberately not named ``conftest.py`` (the scaffold owns
that file): tests import the helpers explicitly. Every double implements
the frozen :class:`~medre.adapters.irc.protocols.IrcConnection` seam and
records ``(name, loop_time)`` facts so lifecycle ORDER can be asserted,
not just counted.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from datetime import UTC, datetime

from medre.core.contracts.adapter import AdapterContext

from medre.adapters.irc.config import IrcConfig

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)


def make_config(**overrides: object) -> IrcConfig:
    """A validated fast-timing config: tests never wait on real delays."""
    values: dict[str, object] = {
        "adapter_id": "irc-test",
        "server": "irc.example.org",
        "channels": ("#medre",),
        "connect_timeout_seconds": 1.0,
        "reconnect_delay_seconds": 0.01,
        "reconnect_max_delay_seconds": 0.05,
        "send_timeout_seconds": 0.5,
        "send_pace_seconds": 0.01,
        "echo_window_seconds": 0.05,
        "relay_prefix": "",
    }
    values.update(overrides)
    return IrcConfig(**values).validate()  # type: ignore[arg-type]


async def eventually(predicate, timeout: float = 2.0) -> None:
    """Deterministic wait for a synchronous condition; no fixed sleeps."""
    async with asyncio.timeout(timeout):
        while not predicate():  # noqa: ASYNC110 - the predicate is arbitrary
            await asyncio.sleep(0.005)


def make_context(
    *,
    adapter_id: str = "irc-test",
    admitted: list | None = None,
    now: datetime | None = None,
):
    """Build ``(AdapterContext, admitted_events)`` with a recording sink.

    Durable admission returns a created ``AdmissionResult`` and refuses a
    repeated canonical event_id with ``DuplicateEventError``, replaying
    the two shapes core's dedup can take.
    """
    admitted = admitted if admitted is not None else []
    seen: set[str] = set()

    async def admit(event, provenance, attachment=None):
        from medre.core.contracts import DuplicateEventError
        from medre.core.ingress.types import AdmissionResult

        if event.event_id in seen:
            raise DuplicateEventError("already admitted")
        seen.add(event.event_id)
        admitted.append((event, provenance))
        return AdmissionResult(
            event_id=event.event_id,
            created=True,
            provenance=provenance,
            work_status="pending",
        )

    clock = (lambda: now) if now is not None else (lambda: NOW)
    ctx = AdapterContext(
        adapter_id,
        lambda event: admit(event, "live"),
        logging.getLogger("irc-test"),
        clock,
        asyncio.Event(),
        admit_inbound=admit,
    )
    return ctx, admitted


class FakeConnection:
    """IrcConnection double with an ordered event log for order proofs."""

    def __init__(
        self,
        config: IrcConfig,
        enqueue,
        *,
        log: list | None = None,
        open_error: Exception | None = None,
        open_delay: float = 0.0,
        stubborn_close: bool = False,
        close_error: Exception | None = None,
        healthy: bool = True,
        failed: bool = False,
        send_result: str | None = "echo-msgid",
        send_error: Exception | None = None,
    ) -> None:
        self.config = config
        self.enqueue = enqueue
        self.log = log if log is not None else []
        self.open_error = open_error
        self.open_delay = open_delay
        self.stubborn_close = stubborn_close
        self.close_error = close_error
        self._healthy = healthy
        self._failed = failed
        self.send_result = send_result
        self.send_error = send_error
        self.closed = asyncio.Event()
        self.release_close = asyncio.Event()
        self.send_calls: list = []
        self.close_count = 0

    def note(self, name: str) -> None:
        self.log.append((name, asyncio.get_running_loop().time()))

    async def open(self) -> None:
        self.note("open_start")
        if self.open_delay:
            await asyncio.sleep(self.open_delay)
        if self.open_error is not None:
            raise self.open_error
        self.note("open_end")

    async def wait_closed(self) -> None:
        await self.closed.wait()
        self.note("wait_closed")

    async def close(self) -> None:
        self.note("close_start")
        if self.stubborn_close:
            # Ignores cancellation: the deadline is an upper bound on
            # waiting, never proof that this coroutine obeyed.
            try:
                await self.release_close.wait()
            except asyncio.CancelledError:
                await self.release_close.wait()
        await asyncio.sleep(0)
        if self.close_error is not None:
            raise self.close_error
        self.close_count += 1
        self.closed.set()
        self.note("close_end")

    async def send(self, line):
        self.note("send")
        if self.send_error is not None:
            raise self.send_error
        self.send_calls.append(line)
        return self.send_result

    @property
    def ready(self) -> bool:
        return not self.closed.is_set()

    @property
    def healthy(self) -> bool:
        return self._healthy and self.ready

    @property
    def failed(self) -> bool:
        return self._failed


class Factory:
    """Connection factory that keeps every double it built.

    With ``first_open_succeeds=True`` the ``open_error`` kwarg is withheld
    from the first connection only: the session starts healthy and every
    replacement fails, which is how reconnect backoff accumulates.
    """

    def __init__(self, *, first_open_succeeds: bool = False, **kwargs) -> None:
        self.first_open_succeeds = first_open_succeeds
        self.kwargs = kwargs
        self.connections: list[FakeConnection] = []

    def __call__(self, config, enqueue):
        params = dict(self.kwargs)
        if self.first_open_succeeds and not self.connections:
            params.pop("open_error", None)
        connection = FakeConnection(config, enqueue, **params)
        self.connections.append(connection)
        return connection


class FakeSession:
    """IrcSession double for adapter-level tests (no real lifecycle)."""

    def __init__(self, config, receive) -> None:
        self.config = config
        self.receive = receive
        self.start_calls = 0
        self.stop_timeouts: list[float] = []
        self.start_error: Exception | None = None
        self.health_value = "healthy"
        self.sent: list = []
        self._results: deque = deque(["echo-msgid"])
        self.state = "healthy"
        self.dropped_inbound = 0
        self.failed_inbound = 0
        self.filtered_inbound = 0
        self.reconnects = 0

    async def start(self) -> None:
        self.start_calls += 1
        if self.start_error is not None:
            raise self.start_error

    async def stop(self, timeout: float = 5.0) -> None:
        self.stop_timeouts.append(timeout)

    async def health(self) -> str:
        return self.health_snapshot()

    def health_snapshot(self) -> str:
        return self.health_value

    async def send(self, line):
        self.sent.append(line)
        if not self._results:
            return "echo-msgid"
        result = self._results.popleft()
        if isinstance(result, Exception):
            raise result
        return result

    def startup_info(self) -> dict:
        return self.config.startup_info()

    def diagnostics(self) -> dict:
        return {
            "state": self.state,
            "health": self.health_value,
            "dropped_inbound": self.dropped_inbound,
            "failed_inbound": self.failed_inbound,
            "filtered_inbound": self.filtered_inbound,
            "reconnects": self.reconnects,
        }
