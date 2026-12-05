"""Bounded ingress and lifetime reconnect ownership for one IRC network.

The public surface below is frozen: the client set and the scaffold tests
code against these names. The session never imports pydle; it owns the
lifecycle state machine, the bounded ingress queue, admission, and reconnect
decisions, and drives one :class:`~medre.adapters.irc.protocols.IrcConnection`
at a time.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from enum import Enum
from typing import Protocol

from medre.core.contracts.adapter import AdapterPermanentError, AdapterSendError

from medre.adapters.irc.config import IrcConfig
from medre.adapters.irc.protocols import InboundLine, OutboundLine

from .config import TEXT_BYTES_LIMIT as _TEXT_BYTES_LIMIT
from .protocols import validate_stop_timeout

_logger = logging.getLogger(__name__)

_QUEUE_FULL_WARNING = "IRC inbound queue is full; message was not admitted"


class _SessionPhase(Enum):
    """Reconnect-loop lifecycle; health is a separate native observation."""

    NEW = "new"
    STARTING = "starting"
    ACTIVE = "active"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ABANDONED = "abandoned"


_PHASE_TRANSITIONS: dict[_SessionPhase, frozenset[_SessionPhase]] = {
    _SessionPhase.NEW: frozenset({_SessionPhase.STARTING, _SessionPhase.STOPPING}),
    _SessionPhase.STARTING: frozenset({_SessionPhase.ACTIVE, _SessionPhase.STOPPING}),
    _SessionPhase.ACTIVE: frozenset({_SessionPhase.STOPPING}),
    _SessionPhase.STOPPING: frozenset({_SessionPhase.STOPPED, _SessionPhase.ABANDONED}),
    _SessionPhase.STOPPED: frozenset({_SessionPhase.STARTING}),
    _SessionPhase.ABANDONED: frozenset({_SessionPhase.STOPPING}),
}


class _SessionConnection(Protocol):
    """Alias of the frozen connection contract, for local annotations."""

    async def open(self) -> None: ...

    async def wait_closed(self) -> None: ...

    async def close(self) -> None: ...

    async def send(self, line: OutboundLine) -> str | None: ...

    @property
    def healthy(self) -> bool: ...

    @property
    def failed(self) -> bool: ...


class IrcSession:
    """One configured IRC network: connect, reconnect, admit, send, stop.

    Session → client obligations (what the session guarantees to every
    connection it owns):

    * ``open`` is always awaited inside a deadline
      (``connect_timeout_seconds``); the session treats
      ``AdapterPermanentError`` as terminal and never replaces a connection
      that failed permanently.
    * Exactly one connection is owned at a time; the previous one is closed
      (``close`` awaited) before a replacement is constructed.
    * ``receive`` callbacks run on the session's bounded ingress queue
      worker, never on the client's reader loop; a slow consumer can only
      fill ``inbound_queue_size`` and then drop, never block the wire.
    * ``send`` is only called while the connection is ``healthy``; lines are
      paced at least ``send_pace_seconds`` apart, and the byte budget the
      renderer promised is re-checked per target before any write.
    * ``close`` is awaited exactly once per connection within the stop
      deadline; the session never abandons a connection silently.

    Client → session obligations (what the session relies on):

    * ``open`` either reaches registered-and-joined or raises; it never
      leaves a half-negotiated connection that later becomes usable.
    * ``wait_closed`` resolves exactly once per connection when the socket
      is gone, and ``receive`` is not called after it resolves.
    * Own lines are marked ``own=True`` and never marked otherwise; the
      session drops them without admission.
    * ``send`` returns the echo ``msgid`` only when the server echo for that
      write was observed inside ``echo_window_seconds``; it never invents a
      native identity from a local write.
    * ``failed`` becomes ``True`` only for non-retryable (auth/TLS-identity)
      conditions and never resets afterwards.
    """

    def __init__(
        self,
        config: IrcConfig,
        receive: Callable[[InboundLine], Awaitable[None]],
        *,
        connection_factory: Callable[..., _SessionConnection] | None = None,
    ) -> None:
        """Bind config, admission callback and an optional test factory."""
        self.config = config
        self.receive = receive
        self._connection_factory = connection_factory
        self._connection: _SessionConnection | None = None
        self._runner: asyncio.Task[None] | None = None
        self._worker: asyncio.Task[None] | None = None
        self._ready: asyncio.Future[None] | None = None
        self._queue: asyncio.Queue[InboundLine] = asyncio.Queue(
            maxsize=config.inbound_queue_size
        )
        self._phase = _SessionPhase.NEW
        self.state = "unknown"
        self._stop_lock = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self._next_send_at = 0.0
        self._backoff_attempt = 0
        self._terminal_permanent = False
        self.dropped_inbound = 0
        self.failed_inbound = 0
        self.filtered_inbound = 0
        self.invalid_time_tag = 0
        self.reconnects = 0

    def _transition(self, phase: _SessionPhase) -> None:
        if phase is self._phase:
            return
        if phase not in _PHASE_TRANSITIONS[self._phase]:
            raise RuntimeError("Invalid IRC session lifecycle transition")
        self._phase = phase

    @property
    def _accepting(self) -> bool:
        return self._phase in (_SessionPhase.STARTING, _SessionPhase.ACTIVE)

    def _starting(self) -> bool:
        """Re-read the phase after an await; another task may have stopped us."""
        return self._phase is _SessionPhase.STARTING

    def _set_state(self, state: str) -> None:
        """Publish settled lifecycle state for health and diagnostics."""
        if self._phase in (_SessionPhase.STOPPING, _SessionPhase.STOPPED):
            if state not in {"stopping", "unknown", "failed"}:
                return
        if self._phase is _SessionPhase.ABANDONED and state != "failed":
            return
        self.state = state

    async def start(self) -> None:
        """Reach the first registered-and-joined connection, or fail.

        Bounded by ``connect_timeout_seconds``. Raises
        ``AdapterSendError`` for transport timeouts (retryable across
        reconnects) and ``AdapterPermanentError`` for authentication and
        configuration failures that cannot self-correct.
        """
        if self._phase not in (_SessionPhase.NEW, _SessionPhase.STOPPED):
            raise RuntimeError("IRC session is already active or not fully retired")
        if any(
            task is not None and not task.done()
            for task in (self._runner, self._worker)
        ):
            raise RuntimeError("IRC session still owns pending work")
        self._transition(_SessionPhase.STARTING)
        self._set_state("starting")
        self._terminal_permanent = False
        self._ready = asyncio.get_running_loop().create_future()
        self._worker = asyncio.create_task(self._consume(), name="irc-ingress")
        self._runner = asyncio.create_task(self._run(), name="irc-reconnect")
        try:
            await asyncio.wait_for(
                asyncio.shield(self._ready), self.config.connect_timeout_seconds
            )
            if not self._starting():
                raise AdapterSendError("IRC session stopped before readiness settled")
            self._transition(_SessionPhase.ACTIVE)
        except TimeoutError:
            await self.stop()
            raise AdapterSendError(
                "Timed out waiting for IRC registration and channel joins"
            ) from None
        except BaseException:
            try:
                await self.stop()
            except Exception:
                _logger.warning("IRC startup cleanup retains unfinished native work")
            raise

    def _enqueue(self, line: InboundLine) -> None:
        if not self._accepting:
            # A line arriving during the stopping window (the client's
            # handlers can outlive cancellation) is still a lost line: it
            # is counted, never discarded silently (R1 H7 nuance).
            self.dropped_inbound += 1
            return
        if line.own or line.action:
            # The bridge never relays its own lines and the first release
            # carries no CTCP actions: drop them as filtered input before
            # the queue, so echoes can never consume admission capacity.
            self.filtered_inbound += 1
            return
        if line.invalid_time_tag:
            # The server-time tag was present but unusable (unparsable or
            # naive). The line is still admitted on the session clock; the
            # fact is counted so operators can see the source's quality.
            self.invalid_time_tag += 1
        try:
            self._queue.put_nowait(line)
        except asyncio.QueueFull:
            # No fake durable acceptance or protocol receipt is emitted.
            self.dropped_inbound += 1
            _logger.warning("%s", _QUEUE_FULL_WARNING)

    async def _consume(self) -> None:
        while True:
            line = await self._queue.get()
            try:
                await self.receive(line)
            except asyncio.CancelledError:
                # Dequeued but not admitted: the bounded shutdown owns the
                # count, so no line is ever lost half-admitted and uncounted.
                self.dropped_inbound += 1
                raise
            except Exception:
                self.failed_inbound += 1
                _logger.warning("IRC inbound message was not admitted")
            finally:
                self._queue.task_done()
            if not self._accepting:
                return

    async def _run(self) -> None:
        """Observe cancellation across connection setup, cleanup and backoff."""
        try:
            await self._run_connections()
        except asyncio.CancelledError:
            if self._accepting:
                self._transition(_SessionPhase.STOPPING)
                self._transition(_SessionPhase.ABANDONED)
                self._set_state("failed")
            raise

    async def _run_connections(self) -> None:
        """Own connection replacement with bounded exponential backoff."""
        factory = self._connection_factory
        if factory is None:
            # Reached only in production; the SDK-bound client module is
            # imported lazily so this file never imports pydle.
            from .client import IrcClient

            factory = IrcClient
        lost = False
        while True:
            connection: _SessionConnection | None = None
            try:
                connection = factory(self.config, self._enqueue)
                self._connection = connection
                await asyncio.wait_for(
                    connection.open(), self.config.connect_timeout_seconds
                )
                lost = False
                self._backoff_attempt = 0
                if not self._accepting:
                    return
                self._set_state("healthy")
                if self._ready is not None and not self._ready.done():
                    self._ready.set_result(None)
                await connection.wait_closed()
                lost = True
                if not self._accepting:
                    return
                if connection.failed:
                    # A permanent condition (auth/TLS identity) observed on
                    # a owned connection never self-corrects: no replacement.
                    self._terminal_permanent = True
                    self._set_state("failed")
                    if self._ready is not None and not self._ready.done():
                        self._ready.set_exception(
                            AdapterPermanentError(
                                "IRC connection reported a permanent failure; "
                                "operator attention is required"
                            )
                        )
                    return
                self._set_state("degraded")
            except AdapterPermanentError as exc:
                # Terminal: no replacement, and the operator-facing reason
                # travels to start() through the readiness future.
                self._terminal_permanent = True
                self._set_state("failed")
                if self._ready is not None and not self._ready.done():
                    self._ready.set_exception(exc)
                return
            except Exception:
                self._set_state("degraded")
                if lost:
                    _logger.warning(
                        "IRC connection lost; reconnecting at a bounded rate"
                    )
                else:
                    _logger.warning(
                        "IRC connection failed; reconnecting at a bounded rate"
                    )
            finally:
                if connection is not None:
                    try:
                        await self._close_connection(connection)
                    except Exception as exc:
                        # Failed cleanup cannot authorize a replacement connection.
                        # An operator must be able to read WHY a stop failed.
                        _logger.warning(
                            "IRC native connection cleanup failed: %s",
                            exc,
                            exc_info=exc,
                        )
                        if self._phase not in (
                            _SessionPhase.STOPPING,
                            _SessionPhase.ABANDONED,
                        ):
                            self._transition(_SessionPhase.STOPPING)
                        if self._phase is _SessionPhase.STOPPING:
                            self._transition(_SessionPhase.ABANDONED)
                        self._set_state("failed")
                        if self._ready is not None and not self._ready.done():
                            self._ready.set_exception(
                                AdapterSendError("IRC connection cleanup failed")
                            )
                        raise
            if not self._accepting:
                return
            self.reconnects += 1
            delay = min(
                self.config.reconnect_delay_seconds * (2**self._backoff_attempt),
                self.config.reconnect_max_delay_seconds,
            )
            self._backoff_attempt += 1
            self._set_state("degraded")
            if lost:
                # A registered-and-joined connection came back from
                # wait_closed(): the loss itself deserves one record above
                # DEBUG naming what happens next. open()-failure paths
                # keep their own wordings above; a stop-time loss returns
                # earlier and leaves the record to the stop.
                _logger.warning("IRC connection lost; reconnecting in %.1f s", delay)
            await asyncio.sleep(delay)

    async def _close_connection(self, connection: _SessionConnection) -> None:
        """Release the native connection only after its cleanup succeeds."""
        await connection.close()
        if self._connection is connection:
            self._connection = None

    async def send(self, line: OutboundLine) -> str | None:
        """Write one paced PRIVMSG through the current connection.

        Raises ``AdapterSendError`` when the session is not healthy or a
        pace slot is not available inside ``send_timeout_seconds``; returns
        the echo ``msgid`` or ``None``.
        """
        connection = self._connection
        if not self._accepting or self.state != "healthy" or connection is None:
            raise AdapterSendError("IRC session is not ready")
        text = line.text
        budget = min(self.config.max_text_bytes, _TEXT_BYTES_LIMIT)
        if not isinstance(text, str) or not text or len(text.encode("utf-8")) > budget:
            # The renderer promised one body within this budget; refuse
            # before any write instead of splitting the line.
            raise AdapterPermanentError(
                f"IRC requires one nonempty text line of at most {budget} bytes"
            )
        loop = asyncio.get_running_loop()
        try:
            # The deadline covers waiting for a pace slot only. Once the
            # slot is reserved, the write and its echo window belong to the
            # connection: this method never invents a failed send.
            async with asyncio.timeout(self.config.send_timeout_seconds):
                async with self._send_lock:
                    now = loop.time()
                    if self._next_send_at > now:
                        await asyncio.sleep(self._next_send_at - now)
        except TimeoutError:
            raise AdapterSendError(
                "IRC send pace slot was not available inside send_timeout_seconds"
            ) from None
        if (
            not self._accepting
            or self.state != "healthy"
            or connection is not self._connection
        ):
            raise AdapterSendError("IRC session is not ready")
        self._next_send_at = loop.time() + self.config.send_pace_seconds
        try:
            return await connection.send(line)
        except AdapterPermanentError:
            # The connection's permanent refusals (oversize, control
            # characters) must surface as permanent: a transient mapping
            # here would retry a delivery that can never succeed.
            raise
        except Exception:
            raise AdapterSendError("IRC transport write failed") from None

    async def stop(self, timeout: float = 5.0) -> None:
        """Retire the session within *timeout* seconds.

        Rejects invalid budgets before touching ownership. Cancels the
        reconnect runner and ingress worker, closes the owned connection,
        and drains the ingress queue (counted as ``dropped_inbound`` — a
        bounded shutdown is allowed to leave queued lines unadmitted, never
        half-admitted). When cleanup cannot finish inside the deadline the
        session ends abandoned and reports health ``failed`` instead of
        pretending it retired.
        """
        validate_stop_timeout(timeout)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            async with asyncio.timeout_at(deadline):
                await self._stop_lock.acquire()
        except TimeoutError:
            raise RuntimeError(
                "IRC shutdown deadline expired waiting for cleanup"
            ) from None
        try:
            if self._phase is _SessionPhase.STOPPED:
                return
            self._transition(_SessionPhase.STOPPING)
            self._set_state("stopping")
            tasks = [task for task in (self._runner, self._worker) if task is not None]
            # Cancel the reconnect runner first: it owns connection
            # replacement, so no new connection may appear after this point.
            for task in tasks:
                if not task.done():
                    task.cancel()
            if self._connection is not None and (
                self._runner is None or self._runner.done()
            ):
                if self._runner is not None and not self._runner.cancelled():
                    self._runner.exception()
                # Retry failed native cleanup under the same session deadline
                # and deadline. Do not cancel this freshly created task.
                self._runner = asyncio.create_task(
                    self._close_connection(self._connection), name="irc-cleanup"
                )
                tasks.append(self._runner)
            pending: set[asyncio.Task[None]] = set()
            try:
                if tasks:
                    _, pending = await asyncio.wait(
                        tasks, timeout=max(0.0, deadline - loop.time())
                    )
                if (
                    not pending
                    and self._connection is not None
                    and self._runner is not None
                    and self._runner.cancelled()
                ):
                    # Cancellation can interrupt the runner inside close().
                    # Retire that retained connection within the same
                    # deadline.
                    self._runner = asyncio.create_task(
                        self._close_connection(self._connection), name="irc-cleanup"
                    )
                    tasks.append(self._runner)
                    _, pending = await asyncio.wait(
                        [self._runner], timeout=max(0.0, deadline - loop.time())
                    )
            finally:
                # Do not suppress external stop() cancellation or claim the
                # tasks were retired when asyncio.wait itself was interrupted.
                pending.update(task for task in tasks if not task.done())
                failure_recorded = False
                for task in tasks:
                    if task.done() and not task.cancelled():
                        exc = task.exception()
                        # The reconnect runner's cleanup failure is logged
                        # where it happens (in _run_connections); a failed
                        # close retry or ingress worker is recorded HERE,
                        # because this sweep is the only place its cause
                        # becomes visible to an operator. One record per
                        # stop: repeated cleanup attempts carry the same
                        # cause.
                        if (
                            exc is not None
                            and not failure_recorded
                            and task.get_name() != "irc-reconnect"
                        ):
                            _logger.warning(
                                "IRC shutdown task %s failed: %s",
                                task.get_name(),
                                exc,
                                exc_info=exc,
                            )
                            failure_recorded = True
                while not self._queue.empty():
                    self._queue.get_nowait()
                    self._queue.task_done()
                    self.dropped_inbound += 1
                if self._ready is not None:
                    if not self._ready.done():
                        self._ready.cancel()
                    elif not self._ready.cancelled():
                        self._ready.exception()
                if pending or self._connection is not None:
                    # Retain each task through the existing references; a
                    # follow-up stop may safely retry after it settles.
                    self._transition(_SessionPhase.ABANDONED)
                    self._set_state("failed")
                else:
                    self._runner = self._worker = None
                    self._connection = None
                    self._transition(_SessionPhase.STOPPED)
                    self._set_state("failed" if self._terminal_permanent else "unknown")
            if pending:
                raise RuntimeError("IRC session still owns cancellation-resistant work")
            if self._connection is not None:
                raise RuntimeError(
                    "IRC session still owns failed native connection cleanup"
                )
        finally:
            self._stop_lock.release()

    async def health(self) -> str:
        """``healthy`` / ``degraded`` / ``failed`` / ``unknown`` snapshot."""
        if self._phase is _SessionPhase.ABANDONED or self.state == "failed":
            return "failed"
        if self.state == "degraded":
            return "degraded"
        if self._phase in (
            _SessionPhase.NEW,
            _SessionPhase.STARTING,
            _SessionPhase.STOPPING,
            _SessionPhase.STOPPED,
        ):
            return "unknown"
        connection = self._connection
        if self._phase is _SessionPhase.ACTIVE and connection is not None:
            if connection.healthy:
                return "healthy"
            # The connection is up but reports an allowed channel unjoined.
            return "degraded"
        return "degraded"

    def startup_info(self) -> dict[str, object]:
        """Configured-state facts, delegated to ``IrcConfig.startup_info``."""
        return self.config.startup_info()

    def diagnostics(self) -> dict[str, object]:
        """Bounded-admission and recovery counters without credentials."""
        return {
            "state": self.state,
            "dropped_inbound": self.dropped_inbound,
            "failed_inbound": self.failed_inbound,
            "filtered_inbound": self.filtered_inbound,
            "invalid_time_tag": self.invalid_time_tag,
            "reconnects": self.reconnects,
        }
