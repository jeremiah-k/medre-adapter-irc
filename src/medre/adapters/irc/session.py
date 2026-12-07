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

#: Raised when the session's own stop retired a startup that had not yet
#: reached readiness; the caller cancelled nothing (M-2). The adapter's
#: startup_reason maps this wording to a stop record, never "unreachable".
STOPPED_BEFORE_READY_WORDING = "IRC session stopped before readiness settled"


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
    def ready(self) -> bool: ...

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
    * One owned ``close`` task runs per connection; a timed-out stop
      retains it for later callers. A failed close can be retried.

    Client → session obligations (what the session relies on):

    * ``open`` either reaches authenticated membership of at least one
      configured channel (``ready``) or raises; it never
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
        self._backoff_delay = config.reconnect_delay_seconds
        self._terminal_permanent = False
        self._cleanup: asyncio.Task[None] | None = None
        self._stop_requested = False
        self._connection_token: object | None = None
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

        Readiness is bounded by ``connect_timeout_seconds``; failed startup
        has a separate five-second cleanup allowance. Raises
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
        self._stop_requested = False
        self._next_send_at = 0.0
        self._backoff_delay = self.config.reconnect_delay_seconds
        ready = asyncio.get_running_loop().create_future()
        self._ready = ready
        self._worker = asyncio.create_task(self._consume(), name="irc-ingress")
        self._runner = asyncio.create_task(self._run(), name="irc-reconnect")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.config.connect_timeout_seconds
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError
                await asyncio.wait_for(asyncio.shield(ready), remaining)
                if self._ready is not ready or not self._starting():
                    # The startup was retired (a stop, or a newer startup
                    # owns the session): report the stop, never a loss.
                    raise AdapterSendError(STOPPED_BEFORE_READY_WORDING)
                if self._connection is not None and self._connection.ready:
                    break
                # Readiness resolved for a connection that died before
                # startup could observe it: the runner owns replacement,
                # so wait for the next readiness signal inside the same
                # startup budget instead of reporting an operator stop.
                ready = loop.create_future()
                self._ready = ready
            self._transition(_SessionPhase.ACTIVE)
        except TimeoutError:
            try:
                await self._stop_owned(5.0, ready)
            except Exception:
                _logger.warning("IRC startup cleanup retains unfinished native work")
            raise AdapterSendError(
                "Timed out waiting for IRC registration and channel joins"
            ) from None
        except asyncio.CancelledError:
            try:
                await self._stop_owned(5.0, ready)
            except Exception:
                _logger.warning("IRC startup cleanup retains unfinished native work")
            current = asyncio.current_task()
            if (
                current is not None
                and current.cancelling() == 0
                and ready.cancelled()
            ):
                # This startup's own readiness future was cancelled by
                # stop()'s cleanup; the caller never cancelled anything.
                # The shared stop-requested flag cannot identify the
                # interruption — a later start() resets it before this
                # task resumes — so the cancelled future is the record.
                # Surface the typed outcome instead of a bare
                # CancelledError, which a structured supervisor would read
                # as cancellation of the caller's own scope (M-2).
                raise AdapterSendError(STOPPED_BEFORE_READY_WORDING) from None
            raise
        except BaseException:
            try:
                await self._stop_owned(5.0, ready)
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
        except Exception as exc:
            if self._phase is not _SessionPhase.ABANDONED:
                self._set_state("failed")
                _logger.warning("IRC reconnect owner ended: %s", type(exc).__name__)
                if self._ready is not None and not self._ready.done():
                    self._ready.set_exception(
                        AdapterSendError("IRC connection setup failed")
                    )

    async def _run_connections(self) -> None:
        """Own connection replacement with bounded exponential backoff."""
        factory = self._connection_factory
        if factory is None:
            # Reached only in production; the SDK-bound client module is
            # imported lazily so this file never imports pydle.
            from .client import IrcClient

            factory = IrcClient
        while True:
            lost = False
            connection: _SessionConnection | None = None
            token = object()
            self._connection_token = token

            def enqueue(line: InboundLine, owner: object = token) -> None:
                if self._connection_token is owner:
                    self._enqueue(line)
                else:
                    self.dropped_inbound += 1

            try:
                connection = factory(self.config, enqueue)
                self._connection = connection
                await asyncio.wait_for(
                    connection.open(), self.config.connect_timeout_seconds
                )
                if not connection.ready:
                    raise AdapterSendError("IRC connection lost before readiness")
                self._backoff_delay = self.config.reconnect_delay_seconds
                if not self._accepting:
                    return
                self._set_state("healthy" if connection.healthy else "degraded")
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
                # _backoff_delay is the delay this rotation will request;
                # naming it keeps the record verifiable against the sleep.
                if lost:
                    _logger.warning(
                        "IRC connection lost; reconnecting in %g s",
                        self._backoff_delay,
                    )
                else:
                    _logger.warning(
                        "IRC connection failed; reconnecting in %g s",
                        self._backoff_delay,
                    )
            finally:
                if connection is not None:
                    try:
                        await self._close_owned(connection)
                    except Exception:
                        # Failed cleanup cannot authorize a replacement connection.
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
            delay = self._backoff_delay
            self._backoff_delay = min(
                delay * 2, self.config.reconnect_max_delay_seconds
            )
            self._set_state("degraded")
            if lost:
                # A registered-and-joined connection came back from
                # wait_closed(): the loss itself deserves one record above
                # DEBUG naming what happens next. open()-failure paths
                # keep their own wordings above; a stop-time loss returns
                # earlier and leaves the record to the stop.
                _logger.warning("IRC connection lost; reconnecting in %g s", delay)
            await asyncio.sleep(delay)

    async def _close_connection(self, connection: _SessionConnection) -> None:
        """Release the native connection only after its cleanup succeeds."""
        try:
            await connection.close()
        except Exception as exc:
            _logger.warning(
                "IRC native connection cleanup failed: %s", type(exc).__name__
            )
            raise
        if self._connection is connection:
            self._connection = None
            self._connection_token = None

    async def _close_owned(self, connection: _SessionConnection) -> None:
        """Retain the native close independently of the reconnect runner."""
        self._connection_token = None
        if self._cleanup is None:
            self._cleanup = asyncio.create_task(
                self._close_connection(connection), name="irc-cleanup"
            )
        task = self._cleanup
        await asyncio.shield(task)
        if self._cleanup is task:
            self._cleanup = None

    async def send(self, line: OutboundLine) -> str | None:
        """Write one paced PRIVMSG through the current connection.

        Raises ``AdapterSendError`` when the session is not healthy or a
        pace slot is not available inside ``send_timeout_seconds``; returns
        the echo ``msgid`` or ``None``.
        """
        connection = self._connection
        if (
            self._phase is not _SessionPhase.ACTIVE
            or connection is None
            or self._connection_token is None
            or not connection.ready
        ):
            # Per-destination admission happens on the connection (M-3):
            # the session only requires a live registered connection, so a
            # channel that is still joined keeps delivering while another
            # configured channel is unjoined and health reads degraded.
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
                    if (
                        self._phase is not _SessionPhase.ACTIVE
                        or connection is not self._connection
                        or not connection.ready
                    ):
                        raise AdapterSendError("IRC session is not ready")
                    self._next_send_at = loop.time() + self.config.send_pace_seconds
        except TimeoutError:
            raise AdapterSendError(
                "IRC send pace slot was not available inside send_timeout_seconds"
            ) from None
        if (
            self._phase is not _SessionPhase.ACTIVE
            or connection is not self._connection
            or not connection.ready
        ):
            raise AdapterSendError("IRC session is not ready")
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
        """Retire the session, retaining unfinished cleanup for later stops."""
        await self._stop_owned(timeout, None)

    async def _stop_owned(
        self, timeout: float, ready: asyncio.Future[None] | None
    ) -> None:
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
            if ready is not None and self._ready is not ready:
                return
            if self._phase is _SessionPhase.STOPPED:
                return
            first_stop = not self._stop_requested
            self._stop_requested = True
            # A completed failure is retryable on a later stop; a running
            # close always retains ownership.
            if self._cleanup is not None and self._cleanup.done():
                if not self._cleanup.cancelled():
                    self._cleanup.exception()
                self._cleanup = None
            self._transition(_SessionPhase.STOPPING)
            self._set_state("stopping")
            self._connection_token = None
            tasks = [task for task in (self._runner, self._worker) if task is not None]
            if first_stop:
                for task in tasks:
                    if not task.done():
                        task.cancel()
            try:
                if tasks:
                    await asyncio.wait(tasks, timeout=max(0.0, deadline - loop.time()))
                if self._runner is None or self._runner.done():
                    if self._connection is not None and self._cleanup is None:
                        self._cleanup = asyncio.create_task(
                            self._close_connection(self._connection), name="irc-cleanup"
                        )
                    cleanup = self._cleanup
                    if cleanup is not None:
                        await asyncio.wait(
                            [cleanup], timeout=max(0.0, deadline - loop.time())
                        )
            finally:
                cleanup = self._cleanup
                if cleanup is not None:
                    tasks.append(cleanup)
                for task in tasks:
                    if task.done() and not task.cancelled():
                        exc = task.exception()
                        if exc is not None and task.get_name() == "irc-ingress":
                            _logger.warning(
                                "IRC shutdown task %s failed: %s",
                                task.get_name(),
                                type(exc).__name__,
                            )
                if cleanup is not None and cleanup.done() and self._connection is None:
                    self._cleanup = None
                while not self._queue.empty():
                    self._queue.get_nowait()
                    self._queue.task_done()
                    self.dropped_inbound += 1
                if self._ready is not None:
                    if not self._ready.done():
                        self._ready.cancel()
                    elif not self._ready.cancelled():
                        self._ready.exception()
                if (
                    any(not task.done() for task in tasks)
                    or self._connection is not None
                ):
                    self._transition(_SessionPhase.ABANDONED)
                    self._set_state("failed")
                else:
                    self._runner = self._worker = None
                    self._transition(_SessionPhase.STOPPED)
                    self._set_state("failed" if self._terminal_permanent else "unknown")
            if self._phase is _SessionPhase.ABANDONED:
                if any(not task.done() for task in tasks):
                    raise RuntimeError(
                        "IRC session still owns cancellation-resistant work"
                    )
                raise RuntimeError(
                    "IRC session still owns failed native connection cleanup"
                )
        finally:
            self._stop_lock.release()

    async def health(self) -> str:
        """``healthy`` / ``degraded`` / ``failed`` / ``unknown`` snapshot."""
        return self.health_snapshot()

    def health_snapshot(self) -> str:
        if self._phase is _SessionPhase.ABANDONED or self.state == "failed":
            return "failed"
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
            "health": self.health_snapshot(),
            "dropped_inbound": self.dropped_inbound,
            "failed_inbound": self.failed_inbound,
            "filtered_inbound": self.filtered_inbound,
            "invalid_time_tag": self.invalid_time_tag,
            "reconnects": self.reconnects,
        }
