"""Bounded ingress and lifetime reconnect ownership for one IRC network.

The public surface below is frozen: the client set and the scaffold tests
code against these names. The session never imports pydle; it owns the
lifecycle state machine, the bounded ingress queue, admission, and reconnect
decisions, and drives one :class:`~medre.adapters.irc.protocols.IrcConnection`
at a time.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Protocol

from medre.adapters.irc.config import IrcConfig
from medre.adapters.irc.protocols import InboundLine, OutboundLine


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

    async def start(self) -> None:
        """Reach the first registered-and-joined connection, or fail.

        Bounded by ``connect_timeout_seconds``. Raises
        ``AdapterSendError`` for transport timeouts (retryable across
        reconnects) and ``AdapterPermanentError`` for authentication and
        configuration failures that cannot self-correct.
        """
        ...

    async def send(self, line: OutboundLine) -> str | None:
        """Write one paced PRIVMSG through the current connection.

        Raises ``AdapterSendError`` when the session is not healthy or a
        pace slot is not available inside ``send_timeout_seconds``; returns
        the echo ``msgid`` or ``None``.
        """
        ...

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
        ...

    async def health(self) -> str:
        """``healthy`` / ``degraded`` / ``failed`` / ``unknown`` snapshot."""
        ...

    def startup_info(self) -> dict[str, object]:
        """Configured-state facts, delegated to ``IrcConfig.startup_info``."""
        ...

    def diagnostics(self) -> dict[str, object]:
        """Bounded-admission and recovery counters without credentials."""
        ...
