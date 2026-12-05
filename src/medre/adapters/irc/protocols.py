"""Frozen session-client seams for the IRC adapter.

This module is SDK-free: importing it must never import pydle. The session
(session.py) binds a connection implementation; the client (client.py, the
only module in this distribution that imports pydle) implements it. Both
sides code against the dataclasses and protocol below, so the two builders
never touch each other's files.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable

__all__ = [
    "InboundLine",
    "IrcConnection",
    "OutboundLine",
    "SendCancelled",
    "validate_stop_timeout",
]


@dataclass(frozen=True, slots=True)
class InboundLine:
    """One channel PRIVMSG fact the client hands upward.

    The client owns decoding and own-line detection; the session owns
    admission, canonical mapping and staleness. ``channel`` is the server's
    target spelling; membership and allowlist decisions use
    ``config.channel_key`` (RFC 1459 lowercase), never this raw string.

    ``own`` marks a line whose source is this adapter's active nickname —
    the session must never admit it (the bridge never relays its own lines).
    ``action`` marks a CTCP payload (including ``ACTION``); the first release
    does not relay CTCP, so the session drops it and counts it as filtered input.
    ``timestamp`` is the ``server-time`` tag value when it parses as a
    timezone-aware ISO 8601 timestamp. A missing, unparsable or naive tag
    is never allowed to lose the line: the client reports it with
    ``timestamp`` None and falls back to the context clock for admission.
    Only a present but unusable tag sets ``invalid_time_tag`` and increments
    the diagnostic counter.
    """

    channel: str
    nick: str
    text: str
    user: str | None = None
    host: str | None = None
    account: str | None = None
    msgid: str | None = None
    timestamp: datetime | None = None
    own: bool = False
    action: bool = False
    invalid_time_tag: bool = False


@dataclass(frozen=True, slots=True)
class OutboundLine:
    """One rendered body to write as exactly one ``PRIVMSG``.

    ``target`` must be an allowed channel in its configured spelling and
    ``text`` the attribution-prefixed body. The renderer flattens CR, LF
    and NUL to single spaces (dropping NUL) before the byte arithmetic, so
    a rendered body is always one line on the wire. The connection must
    refuse — never rewrite — any body that still carries CR, LF or NUL,
    and must refuse an oversize body before writing rather than split it.
    """

    target: str
    text: str


class SendCancelled(asyncio.CancelledError):
    """Cancellation after the line reached the native transport."""

    def __init__(self, msgid: str | None) -> None:
        super().__init__("IRC delivery cancelled after local handoff")
        self.msgid = msgid


@runtime_checkable
class IrcConnection(Protocol):
    """Structural contract for every connection the session owns.

    The real client binds one pydle client per connection lifetime (TLS,
    SASL, capability negotiation and channel joins included in ``open``).
    Tests bind lightweight doubles exposing the same ports. Lifecycle rules
    both sides must honor:

    * ``open`` is bounded by the caller; it raises
      :class:`~medre.core.contracts.AdapterPermanentError` when a retry
      cannot help (final SASL failure, missing SASL support, exhausted
      registration nicknames, TLS certificate rejection) and
      :class:`~medre.core.contracts.AdapterSendError` for ordinary transport
      failure.
    * ``wait_closed`` resolves exactly once per connection when the socket
      is gone; it must not resolve while the connection is usable.
    * ``close`` is idempotent, performs the QUIT and full teardown, and must
      leave no pydle task behind.
    * ``send`` writes one PRIVMSG and returns the echo ``msgid`` when the
      server echo confirms acceptance inside the send window, else ``None``.
      It must never promote a local write into remote confirmation.
    """

    async def open(self) -> None: ...

    async def wait_closed(self) -> None: ...

    async def close(self) -> None: ...

    async def send(self, line: OutboundLine) -> str | None: ...

    @property
    def ready(self) -> bool:
        """Authenticated and joined to at least one allowed channel."""
        ...

    @property
    def healthy(self) -> bool:
        """Whether the connection is registered and joined to its channels."""
        ...

    @property
    def failed(self) -> bool:
        """Whether a permanent, non-retryable failure was observed."""
        ...


def validate_stop_timeout(timeout: float) -> None:
    """Reject invalid budgets before changing adapter or session ownership."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout < 0
    ):
        raise ValueError("IRC shutdown timeout must be finite and nonnegative")
