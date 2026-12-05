"""IRC channel ingress admission and echo-confirmed delivery.

The adapter mirrors telegram's adapter model: credentials and the durable
ingress seam are checked at start, lifecycle retirement is bounded, and
delivery reports honest confirmation. The IRC specifics live in the
session (lifecycle, pacing, bounded admission) and the client (wire); this
module maps the canonical seams onto them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING

from medre.core.contracts import (
    AdapterContext,
    AdapterContract,
    AdapterHandoffResult,
    AdapterInfo,
    AdapterPermanentError,
    AdapterRole,
    AdapterSendError,
    DuplicateEventError,
)
from medre.core.supervision.diagnostic_contract import COMMON_DIAGNOSTIC_KEYS

from .config import IrcConfig, channel_key
from .events import message_event, message_id_for
from .profile import CAPABILITIES, VERSION
from .protocols import InboundLine, OutboundLine, validate_stop_timeout

if TYPE_CHECKING:
    from medre.core.rendering.renderer import RenderingResult

    from .session import IrcSession

_NO_ECHO_NOTE = "no IRC echo within the window; recipient delivery is unconfirmed"


def startup_reason(exc: Exception) -> str:
    """Map one startup failure to its operator-facing reason."""
    if isinstance(exc, AdapterPermanentError):
        message = str(exc).strip()
        if message:
            return message
        return "IRC registration did not complete; check the adapter configuration"
    if isinstance(exc, AdapterSendError):
        return "IRC registration did not complete; the network is unreachable"
    return "IRC startup did not complete"


class IrcAdapter(AdapterContract):
    platform = "irc"
    role = AdapterRole.PRESENTATION

    #: IRC timestamps are second-resolution; the stale-event guard must not
    #: treat same-second live lines as backlog (telegram precedent).
    _event_timestamp_granularity_us = 1_000_000

    def __init__(
        self,
        config: IrcConfig,
        *,
        session_factory: Callable[..., IrcSession] | None = None,
    ) -> None:
        super().__init__()
        self._config = config.validate()
        self.adapter_id = config.adapter_id
        self._capabilities = CAPABILITIES
        self.ctx: AdapterContext | None = None
        self._session: IrcSession | None = None
        self._session_factory = session_factory
        self._accepting = False

    async def start(self, ctx: AdapterContext) -> None:
        from .session import IrcSession

        if self._session is not None:
            raise RuntimeError("IRC adapter is already started")
        if self._config.sasl_mechanism == "PLAIN":
            if not self._config.sasl_username or not self._config.sasl_password:
                raise RuntimeError(
                    "IRC SASL PLAIN requires sasl_username and sasl_password"
                )
        elif not self._config.tls_client_cert:
            raise RuntimeError(
                "IRC SASL EXTERNAL requires a client certificate (tls_client_cert)"
            )
        if ctx.admit_inbound is None:
            raise RuntimeError("IRC requires MEDRE durable ingress")
        self.ctx = ctx
        self._mark_started(ctx)
        self._accepting = True
        factory: Callable[..., IrcSession] = self._session_factory or IrcSession
        session = factory(self._config, self._admit_line)
        self._session = session
        try:
            await session.start()
        except (Exception, asyncio.CancelledError) as exc:
            try:
                await self.stop(5)
            except Exception:
                ctx.logger.warning("IRC startup resources did not close cleanly")
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise RuntimeError(startup_reason(exc)) from None

    async def _admit_line(self, line: InboundLine) -> None:
        """Admit one client-delivered line as a canonical IRC event.

        Runs on the session's ingress worker, never on the wire reader.
        The session already filtered own and action lines; this repeats the
        check as a boundary and keeps non-allowed channels out even when a
        client misclassifies them.
        """
        ctx = self.ctx
        if ctx is None or not self._accepting:
            return
        if line.own or line.action:
            return
        channel = self._configured_spelling(line.channel)
        if channel is None:
            return
        timestamp = line.timestamp if line.timestamp is not None else ctx.clock()
        event = message_event(
            self.adapter_id,
            channel=channel,
            message_id=message_id_for(
                channel=channel,
                nick=line.nick,
                text=line.text,
                timestamp=timestamp,
                msgid=line.msgid,
            ),
            text=line.text,
            timestamp=timestamp,
            nick=line.nick,
            account=line.account,
            user=line.user,
            host=line.host,
        )
        provenance = "recovered" if self._is_stale_event(event) else "live"
        try:
            await self.admit_inbound(event, provenance)
        except DuplicateEventError:
            # A replayed line (same msgid or same synthetic identity across
            # a reconnect) was already admitted; the duplicate is dropped.
            pass

    def _configured_spelling(self, channel: str) -> str | None:
        """The configured spelling of a wire channel, or None if unlisted."""
        key = channel_key(channel)
        for address in self._config.channels:
            if channel_key(address) == key:
                return address
        return None

    async def stop(self, timeout: float = 5.0) -> None:
        validate_stop_timeout(timeout)
        self._accepting = False
        session = self._session
        if session is not None:
            # Keep the session reachable when retirement reports unfinished
            # work: a follow-up stop must be able to retry after the tasks
            # settle.
            await session.stop(timeout=timeout)
            if self._session is session:
                self._session = None
                self.ctx = None

    async def health_check(self) -> AdapterInfo:
        session = self._session
        if not self._accepting or session is None:
            health = "unknown"
        else:
            health = await session.health()
        return AdapterInfo(
            self.adapter_id, self.platform, self.role, VERSION, CAPABILITIES, health
        )

    async def deliver(self, result: RenderingResult) -> AdapterHandoffResult:
        if result.target_channel is None or not self._config.is_allowed(
            result.target_channel
        ):
            raise AdapterPermanentError(
                "IRC destination must be an allowed configured channel"
            )
        text = result.payload.get("text")
        if (
            not isinstance(text, str)
            or not text.strip()
            or len(text.encode("utf-8")) > self._config.max_text_bytes
        ):
            raise AdapterPermanentError(
                "IRC requires one nonempty text line of at most "
                f"{self._config.max_text_bytes} bytes"
            )
        session = self._session
        if session is None or not self._accepting:
            raise AdapterSendError("IRC session is unavailable")
        msgid = await session.send(
            OutboundLine(target=result.target_channel, text=text)
        )
        if msgid is not None:
            return AdapterHandoffResult(
                native_message_id=msgid,
                native_channel_id=result.target_channel,
                confirmation_level="remote_service",
            )
        # The write reached the transport; a missing echo must never be
        # promoted into a failed send and a duplicate retry.
        return AdapterHandoffResult(
            native_channel_id=result.target_channel,
            confirmation_level="local_transport",
            note=_NO_ECHO_NOTE,
        )

    def startup_info(self) -> dict[str, object]:
        """Facts this adapter already holds, for core's startup block."""
        return self._config.startup_info()

    def diagnostics(self) -> dict[str, object]:
        """Expose bounded-admission and recovery evidence without credentials."""
        session = self._session
        counters = session.diagnostics() if session is not None else {}
        state = counters.get("state", "unknown")
        return {
            **dict.fromkeys(sorted(COMMON_DIAGNOSTIC_KEYS)),
            "health": state,
            "mode": "live",
            "state": state,
            "dropped_inbound": counters.get("dropped_inbound", 0),
            "failed_inbound": counters.get("failed_inbound", 0),
            "filtered_inbound": counters.get("filtered_inbound", 0),
            "invalid_time_tag": counters.get("invalid_time_tag", 0),
            "reconnects": counters.get("reconnects", 0),
        }
