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
    DeferredHandoffCompleted,
    DuplicateEventError,
)
from medre.core.supervision.diagnostic_contract import COMMON_DIAGNOSTIC_KEYS

from .config import IrcConfig, channel_key
from .events import message_event, message_id_for
from .profile import VERSION, effective_capabilities
from .protocols import InboundLine, OutboundLine, SendCancelled, validate_stop_timeout
from .session import STOPPED_BEFORE_READY_WORDING

if TYPE_CHECKING:
    from medre.core.rendering.renderer import RenderingResult

    from .session import IrcSession

_NO_ECHO_NOTE = (
    "no correlated IRC echo with a message ID; recipient delivery is unconfirmed"
)


def startup_reason(exc: Exception) -> str:
    """Map one startup failure to its operator-facing reason."""
    if isinstance(exc, AdapterPermanentError):
        message = str(exc).strip()
        if message:
            return message
        return "IRC registration did not complete; check the adapter configuration"
    if isinstance(exc, AdapterSendError):
        if str(exc) == STOPPED_BEFORE_READY_WORDING:
            return (
                "IRC startup was interrupted by a stop; the session was "
                "retired before it became ready"
            )
        return "IRC registration did not complete; the network is unreachable"
    return "IRC startup did not complete"


class IrcAdapter(AdapterContract):
    platform = "irc"
    role = AdapterRole.PRESENTATION

    # IRCv3 server-time can carry fractional seconds. Preserve its precision.
    _event_timestamp_granularity_us = 1

    def __init__(
        self,
        config: IrcConfig,
        *,
        session_factory: Callable[..., IrcSession] | None = None,
    ) -> None:
        super().__init__()
        self._config = config.validate()
        self.adapter_id = config.adapter_id
        self._capabilities = effective_capabilities(self._config.max_text_bytes)
        self.ctx: AdapterContext | None = None
        self._session: IrcSession | None = None
        self._session_factory = session_factory
        self._accepting = False
        self._lifetime: object | None = None
        # Duplicate inbound identities dropped at the durable seam (N-3).
        self._duplicate_inbound = 0

    async def start(self, ctx: AdapterContext) -> None:
        from .session import IrcSession

        if self._session is not None:
            raise RuntimeError("IRC adapter is already started")
        self._config.validate_credentials()
        if ctx.admit_inbound is None:
            raise RuntimeError("IRC requires MEDRE durable ingress")
        factory: Callable[..., IrcSession] = self._session_factory or IrcSession
        lifetime = object()

        async def receive(line: InboundLine) -> None:
            if self._lifetime is lifetime:
                await self._admit_line(line)

        try:
            session = factory(self._config, receive)
        except Exception:
            raise RuntimeError("IRC startup did not complete") from None
        self._session = session
        self._lifetime = lifetime
        self.ctx = ctx
        self._mark_started(ctx)
        self._accepting = True
        try:
            await session.start()
            if self._session is not session or not self._accepting:
                raise AdapterSendError("IRC session stopped before readiness settled")
        except (Exception, asyncio.CancelledError) as exc:
            try:
                if self._session is session:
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
                timestamp=line.timestamp,
                msgid=line.msgid,
            ),
            text=line.text,
            timestamp=timestamp,
            nick=line.nick,
            account=line.account,
            user=line.user,
            host=line.host,
        )
        provenance = "history" if self._is_stale_event(event) else "live"
        try:
            result = await self.admit_inbound(event, provenance)
        except DuplicateEventError:
            # A replayed line (same msgid or same synthetic identity across
            # a reconnect) was already admitted; the duplicate is dropped
            # and counted so an operator can see the dedup working (N-3).
            self._duplicate_inbound += 1
            return
        if result.duplicate:
            # Durable admission reports an already-known identity as a
            # normal result (created=False), not as a refusal; count it
            # the same way so the dedup evidence never depends on which
            # shape the seam answers with.
            self._duplicate_inbound += 1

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
        self._lifetime = None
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
        if session is None:
            health = "unknown"
        else:
            health = await session.health()
        return AdapterInfo(
            self.adapter_id,
            self.platform,
            self.role,
            VERSION,
            self._capabilities,
            health,
        )

    async def deliver(self, result: RenderingResult) -> AdapterHandoffResult:
        channel = (
            self._configured_spelling(result.target_channel)
            if result.target_channel is not None
            else None
        )
        if channel is None:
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
        ctx = self.ctx
        try:
            msgid = await session.send(OutboundLine(target=channel, text=text))
        except SendCancelled as exc:
            # Match the established adapters' exact-attempt checkpoint seam.
            # Cancellation must still propagate to Core, but a native write
            # already observed must not be represented as definitely unsent.
            if (
                ctx is not None
                and ctx.report_delivery_feedback is not None
                and result.attempt_provenance is not None
            ):
                try:
                    async with asyncio.timeout(1.0):
                        acknowledged = await ctx.report_delivery_feedback(
                            DeferredHandoffCompleted(
                                attempt_provenance=result.attempt_provenance,
                                handoff=self._handoff(channel, exc.msgid),
                            )
                        )
                    if acknowledged != "committed":
                        ctx.logger.warning(
                            "IRC cancelled-send checkpoint was not confirmed"
                        )
                except Exception:
                    ctx.logger.warning("IRC cancelled-send checkpoint failed")
            raise
        return self._handoff(channel, msgid)

    @staticmethod
    def _handoff(channel: str, msgid: str | None) -> AdapterHandoffResult:
        if msgid is not None:
            return AdapterHandoffResult(
                native_message_id=msgid,
                native_channel_id=channel,
                confirmation_level="remote_service",
            )
        # The write reached the transport; a missing echo must never be
        # promoted into a failed send and a duplicate retry.
        return AdapterHandoffResult(
            native_channel_id=channel,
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
            "health": counters.get("health", "unknown"),
            "mode": "live",
            "state": state,
            "dropped_inbound": counters.get("dropped_inbound", 0),
            "failed_inbound": counters.get("failed_inbound", 0),
            "filtered_inbound": counters.get("filtered_inbound", 0),
            "invalid_time_tag": counters.get("invalid_time_tag", 0),
            "duplicate_inbound": self._duplicate_inbound,
            "reconnects": counters.get("reconnects", 0),
        }
