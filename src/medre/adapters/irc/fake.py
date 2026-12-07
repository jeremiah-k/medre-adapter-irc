"""Network-free IRC adapter used by configuration smoke tests."""

from datetime import UTC, datetime
from uuid import uuid4

from medre.core.contracts import (
    AdapterContext,
    AdapterContract,
    AdapterHandoffResult,
    AdapterInfo,
    AdapterPermanentError,
    AdapterRole,
)
from medre.core.events.canonical import CanonicalEvent
from medre.core.events.kinds import EventKind
from medre.core.rendering.renderer import RenderingResult

from .config import SAMPLE_CHANNEL
from .events import fake_event
from .profile import CAPABILITIES, VERSION


class FakeIrcAdapter(AdapterContract):
    platform = "irc"
    role = AdapterRole.PRESENTATION

    def __init__(self, adapter_id: str) -> None:
        super().__init__()
        self.adapter_id = adapter_id
        self._capabilities = CAPABILITIES
        self.ctx: AdapterContext | None = None

    async def start(self, ctx: AdapterContext) -> None:
        self.ctx = ctx
        self._mark_started(ctx)

    async def stop(self, timeout: float = 5.0) -> None:
        self.ctx = None

    async def health_check(self) -> AdapterInfo:
        return AdapterInfo(
            self.adapter_id,
            self.platform,
            self.role,
            VERSION,
            CAPABILITIES,
            "healthy" if self.ctx else "unknown",
        )

    def make_event(self, *, text: str, event_kind: str) -> CanonicalEvent:
        if event_kind != EventKind.MESSAGE_TEXT:
            raise ValueError("the IRC fake supports text messages")
        timestamp = self.ctx.clock() if self.ctx else datetime.now(UTC)
        return fake_event(self.adapter_id, text, timestamp)

    async def deliver(self, result: RenderingResult) -> AdapterHandoffResult:
        if not self.ctx:
            raise AdapterPermanentError("the IRC fake is stopped")
        return AdapterHandoffResult(
            native_message_id=uuid4().hex,
            native_channel_id=result.target_channel or SAMPLE_CHANNEL,
            confirmation_level="remote_service",
        )
