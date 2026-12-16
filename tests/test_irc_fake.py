"""Lifecycle and planner parity of the network-free IRC fake."""

import pytest
from medre.core.contracts import AdapterPermanentError
from medre.core.events import EventKind
from medre.core.rendering.renderer import RenderingResult

from medre.adapters.irc.config import MAX_TEXT_BYTES_DEFAULT, SAMPLE_CHANNEL
from medre.adapters.irc.fake import FakeIrcAdapter
from medre.adapters.irc.profile import CAPABILITIES


def handoff_result():
    return RenderingResult("event-1", "irc-test", SAMPLE_CHANNEL, {"text": "hello"}, {})


async def test_fake_start_health_and_stop_lifecycle(config, context):
    adapter = FakeIrcAdapter("irc-test")
    assert (await adapter.health_check()).health == "unknown"
    await adapter.start(context)
    assert (await adapter.health_check()).health == "healthy"
    await adapter.stop()
    assert (await adapter.health_check()).health == "unknown"


def test_make_event_accepts_only_text_events(config, context, now):
    adapter = FakeIrcAdapter("irc-test")
    adapter.ctx = context
    with pytest.raises(ValueError):
        adapter.make_event(text="hello", event_kind=EventKind.MESSAGE_FILE)
    event = adapter.make_event(text="hello", event_kind=EventKind.MESSAGE_TEXT)
    assert event.event_kind == EventKind.MESSAGE_TEXT
    assert event.payload == {"text": "hello"}
    assert event.timestamp == now
    assert event.source_channel_id == SAMPLE_CHANNEL


async def test_deliver_before_start_is_permanently_refused(config):
    adapter = FakeIrcAdapter("irc-test")
    with pytest.raises(AdapterPermanentError, match="stopped"):
        await adapter.deliver(handoff_result())


async def test_deliver_after_start_confirms_remote_service(config, context):
    adapter = FakeIrcAdapter("irc-test")
    await adapter.start(context)
    try:
        handoff = await adapter.deliver(handoff_result())
        assert handoff.confirmation_level == "remote_service"
        assert handoff.native_channel_id == SAMPLE_CHANNEL
        assert handoff.native_message_id
    finally:
        await adapter.stop()


async def test_deliver_without_target_falls_back_to_sample_channel(config, context):
    adapter = FakeIrcAdapter("irc-test")
    await adapter.start(context)
    try:
        result = RenderingResult("event-1", "irc-test", None, {"text": "hello"}, {})
        handoff = await adapter.deliver(result)
        assert handoff.native_channel_id == SAMPLE_CHANNEL
    finally:
        await adapter.stop()


async def test_capabilities_match_the_declared_profile(config, context):
    adapter = FakeIrcAdapter("irc-test")
    await adapter.start(context)
    try:
        info = await adapter.health_check()
        assert info.capabilities == CAPABILITIES
        assert info.capabilities.max_text_bytes == MAX_TEXT_BYTES_DEFAULT == 400
        assert adapter._capabilities == CAPABILITIES
    finally:
        await adapter.stop()
