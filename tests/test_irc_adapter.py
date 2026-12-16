"""IRC adapter contract tests (SDK-free): start gates, delivery, health.

The adapter is driven with the ``FakeSession`` double so the lifecycle
assertions stay about the ADAPTER's mapping (credentials, admission,
confirmation levels, diagnostics), not about the session machine, which
``test_irc_session.py`` owns.
"""

from dataclasses import replace
from datetime import timedelta

import pytest
from irc_session_helpers import (
    NOW,
    FakeSession,
    make_config,
    make_context,
)
from medre.core.contracts import (
    AdapterPermanentError,
    AdapterSendError,
    DuplicateEventError,
)
from medre.core.rendering.renderer import RenderingResult

from medre.adapters.irc.adapter import IrcAdapter, startup_reason
from medre.adapters.irc.config import MAX_TEXT_BYTES_DEFAULT, TEXT_BYTES_LIMIT
from medre.adapters.irc.fake import FakeIrcAdapter
from medre.adapters.irc.profile import CAPABILITIES
from medre.adapters.irc.protocols import InboundLine

SECRET = "sup3r-s3cret-sasl-password"


def adapter(*, session_factory=None, **config_overrides) -> IrcAdapter:
    values: dict[str, object] = {
        "sasl_username": "bridge-user",
        "sasl_password": SECRET,
    }
    values.update(config_overrides)
    return IrcAdapter(
        make_config(**values),  # type: ignore[arg-type]
        session_factory=session_factory,
    )


def rendered(
    target: str = "#medre", text: str = "[MA] River/MatrixRoom: hello"
) -> RenderingResult:
    return RenderingResult(
        "event-1",
        "irc-test",
        target,
        {"text": text},
        {},
    )


def wire_line(**overrides) -> InboundLine:
    values: dict[str, object] = {"channel": "#medre", "nick": "alice", "text": "hi"}
    values.update(overrides)
    return InboundLine(**values)


# ---------------------------------------------------------------------------
# start gates
# ---------------------------------------------------------------------------


async def test_start_without_plain_password_is_refused_without_secret():
    instance = adapter(sasl_password="")
    context, _ = make_context()
    with pytest.raises(RuntimeError) as excinfo:
        await instance.start(context)
    assert "requires sasl_username and sasl_password" in str(excinfo.value)
    # The refusal quotes the configuration state, never the configured
    # secret. This asserts the RAISED message: R1's leak mutation (the
    # adapter interpolating the secret into this exact RuntimeError)
    # survives a literal-vs-literal comparison but fails here.
    assert SECRET not in str(excinfo.value)


async def test_start_without_plain_username_is_refused():
    instance = adapter(sasl_username="")  # sasl_password stays the configured SECRET
    context, _ = make_context()
    with pytest.raises(RuntimeError) as excinfo:
        await instance.start(context)
    assert "requires sasl_username and sasl_password" in str(excinfo.value)
    # The configured password is present in this scenario, so a leak into
    # the refusal reason is observable here (R1 H9 M1).
    assert SECRET not in str(excinfo.value)


async def test_start_external_requires_certificate_path():
    instance = adapter(sasl_mechanism="EXTERNAL", tls_client_cert="")
    context, _ = make_context()
    with pytest.raises(RuntimeError, match="EXTERNAL requires a client certificate"):
        await instance.start(context)


async def test_start_requires_durable_ingress():
    instance = adapter()
    ctx, _ = make_context()
    ctx.admit_inbound = None
    with pytest.raises(RuntimeError, match="requires MEDRE durable ingress"):
        await instance.start(ctx)


async def test_second_start_is_refused():
    instance = adapter(session_factory=FakeSession)
    context, _ = make_context()
    await instance.start(context)
    with pytest.raises(RuntimeError, match="already started"):
        await instance.start(context)
    await instance.stop(5)


async def test_start_failure_closes_session_and_raises_suppressed_reason():
    factory_sessions = []

    def factory(config, receive):
        session = FakeSession(config, receive)
        session.start_error = AdapterPermanentError(
            "IRC SASL authentication failed; check sasl_username and sasl_password"
        )
        factory_sessions.append(session)
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    with pytest.raises(RuntimeError) as excinfo:
        await instance.start(context)
    message = str(excinfo.value)
    assert message == (
        "IRC SASL authentication failed; check sasl_username and sasl_password"
    )
    assert SECRET not in message, "the configured secret must never surface"
    assert excinfo.value.__suppress_context__ is True
    assert factory_sessions[0].stop_timeouts == [5], "startup cleanup bounded at 5"
    assert instance._session is None


async def test_transport_startup_failure_maps_to_unreachable_reason():
    def factory(config, receive):
        session = FakeSession(config, receive)
        session.start_error = AdapterSendError("connect refused")
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    with pytest.raises(RuntimeError, match="network is unreachable"):
        await instance.start(context)


async def test_started_session_receives_the_admission_callback():
    factory_sessions = []

    def factory(config, receive):
        session = FakeSession(config, receive)
        factory_sessions.append(session)
        return session

    instance = adapter(session_factory=factory)
    context, admitted = make_context()
    await instance.start(context)
    assert factory_sessions[0].start_calls == 1
    await factory_sessions[0].receive(wire_line(text="owned callback"))
    assert admitted[0][0].payload["text"] == "owned callback"
    info = await instance.health_check()
    assert info.health == "healthy"
    assert info.version and info.capabilities == CAPABILITIES
    assert info.capabilities.max_text_bytes == MAX_TEXT_BYTES_DEFAULT
    await instance.stop(5)
    assert factory_sessions[0].stop_timeouts == [5]
    assert instance._session is None
    assert (await instance.health_check()).health == "unknown"


async def test_stop_failure_retains_session_for_retry():
    sessions = []

    def factory(config, receive):
        session = FakeSession(config, receive)
        sessions.append(session)
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    await instance.start(context)
    session = sessions[0]

    async def failing_stop(timeout=5.0):
        raise RuntimeError("IRC session still owns cancellation-resistant work")

    session.stop = failing_stop  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="cancellation-resistant"):
        await instance.stop(5)
    assert instance._session is session, "a failed stop must keep the session retryable"
    session.stop = FakeSession.stop.__get__(session)  # restore
    await instance.stop(5)
    assert instance._session is None


# ---------------------------------------------------------------------------
# admission mapping
# ---------------------------------------------------------------------------


def accepting_adapter(**overrides) -> tuple[IrcAdapter, list]:
    instance = adapter(**overrides)
    context, admitted = make_context()
    instance.ctx = context
    instance._mark_started(context)
    instance._accepting = True
    return instance, admitted


async def test_admit_line_builds_event_with_configured_spelling_and_live_provenance():
    instance, admitted = accepting_adapter()
    await instance._admit_line(
        wire_line(channel="#MEDRE", nick="alice", text="hello", account="acc1")
    )
    assert len(admitted) == 1
    event, provenance = admitted[0]
    assert provenance == "live"
    assert event.source_channel_id == "#medre", "configured spelling is kept"
    assert event.payload == {"text": "hello"}
    native = event.metadata.native.data["irc"]
    assert native["author_id"] == "alice"
    assert native["account"] == "acc1"
    assert event.timestamp == NOW


async def test_admit_line_prefers_server_time_and_msgid_identity():
    from datetime import UTC, datetime

    server_time = datetime(2026, 12, 4, 11, 59, 58, tzinfo=UTC)
    instance, admitted = accepting_adapter()
    await instance._admit_line(
        wire_line(text="tagged", msgid="srv-1", timestamp=server_time)
    )
    event, _ = admitted[0]
    assert event.timestamp == server_time, "server-time wins over the context clock"
    assert event.event_id.endswith("#medre:srv-1")


async def test_replayed_line_with_server_time_cannot_admit_twice():
    instance, admitted = accepting_adapter()
    replay = wire_line(text="same body", timestamp=NOW)
    await instance._admit_line(replay)
    await instance._admit_line(replay)
    assert len(admitted) == 1, "the deterministic hash dedups a replayed line"


async def test_stale_lines_admit_as_history():
    instance, admitted = accepting_adapter()
    stale = wire_line(text="buffered replay", timestamp=NOW - timedelta(seconds=5))
    await instance._admit_line(stale)
    assert admitted[0][1] == "history"


async def test_duplicate_admission_refusal_is_swallowed():
    instance, admitted = accepting_adapter()
    context = instance.ctx

    async def refusing_admit(event, provenance, attachment=None):
        from medre.core.ingress.types import AdmissionResult

        if admitted:
            raise DuplicateEventError("already admitted")
        admitted.append((event, provenance))
        return AdmissionResult(
            event_id=event.event_id,
            created=True,
            provenance=provenance,
            work_status="pending",
        )

    context.admit_inbound = refusing_admit
    await instance._admit_line(wire_line(text="first"))
    await instance._admit_line(wire_line(text="second"))
    assert len(admitted) == 1, "DuplicateEventError is swallowed, not raised"


async def test_durable_duplicate_results_are_counted_in_diagnostics():
    """Core reports a replay as a normal duplicate result, never an error.

    Durable admission returns an AdmissionResult with ``created=False``
    for an event whose identity is already stored; only a unit double
    raises DuplicateEventError. The adapter counts that result as a
    duplicate exactly like the refusal, so operators see the dedup
    however it arrives.
    """
    from medre.core.ingress.types import AdmissionResult

    instance, admitted = accepting_adapter()
    context = instance.ctx

    async def result_admit(event, provenance, attachment=None):
        admitted.append((event, provenance))
        return AdmissionResult(
            event_id=event.event_id,
            created=False,
            provenance=provenance,
            work_status="pending",
        )

    context.admit_inbound = result_admit
    await instance._admit_line(wire_line(msgid="dup-result-1"))
    await instance._admit_line(wire_line(msgid="dup-result-1"))
    assert len(admitted) == 2  # core accepted both crossings
    assert instance.diagnostics()["duplicate_inbound"] == 2


async def test_own_action_and_foreign_channels_never_admit():
    instance, admitted = accepting_adapter()
    await instance._admit_line(wire_line(own=True, nick="medre"))
    await instance._admit_line(wire_line(action=True))
    await instance._admit_line(wire_line(channel="#elsewhere"))
    assert admitted == []


# ---------------------------------------------------------------------------
# delivery
# ---------------------------------------------------------------------------


async def test_deliver_requires_an_allowed_channel():
    instance = adapter()
    with pytest.raises(AdapterPermanentError, match="allowed configured channel"):
        await instance.deliver(rendered(target="#unlisted"))
    with pytest.raises(AdapterPermanentError, match="allowed configured channel"):
        await instance.deliver(rendered(target=None))


async def test_deliver_requires_nonempty_text_within_budget():
    instance = adapter()
    with pytest.raises(AdapterPermanentError, match="nonempty"):
        await instance.deliver(rendered(text="   "))
    with pytest.raises(AdapterPermanentError, match="at most 400 bytes"):
        await instance.deliver(rendered(text="x" * 401))


async def test_deliver_refuses_when_session_is_unavailable():
    instance = adapter()
    with pytest.raises(AdapterSendError, match="unavailable"):
        await instance.deliver(rendered())


async def test_deliver_echo_confirmed_is_remote_service():
    sessions = []

    def factory(config, receive):
        session = FakeSession(config, receive)
        sessions.append(session)
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    await instance.start(context)
    result = await instance.deliver(rendered(text="body"))
    assert result.confirmation_level == "remote_service"
    assert result.native_message_id == "echo-msgid"
    assert result.native_channel_id == "#medre"
    assert result.disposition == "transport_handoff"
    assert sessions[0].sent[0].target == "#medre"
    await instance.stop(5)


async def test_deliver_without_echo_is_local_transport_with_the_note():
    def factory(config, receive):
        session = FakeSession(config, receive)
        session._results.clear()
        session._results.append(None)
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    await instance.start(context)
    result = await instance.deliver(rendered(text="body"))
    assert result.confirmation_level == "local_transport"
    assert result.native_message_id is None
    assert result.note == (
        "no correlated IRC echo with a message ID; recipient delivery is unconfirmed"
    )
    await instance.stop(5)


async def test_deliver_session_error_propagates_transiently():
    def factory(config, receive):
        session = FakeSession(config, receive)
        session._results.clear()
        session._results.append(AdapterSendError("pace slot was not available"))
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    await instance.start(context)
    with pytest.raises(AdapterSendError):
        await instance.deliver(rendered(text="body"))
    await instance.stop(5)


# ---------------------------------------------------------------------------
# health, startup info, diagnostics, capability parity
# ---------------------------------------------------------------------------


async def test_health_maps_the_session_snapshot():
    sessions = []

    def factory(config, receive):
        session = FakeSession(config, receive)
        sessions.append(session)
        return session

    instance = adapter(session_factory=factory)
    context, _ = make_context()
    assert (await instance.health_check()).health == "unknown"
    await instance.start(context)
    for value in ("healthy", "degraded", "failed"):
        sessions[0].health_value = value
        assert (await instance.health_check()).health == value
    await instance.stop(5)
    assert (await instance.health_check()).health == "unknown"


async def test_startup_info_and_diagnostics_shapes():
    instance = adapter(session_factory=FakeSession)
    info = instance.startup_info()
    rows = info["rows"]
    flat = [cell for row in rows for cell in row]
    assert {"name": "server", "value": "irc.example.org:6697"} in flat
    assert {"name": "channels", "value": "#medre"} in flat
    empty = instance.diagnostics()
    assert empty["dropped_inbound"] == 0
    assert empty["mode"] == "live"
    assert "sasl_password" not in str(empty)

    context, _ = make_context()
    await instance.start(context)
    live = instance.diagnostics()
    assert live["state"] == "healthy"
    assert "health" in live and "connected" in live  # common key set present
    await instance.stop(5)


async def test_capabilities_parity_with_the_fake():
    instance = adapter()
    fake = FakeIrcAdapter(adapter_id="contract_probe")
    assert instance._capabilities == fake._capabilities == CAPABILITIES
    assert instance.platform == fake.platform == "irc"


async def test_effective_capabilities_carry_the_configured_budget():
    for budget in (60, MAX_TEXT_BYTES_DEFAULT, TEXT_BYTES_LIMIT):
        instance = adapter(session_factory=FakeSession, max_text_bytes=budget)
        expected = replace(CAPABILITIES, max_text_bytes=budget)
        assert instance._capabilities == expected
        context, _ = make_context()
        await instance.start(context)
        try:
            info = await instance.health_check()
            assert info.health == "healthy"
            assert info.capabilities == expected
            assert info.capabilities.max_text_bytes == budget
        finally:
            await instance.stop(5)


async def test_startup_reason_wording():
    assert startup_reason(AdapterPermanentError("custom reason")) == "custom reason"
    assert startup_reason(AdapterPermanentError("")).startswith(
        "IRC registration did not complete"
    )
    assert "unreachable" in startup_reason(AdapterSendError("timeout"))
    assert startup_reason(RuntimeError("other")).startswith("IRC startup")


async def test_startup_reason_distinguishes_stopped_from_unreachable():
    """A raced stop is a stop record; only transport failure is unreachable."""
    stopped = startup_reason(
        AdapterSendError("IRC session stopped before readiness settled")
    )
    assert "interrupted by a stop" in stopped
    assert "unreachable" not in stopped
    assert "unreachable" in startup_reason(AdapterSendError("timeout"))


async def test_untagged_identical_live_lines_are_not_conflated():
    instance, admitted = accepting_adapter()
    await instance._admit_line(wire_line())
    await instance._admit_line(wire_line())
    assert len(admitted) == 2
    assert admitted[0][0].event_id != admitted[1][0].event_id


async def test_duplicate_admission_is_counted_in_diagnostics():
    """A dropped replay identity is visible in diagnostics (N-3)."""
    instance, admitted = accepting_adapter()
    await instance._admit_line(wire_line(msgid="dup-1"))
    await instance._admit_line(wire_line(msgid="dup-1"))
    assert len(admitted) == 1  # the duplicate was dropped, not admitted
    assert instance.diagnostics()["duplicate_inbound"] == 1
