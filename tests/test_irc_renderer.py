"""Cross-transport sender attribution in the IRC renderer.

The default (unset) ``relay_prefix`` composes
``[{origin_code}] {sender}/{origin_label}: `` from projected source data,
with the ``/{origin_label}`` segment omitted when no label resolved. The
origin code names the ORIGIN transport. Same-transport and unknown-origin
sources render the untagged sender; an explicit empty ``relay_prefix``
disables attribution; any other string is a strict custom template. The
IRC byte budget bounds prefix plus text, never the prefix alone, so one
rendered payload is always exactly one wire line.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from medre.core.events import (
    CanonicalEvent,
    EventKind,
    EventMetadata,
    EventRelation,
    NativeMetadata,
)
from msgspec.structs import replace as replace_event

from medre.adapters.irc.config import MAX_TEXT_BYTES_DEFAULT, SAMPLE_CHANNEL
from medre.adapters.irc.renderer import TEXT_BYTES_LIMIT, IrcRenderer

TARGET = "irc-test"
CHANNEL = SAMPLE_CHANNEL
PREFIX_BYTES = len("[MA] River: ".encode("utf-8"))


def message(
    native: dict[str, object] | None = None,
    sender: str = "@sam:example.org",
    text: str = "Hello from Matrix",
) -> CanonicalEvent:
    metadata = (
        EventMetadata(native=NativeMetadata(data=native)) if native else EventMetadata()
    )
    return CanonicalEvent(
        event_id="attribution-proof",
        event_kind=EventKind.MESSAGE_TEXT,
        schema_version=1,
        timestamp=datetime.now(UTC),
        source_adapter="source",
        source_transport_id=sender,
        source_channel_id="!room:example.org",
        parent_event_id=None,
        lineage=(),
        relations=(),
        payload={"text": text},
        metadata=metadata,
    )


def project(**fields: Any):
    def _project(*a: Any, **kw: Any) -> dict[str, str | None]:
        return {"source_sender_label": "River", **fields}

    return _project


@pytest.fixture
def renderer(monkeypatch, config):
    monkeypatch.setattr(
        "medre.adapters.irc.renderer.project_source_fields",
        project(source_platform="matrix"),
    )
    return IrcRenderer(configs={TARGET: config})


async def render(renderer, ctx, event=None):
    return await renderer.render(message() if event is None else event, ctx)


@pytest.mark.parametrize("kind", [EventKind.SYSTEM_AUDIT, EventKind.MESSAGE_FILE])
def test_non_text_event_does_not_select_renderer(renderer, kind, render_context):
    event = replace_event(message(), event_kind=kind)
    ctx = render_context()
    assert not renderer.can_render(event, ctx)
    assert renderer.can_render(message(), ctx)


async def test_matrix_source_renders_origin_code_with_label(renderer, render_context):
    result = await render(renderer, render_context(source_origin_label="MatrixRoom"))
    assert result.payload["text"] == "[MA] River/MatrixRoom: Hello from Matrix"
    assert result.metadata["relay_prefix_rendered"] == "[MA] River/MatrixRoom: "
    assert result.metadata["relay_prefix_template"] == "[MA] {sender}/{origin_label}: "


async def test_matrix_source_without_label_omits_the_label_segment(
    renderer, render_context
):
    result = await render(renderer, render_context())
    assert result.payload["text"] == "[MA] River: Hello from Matrix"
    assert result.metadata["relay_prefix_template"] == "[MA] {sender}: "


async def test_unprojected_foreign_source_renders_the_bare_sender_today(
    config, render_context
):
    """The real composed form until the source platform resolves.

    No native evidence or configured platform projects an origin here, so
    the shared formatter falls back to the untagged ``{sender}: `` form
    today. When the source platform resolves through a registered adapter,
    the tagged ``[{origin_code}] {sender}/{origin_label}: `` form applies.
    """
    renderer = IrcRenderer(configs={TARGET: config})
    result = await render(renderer, render_context())
    assert result.payload["text"] == "@sam:example.org: Hello from Matrix"
    assert result.metadata["relay_prefix_template"] == "{sender}: "


async def test_same_transport_source_renders_untagged(
    renderer, monkeypatch, render_context
):
    monkeypatch.setattr(
        "medre.adapters.irc.renderer.project_source_fields",
        project(source_platform="irc"),
    )
    result = await render(renderer, render_context(source_origin_label="MatrixRoom"))
    assert result.payload["text"] == "River: Hello from Matrix"


async def test_unknown_origin_renders_the_bare_sender(
    renderer, monkeypatch, render_context
):
    monkeypatch.setattr(
        "medre.adapters.irc.renderer.project_source_fields",
        project(source_platform=None),
    )
    result = await render(renderer, render_context(source_origin_label="MatrixRoom"))
    assert result.payload["text"] == "River: Hello from Matrix"


async def test_empty_prefix_disables_attribution(renderer, config, render_context):
    renderer._configs[TARGET] = replace(config, relay_prefix="")
    result = await render(renderer, render_context(source_origin_label="MatrixRoom"))
    assert result.payload["text"] == "Hello from Matrix"
    assert not any(key.startswith("relay_prefix_") for key in result.metadata)


async def test_custom_template_truncates_the_sender(renderer, config, render_context):
    renderer._configs[TARGET] = replace(config, relay_prefix="{sender5}: ")
    result = await render(renderer, render_context(source_origin_label="MatrixRoom"))
    assert result.payload["text"] == "River: Hello from Matrix"


async def test_custom_template_rejects_unknown_placeholders(
    renderer, config, render_context
):
    renderer._configs[TARGET] = replace(config, relay_prefix="{unsupported}: ")
    with pytest.raises(ValueError, match="Invalid relay_prefix"):
        await render(renderer, render_context(source_origin_label="MatrixRoom"))


async def test_prefix_and_body_share_the_byte_budget(renderer, config, render_context):
    budget = len("[MA] River: 🌍".encode("utf-8"))
    renderer._configs[TARGET] = replace(config, max_text_bytes=budget)
    result = await render(renderer, render_context(), message(text="🌍🌍"))
    assert result.payload["text"] == "[MA] River: 🌍"
    assert result.truncated


async def test_truncation_is_reported_in_metadata(renderer, config, render_context):
    renderer._configs[TARGET] = replace(config, max_text_bytes=60)
    result = await render(renderer, render_context(), message(text="x" * 500))
    text = result.payload["text"]
    assert len(text.encode("utf-8")) == 60
    assert result.metadata["truncated"] is True
    assert result.metadata["max_text_bytes"] == 60
    assert result.metadata["original_length"] > 60


async def test_wire_bound_never_exceeds_one_line(renderer, config, render_context):
    renderer._configs[TARGET] = replace(config, max_text_bytes=TEXT_BYTES_LIMIT)
    result = await render(renderer, render_context(), message(text="x" * 5_000))
    assert len(result.payload["text"].encode("utf-8")) == TEXT_BYTES_LIMIT


async def test_default_budget_is_the_advertised_default(renderer, render_context):
    result = await render(renderer, render_context(), message(text="x" * 5_000))
    assert len(result.payload["text"].encode("utf-8")) == MAX_TEXT_BYTES_DEFAULT
    assert result.metadata["max_text_bytes"] == MAX_TEXT_BYTES_DEFAULT == 400


@pytest.mark.parametrize("overhead", [0, 1])
async def test_budget_cannot_leave_only_attribution(
    renderer, config, render_context, overhead
):
    renderer._configs[TARGET] = replace(
        config, max_text_bytes=PREFIX_BYTES + overhead, relay_prefix="[MA] {sender}: "
    )
    with pytest.raises(ValueError, match="no room for the message body"):
        await render(renderer, render_context(), message(text="🌍"))


async def test_empty_body_is_refused(renderer, render_context):
    with pytest.raises(ValueError, match="nonempty|empty|blank"):
        await render(renderer, render_context(), message(text="\x00"))


async def test_fallback_strategy_is_reported(renderer, render_context):
    result = await render(renderer, render_context(delivery_strategy="fallback_text"))
    assert result.fallback_applied == "strategy_fallback_text"


async def test_relation_context_rides_the_rendered_line(renderer, render_context):
    event = replace_event(
        message(),
        relations=(
            EventRelation(
                relation_type="thread",
                target_event_id="earlier",
                target_native_ref=None,
                key=None,
                fallback_text="Earlier topic",
            ),
        ),
    )
    result = await render(renderer, render_context(), event)
    assert result.fallback_applied == "relation_thread"


@pytest.mark.parametrize(
    ("strategy", "expected_fallback"),
    [("direct", "relation_reply"), ("fallback_text", "strategy_fallback_text")],
)
async def test_reply_relation_renders_inline_within_budget(
    renderer, render_context, strategy, expected_fallback
):
    """A reply degrades to inline context on one prefixed, budgeted line.

    Core plans a reply-bearing event with either delivery strategy against
    the fallback declaration; both paths keep the relay prefix, the
    readable reply context, and the body inside one wire line.
    """
    event = replace_event(
        message(),
        relations=(
            EventRelation(
                relation_type="reply",
                target_event_id="earlier",
                target_native_ref=None,
                key=None,
                fallback_text="Earlier message",
            ),
        ),
    )
    result = await render(renderer, render_context(delivery_strategy=strategy), event)
    text = result.payload["text"]
    assert text.startswith("[MA] River: ")
    assert "[replying to: Earlier message]" in text
    assert text.endswith("Hello from Matrix")
    assert len(text.encode("utf-8")) <= result.metadata["max_text_bytes"]
    assert result.fallback_applied == expected_fallback
    if strategy == "fallback_text":
        assert result.metadata["strategy_relation_type"] == "reply"


async def test_reply_context_shares_the_byte_budget(renderer, config, render_context):
    """Prefix, reply context, and body truncate together inside the budget."""
    event = replace_event(
        message(text="x" * 500),
        relations=(
            EventRelation(
                relation_type="reply",
                target_event_id="earlier",
                target_native_ref=None,
                key=None,
                fallback_text="Earlier message",
            ),
        ),
    )
    renderer._configs[TARGET] = replace(config, max_text_bytes=80)
    result = await render(
        renderer, render_context(delivery_strategy="fallback_text"), event
    )
    text = result.payload["text"]
    assert text.startswith("[MA] River: ")
    assert "[replying to: Earlier message]" in text
    assert len(text.encode("utf-8")) == 80
    assert result.truncated


async def test_reply_quote_yields_bytes_to_the_body(renderer, config, render_context):
    """A quote that would consume the budget shortens so a body slice survives.

    The quote composes from source-provided display strings and can grow
    past what the budget leaves for the body; the renderer caps it before
    byte truncation, keeping the ellipsis-marked quote and the body slice
    on one wire line.
    """
    event = replace_event(
        message(text="x" * 200),
        relations=(
            EventRelation(
                relation_type="reply",
                target_event_id="earlier",
                target_native_ref=None,
                key=None,
                fallback_text="T" * 200,
            ),
        ),
    )
    renderer._configs[TARGET] = replace(config, max_text_bytes=80)
    result = await render(
        renderer, render_context(delivery_strategy="fallback_text"), event
    )
    text = result.payload["text"]
    assert text == "[MA] River: [replying to: " + "T" * 30 + "…] " + "x" * 19
    assert len(text.encode("utf-8")) == 80 == result.metadata["max_text_bytes"]
    assert result.truncated


async def test_reply_quote_steps_aside_at_the_budget_floor(
    renderer, config, render_context
):
    """A quote that cannot share the budget with a body slice steps aside.

    At the 50-byte floor under a labeled default prefix, even a minimal
    ellipsis-marked quote plus the reserved body slice exceeds the bytes
    after the prefix; the wire line then carries the relay prefix and body
    alone instead of a quote-only line.
    """
    event = replace_event(
        message(text="x" * 200),
        relations=(
            EventRelation(
                relation_type="reply",
                target_event_id="earlier",
                target_native_ref=None,
                key=None,
                fallback_text="T" * 200,
            ),
        ),
    )
    renderer._configs[TARGET] = replace(config, max_text_bytes=50)
    result = await render(
        renderer, render_context(source_origin_label="MatrixRoom"), event
    )
    text = result.payload["text"]
    assert text == "[MA] River/MatrixRoom: " + "x" * 27
    assert "[replying to:" not in text
    assert len(text.encode("utf-8")) == 50


def test_config_relay_prefix_default_selects_composed_attribution(config):
    assert config.validate().relay_prefix is None
    assert config.origin_label == ""
    assert replace(config, relay_prefix=None).validate().relay_prefix is None
    assert replace(config, relay_prefix="").validate().relay_prefix == ""


def test_config_relay_prefix_template_validation(config):
    with pytest.raises(ValueError, match="Invalid relay_prefix"):
        replace(config, relay_prefix="{unsupported}").validate()
    with pytest.raises(ValueError, match="relay_prefix"):
        replace(config, relay_prefix=True).validate()


def test_renderer_requires_a_registered_config():
    with pytest.raises(ValueError, match="at least one adapter config"):
        IrcRenderer(configs={})


async def test_multiline_body_flattens_to_one_line_within_budget(
    renderer, render_context
):
    """The renderer flattens CR/LF/NUL before prefix and byte arithmetic.

    One wire line per delivery: a canonical text carrying line breaks
    renders as a single line, the budget arithmetic runs on the flattened
    bytes, and nothing carries a control character to the connection.
    """
    event = replace_event(message(), payload={"text": "hello\r\nQUIT :injected\x00"})
    result = await render(renderer, render_context(), event)
    assert result.payload["text"] == "[MA] River: hello QUIT :injected"
    assert not any(
        character in result.payload["text"] for character in ("\r", "\n", "\x00")
    )
    assert (
        len(result.payload["text"].encode("utf-8")) <= result.metadata["max_text_bytes"]
    )
    assert result.metadata["truncated"] is False
