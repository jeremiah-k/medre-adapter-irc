"""IRC renderer for target-specific event rendering.

The :class:`IrcRenderer` converts canonical events into IRC-ready content
payloads (``{"text": ...}`` for exactly one PRIVMSG). One rendered payload
always fits one wire line: the renderer truncates the attribution prefix
plus text to the target adapter's ``max_text_bytes`` so the connection never
splits a delivery, and truncation is reported in rendering metadata, never
hidden. With the default (unset) ``relay_prefix`` the renderer composes the
shared attribution prefix from projected source data: foreign sources render
``[{origin_code}] {sender}/{origin_label}: `` — e.g. ``[MA]
River/MatrixRoom: `` — with the ``/{origin_label}`` segment omitted when no
origin label resolved. Same-transport sources and sources with no projected
platform render the untagged ``{sender}: ``. An explicitly empty
``relay_prefix`` disables attribution entirely; any other string is a strict
custom template validated by core's shared prefix policy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping, cast

from medre.adapters.metadata import project_source_fields
from medre.core.events import CanonicalEvent
from medre.core.rendering.attribution import (
    TRUNCATABLE_RELAY_LABELS,
    format_checked_relay_prefix,
    format_default_relay_prefix,
    resolve_relay_attribution,
)
from medre.core.rendering.renderer import (
    FallbackApplied,
    RenderingContext,
    RenderingResult,
)
from medre.core.rendering.text import TextRenderer
from medre.core.rendering.text_helpers import (
    extract_event_text,
    extract_message_body,
    truncate_text,
    truncate_text_bytes,
)

from .config import REPLY_BODY_RESERVE_BYTES, TEXT_BYTES_LIMIT, parse_address

if TYPE_CHECKING:
    from .config import IrcConfig

_TEXT_RENDERER = TextRenderer()


def _one_line(text: str) -> str:
    return (
        text.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\x00", "")
    )


_REPLY_QUOTE_OPEN = "[replying to: "
_REPLY_QUOTE_TAIL = "…]"


def _cap_reply_quote(
    text: str, rendered_prefix: str, budget: int, event: CanonicalEvent
) -> str:
    """Cap a reply quote so truncation keeps a slice of the authored body.

    A quote composes from source-provided display strings and can grow past
    what the byte budget leaves for the body; byte truncation would then
    keep the quote and drop the body entirely, while the composed remainder
    after the relay prefix stays nonempty. The quote shortens (ellipsis
    marked, closing bracket kept) until a minimum body slice fits after it,
    and steps aside when even a minimal quote cannot share the budget.
    """
    relations = event.relations
    if not relations or relations[0].relation_type != "reply":
        return text
    body = _one_line(extract_message_body(event))
    if not body.strip():
        return text  # quote-only composition: no body to starve
    body_region = " " + body
    if not text.endswith(body_region):
        return text  # the composed shape drifted from the shared extractor
    start = len(rendered_prefix)
    quote = text[start : len(text) - len(body_region)]
    if not quote.startswith(_REPLY_QUOTE_OPEN) or not quote.endswith("]"):
        return text
    available = budget - len(rendered_prefix.encode("utf-8"))
    if available <= 0:
        return text  # the truncation guard refuses this render outright
    reserve = min(len(body_region.encode("utf-8")), REPLY_BODY_RESERVE_BYTES)
    if len(quote.encode("utf-8")) + reserve <= available:
        return text
    open_bytes = len(_REPLY_QUOTE_OPEN.encode("utf-8"))
    tail_bytes = len(_REPLY_QUOTE_TAIL.encode("utf-8"))
    interior_budget = available - reserve - open_bytes - tail_bytes
    if interior_budget < 0:
        return text[:start] + body_region[1:]  # drop the composing separator
    interior = quote[open_bytes:-1]
    capped_interior = truncate_text_bytes(interior, interior_budget)[0]
    return (
        text[:start]
        + _REPLY_QUOTE_OPEN
        + capped_interior
        + _REPLY_QUOTE_TAIL
        + body_region
    )


class IrcRenderer:
    """Renderer for IRC channel targets."""

    name: str = "irc"
    """Platform name this renderer handles."""

    _PLATFORM: str = "irc"

    def __init__(
        self,
        *,
        configs: Mapping[str, "IrcConfig"],
        source_attribution: dict[str, Any] | None = None,
    ) -> None:
        if not configs:
            raise ValueError(
                "IrcRenderer requires at least one adapter config. "
                "Pass a non-empty configs mapping."
            )
        self._configs: dict[str, IrcConfig] = dict(configs)
        self._source_attribution: dict[str, Any] = dict(source_attribution or {})

    def can_render(self, event: CanonicalEvent, ctx: RenderingContext) -> bool:
        """Return ``True`` for IRC targets with a registered config."""
        return (
            ctx.target_platform == self._PLATFORM
            and ctx.target_adapter in self._configs
            and _TEXT_RENDERER.can_render(event, ctx)
        )

    async def render(
        self,
        event: CanonicalEvent,
        ctx: RenderingContext,
    ) -> RenderingResult:
        """Render a canonical event into one IRC content payload."""
        target_adapter = ctx.target_adapter
        try:
            adapter_config = self._configs[target_adapter]
        except KeyError:
            raise KeyError(
                f"No IrcConfig registered for target_adapter "
                f"{target_adapter!r}. Known adapters: "
                f"{sorted(self._configs.keys())}"
            ) from None

        text = extract_event_text(event)
        # One wire line per delivery: flatten line breaks to single spaces
        # and drop NUL BEFORE the attribution prefix and the byte budget
        # arithmetic, so what core approved is exactly what goes on the
        # wire. The connection still refuses any control character that
        # reaches it, as the backstop behind this guarantee.
        text = _one_line(text)
        if not text.strip():
            raise ValueError("IRC message text must not be empty")
        budget = min(adapter_config.max_text_bytes, TEXT_BYTES_LIMIT)
        if ctx.max_text_bytes is not None:
            budget = min(budget, ctx.max_text_bytes)
        if ctx.target_channel is not None:
            target = parse_address(ctx.target_channel)
            # 512 includes CRLF and a reserve for the correlation tag. The
            # real per-write tag block is 41 bytes (@+medre=<32 hex> plus a
            # space), so on the longest legal channel a ceiling-sized body
            # leaves no room for it: the client then sends the line
            # untagged and delivery confirms as local_transport only. This
            # is stated in docs/setup.md; the reserve keeps the promised
            # body budget independent of the negotiated tag size.
            budget = min(budget, 512 - len(target.encode("utf-8")) - 22)
        is_fallback = ctx.delivery_strategy == "fallback_text"

        prefix_template = adapter_config.relay_prefix
        apply_prefix = prefix_template != "" and bool(text.strip())
        resolved_prefix_template = ""
        rendered_prefix = ""
        prefix_formatting_error: str | None = None
        prefix_vars_used: tuple[str, ...] = ()
        prefix_vars_missing: tuple[str, ...] = ()
        prefix_vars_unknown: tuple[str, ...] = ()

        if apply_prefix:
            src_attr_cfg = self._source_attribution.get(event.source_adapter)
            native_data: dict[str, object] = {}
            if event.metadata and event.metadata.native:
                native_data = dict(event.metadata.native.data)

            platform_hint = (
                getattr(src_attr_cfg, "platform", None) if src_attr_cfg else None
            )
            projected = project_source_fields(
                native_data,
                source_adapter=event.source_adapter,
                source_transport_id=event.source_transport_id,
                platform_hint=platform_hint,
            )

            attr = resolve_relay_attribution(
                event,
                source_origin_label=ctx.source_origin_label,
                configured_origin_label=getattr(src_attr_cfg, "origin_label", None),
                source_attribution=ctx.source_attribution,
                projected_fields=projected,
            )
            if prefix_template is None:
                prefix_result = format_default_relay_prefix(
                    attr, target_platform=self._PLATFORM
                )
            else:
                prefix_result = format_checked_relay_prefix(
                    prefix_template, attr, truncatable=TRUNCATABLE_RELAY_LABELS
                )
            resolved_prefix_template = prefix_result.template_used
            rendered_prefix = _one_line(prefix_result.rendered_prefix)
            prefix_formatting_error = prefix_result.formatting_error
            prefix_vars_used = prefix_result.variables_used
            prefix_vars_missing = prefix_result.missing_variables
            prefix_vars_unknown = prefix_result.unknown_variables
            if prefix_formatting_error:
                raise ValueError(f"Invalid relay_prefix: {prefix_formatting_error}")
            # Default attribution is optional. Preserve a valid body if its
            # generated prefix would otherwise consume the entire budget.
            first_body = text[: len(text) - len(text.lstrip()) + 1]
            if (
                prefix_template is None
                and len((rendered_prefix + first_body).encode("utf-8")) > budget
            ):
                rendered_prefix = ""
            text = rendered_prefix + text

        text = _cap_reply_quote(text, rendered_prefix, budget, event)

        original_length = len(text)
        text, truncated_chars = truncate_text(text, max_text_chars=None)
        text, truncated_bytes, _, _ = truncate_text_bytes(text, budget)
        was_truncated = bool(truncated_chars) or bool(truncated_bytes)
        if not text[len(rendered_prefix) :].strip() or not text.startswith(
            rendered_prefix
        ):
            raise ValueError("IRC text budget leaves no room for the message body")

        content: dict[str, object] = {"text": text}

        metadata: dict[str, object] = {
            "renderer": self.name,
            "original_length": original_length,
            "rendered_length": len(text),
            "max_text_bytes": budget,
            "truncated": was_truncated,
        }

        relation = event.relations[0] if event.relations else None
        fallback_applied: FallbackApplied | None = None
        if is_fallback:
            fallback_applied = "strategy_fallback_text"
            if relation is not None:
                metadata["strategy_relation_type"] = relation.relation_type
        elif relation is not None:
            fallback_applied = cast(
                FallbackApplied, f"relation_{relation.relation_type}"
            )

        if resolved_prefix_template:
            metadata["relay_prefix_template"] = resolved_prefix_template
            metadata["relay_prefix_rendered"] = rendered_prefix
            metadata["relay_prefix_variables_used"] = prefix_vars_used
            metadata["relay_prefix_missing_variables"] = prefix_vars_missing
            metadata["relay_prefix_unknown_variables"] = prefix_vars_unknown
            metadata["relay_prefix_formatting_error"] = prefix_formatting_error

        return RenderingResult(
            event_id=event.event_id,
            target_adapter=target_adapter,
            target_channel=ctx.target_channel,
            payload=content,
            metadata=metadata,
            truncated=was_truncated,
            fallback_applied=fallback_applied,
        )


def build_irc_renderer(
    *,
    runtime_configs: Mapping[str, Any],
    all_runtime_configs: Mapping[str, Mapping[str, Any]],
    source_attribution: Mapping[str, Any],
) -> IrcRenderer | None:
    """Build the registered IRC renderer for runtime assembly."""
    del all_runtime_configs
    configs: dict[str, IrcConfig] = {}
    for rtc in runtime_configs.values():
        if not getattr(rtc, "enabled", False):
            continue
        config = rtc.config
        if config is None:
            continue
        configs[rtc.adapter_id] = config
    if not configs:
        return None
    return IrcRenderer(
        configs=configs,
        source_attribution=dict(source_attribution),
    )
