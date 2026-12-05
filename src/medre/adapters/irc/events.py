"""IRC message identity and SDK-free canonical event mapping."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import uuid4

from medre.adapters.metadata import current_namespace, versioned_namespace
from medre.core.events.canonical import CanonicalEvent, NativeRef
from medre.core.events.kinds import EventKind
from medre.core.events.metadata import EventMetadata, NativeMetadata

from .config import SAMPLE_CHANNEL

SCHEMA_VERSION = 1


def namespace(data: Mapping[str, object]) -> Mapping[str, object]:
    return current_namespace(data, "irc", SCHEMA_VERSION)


def versioned(data: Mapping[str, object]) -> Mapping[str, object]:
    return versioned_namespace(data, "irc")


def attribution(
    data: dict[str, object], *, source_transport_id: str | None = None
) -> dict[str, str | None]:
    sender = namespace(data).get("author_id")
    label = namespace(data).get("author_name")
    return {
        "source_sender_id": sender if isinstance(sender, str) else None,
        "source_sender_label": label if isinstance(label, str) else None,
    }


def message_id_for(
    *, channel: str, nick: str, text: str, timestamp: datetime | None, msgid: str | None
) -> str:
    """Choose the identity a canonical event_id is built from.

    A server-assigned ``msgid`` is authoritative. A usable server timestamp
    gives a deterministic fallback. Without either, no replay identity is
    available: allocate a fresh ID rather than conflate identical live lines.
    """
    if msgid:
        return msgid
    if timestamp is None:
        return uuid4().hex
    digest = hashlib.sha256(
        "\x1f".join(
            (channel, nick, text, timestamp.astimezone(UTC).isoformat())
        ).encode("utf-8")
    ).hexdigest()
    return f"sha256:{digest}"


def message_event(
    adapter_id: str,
    *,
    channel: str,
    message_id: str,
    text: str,
    timestamp: datetime,
    nick: str,
    account: str | None = None,
    user: str | None = None,
    host: str | None = None,
) -> CanonicalEvent:
    native: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "author_id": nick,
        "author_name": nick,
    }
    if account is not None:
        native["account"] = account
    if user is not None or host is not None:
        native["userhost"] = f"{user or ''}@{host or ''}"
    return CanonicalEvent(
        event_id=f"irc:{adapter_id}:{channel}:{message_id}",
        event_kind=EventKind.MESSAGE_TEXT,
        schema_version=SCHEMA_VERSION,
        timestamp=timestamp,
        source_adapter=adapter_id,
        source_transport_id="irc",
        source_channel_id=channel,
        parent_event_id=None,
        lineage=(),
        relations=(),
        payload={"text": text},
        metadata=EventMetadata(native=NativeMetadata(data={"irc": native})),
        source_native_ref=NativeRef(adapter_id, channel, message_id, None),
    )


def fake_event(adapter_id: str, text: str, timestamp: datetime) -> CanonicalEvent:
    return message_event(
        adapter_id,
        channel=SAMPLE_CHANNEL,
        message_id=uuid4().hex,
        text=text,
        timestamp=timestamp,
        nick="Example sender",
    )
