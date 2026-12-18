"""SDK-free configuration and addressing for one IRC network."""

from __future__ import annotations

import math
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Self, cast

from medre.config.model import GenericAdapterRuntimeConfig
from medre.core.rendering.attribution import (
    TRUNCATABLE_RELAY_LABELS,
    validate_relay_prefix,
)

SAMPLE_CHANNEL = "#medre"

CHANNEL_PATTERN = re.compile(r"#(?![ \x07,])[^\x00-\x1f\x07, :]{1,49}\Z")
NICK_PATTERN = re.compile(r"[A-Za-z_`\[\]\\^{}|][A-Za-z0-9_`\[\]\\^{}|\-]{0,62}")
SASL_MECHANISMS = ("PLAIN", "EXTERNAL")
# Reserve ten bytes for optional IRCv3 correlation on the longest legal
# channel. The client also checks the actual encoded wire form before sending.
TEXT_BYTES_LIMIT = 440
MAX_TEXT_BYTES_DEFAULT = 400
# A degraded reply always leaves a body slice of at least this many bytes
# on the wire line: the quote yields bytes before truncation, and steps
# aside when even a minimal quote cannot share the budget with the slice.
REPLY_BODY_RESERVE_BYTES = 20


def parse_address(value: object) -> str:
    """Validate one configured channel address, returning it unchanged.

    Configuration keeps the exact operator spelling; nothing normalizes
    identities here. Case-insensitive comparison uses :func:`channel_key`.
    """
    if (
        not isinstance(value, str)
        or CHANNEL_PATTERN.fullmatch(value) is None
        or len(value.encode("utf-8")) > 50
    ):
        raise ValueError("expected a quoted IRC channel name such as '#medre'")
    return value


def channel_key(value: str) -> str:
    """RFC 1459 lowercase for membership and allowlist comparisons.

    IRC channels and nicknames compare case-insensitively, and RFC 1459
    folds ``[]\\^`` to ``{}|~``. A route can therefore never alias two
    spellings of the same channel past this key.
    """
    table = str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ[]\\^", "abcdefghijklmnopqrstuvwxyz{}|~"
    )
    return value.translate(table)


@dataclass(frozen=True, slots=True)
class IrcConfig:
    """Configuration for one IRC network serving an explicit channel list.

    TLS is always on (port 6697 when unset). ``sasl_mechanism`` selects
    SASL PLAIN (``sasl_username`` and ``sasl_password``, the latter supplied
    by environment override in deployments) or SASL EXTERNAL (a TLS client
    certificate via ``tls_client_cert`` / ``tls_client_key``). ``origin_label``
    is the platform-neutral source label other transports render for messages
    originating here. ``relay_prefix`` controls the outbound attribution
    prefix: unset (``None``, the default) selects the renderer-composed
    cross-transport attribution, an explicit empty string disables
    attribution, and any other string is a strict custom template.
    """

    adapter_id: str
    server: str
    channels: tuple[str, ...]
    port: int = 6697
    nickname: str = "medre"
    fallback_nicknames: tuple[str, ...] = ()
    sasl_mechanism: str = "PLAIN"
    sasl_username: str = ""
    sasl_password: str = field(default="", repr=False)
    tls_client_cert: str = ""
    tls_client_key: str = field(default="", repr=False)
    connect_timeout_seconds: float = 30.0
    reconnect_delay_seconds: float = 5.0
    reconnect_max_delay_seconds: float = 60.0
    send_timeout_seconds: float = 8.0
    send_pace_seconds: float = 1.0
    echo_window_seconds: float = 5.0
    max_text_bytes: int = MAX_TEXT_BYTES_DEFAULT
    inbound_queue_size: int = 100
    origin_label: str = ""
    relay_prefix: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        return cast(
            Self,
            GenericAdapterRuntimeConfig.from_transport_dict(
                data.get("adapter_id", "irc"),
                data,
                transport="irc",
                config_cls=cls,
            ).config,
        )

    def validate_credentials(self) -> None:
        """Validate effective deployment credentials without logging their values."""
        if self.sasl_mechanism == "PLAIN":
            if not self.sasl_username or not self.sasl_password:
                raise RuntimeError(
                    "IRC SASL PLAIN requires sasl_username and sasl_password"
                )
        elif not self.tls_client_cert:
            raise RuntimeError(
                "IRC SASL EXTERNAL requires a client certificate (tls_client_cert)"
            )
        if bool(self.tls_client_cert) != bool(self.tls_client_key):
            raise RuntimeError(
                "IRC TLS requires both tls_client_cert and tls_client_key"
            )
        if self.tls_client_cert:
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_cert_chain(
                    self.tls_client_cert, self.tls_client_key, password=""
                )
            except (OSError, ValueError):
                raise RuntimeError(
                    "IRC TLS client certificate and key could not be loaded"
                ) from None

    def validate(self) -> Self:
        # Types and shape only.  Credential presence is a deployment state,
        # not a config-shape fact: secrets are normally environment
        # overrides, so validation stays type- and shape-only and the
        # adapter refuses to start without the mechanism's credential
        # (exactly the Telegram bot_token pattern).
        if not isinstance(self.server, str) or not self.server.strip():
            raise ValueError("server must be a non-empty hostname")
        if self.server != self.server.strip():
            raise ValueError("server must have no surrounding whitespace")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("port must be an integer in 1..65535")
        if isinstance(self.nickname, bool) or not isinstance(self.nickname, str):
            raise ValueError("nickname must be a string")
        if NICK_PATTERN.fullmatch(self.nickname) is None:
            raise ValueError("nickname must be a valid IRC nickname")
        nicknames = self.fallback_nicknames
        if not isinstance(nicknames, tuple) or any(
            not isinstance(item, str) for item in nicknames
        ):
            raise ValueError("fallback_nicknames must be a tuple of strings")
        for nickname in nicknames:
            if NICK_PATTERN.fullmatch(nickname) is None:
                raise ValueError("fallback_nicknames entries must be IRC nicknames")
        if self.sasl_mechanism not in SASL_MECHANISMS:
            raise ValueError("sasl_mechanism must be 'PLAIN' or 'EXTERNAL'")
        if not isinstance(self.sasl_username, str):
            raise ValueError("sasl_username must be a string")
        if not isinstance(self.sasl_password, str):
            raise ValueError("sasl_password must be a string")
        if not isinstance(self.tls_client_cert, str):
            raise ValueError("tls_client_cert must be a string")
        if not isinstance(self.tls_client_key, str):
            raise ValueError("tls_client_key must be a string")
        addresses = self.channels
        if not isinstance(addresses, tuple) or not addresses:
            raise ValueError("channels must contain at least one IRC channel")
        for address in addresses:
            parse_address(address)
        seen_keys: dict[str, str] = {}
        for address in addresses:
            key = channel_key(address)
            if key in seen_keys:
                raise ValueError(
                    "channels contains the same channel twice: "
                    f"{seen_keys[key]} and {address} both fold to {key}"
                )
            seen_keys[key] = address
        for name in (
            "connect_timeout_seconds",
            "reconnect_delay_seconds",
            "reconnect_max_delay_seconds",
            "send_timeout_seconds",
            "send_pace_seconds",
            "echo_window_seconds",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be a positive finite number")
        if self.reconnect_max_delay_seconds < self.reconnect_delay_seconds:
            raise ValueError(
                "reconnect_max_delay_seconds must not be below reconnect_delay_seconds"
            )
        if (
            type(self.max_text_bytes) is not int
            or not 50 <= self.max_text_bytes <= TEXT_BYTES_LIMIT
        ):
            raise ValueError(
                f"max_text_bytes must be an integer in 50..{TEXT_BYTES_LIMIT}"
            )
        if type(self.inbound_queue_size) is not int or self.inbound_queue_size <= 0:
            raise ValueError("inbound_queue_size must be a positive integer")
        if isinstance(self.origin_label, bool) or not isinstance(
            self.origin_label, str
        ):
            raise ValueError(
                f"origin_label must be a string, got {type(self.origin_label).__name__}"
            )
        if isinstance(self.relay_prefix, bool) or (
            self.relay_prefix is not None and not isinstance(self.relay_prefix, str)
        ):
            raise ValueError("relay_prefix must be a string or unset")
        try:
            validate_relay_prefix(
                self.relay_prefix, truncatable=TRUNCATABLE_RELAY_LABELS
            )
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        return self

    def is_allowed(self, channel: str) -> bool:
        """Whether a wire channel target belongs to the configured list."""
        return channel_key(channel) in {
            channel_key(address) for address in self.channels
        }

    def startup_info(self) -> dict[str, Any]:
        """Facts this adapter already holds, for core's startup block.

        Pure read of configured state and local package metadata; the only
        lookup is the installed pydle distribution version, omitted when
        pydle is absent (fake-only environments). Facts that are not held are
        omitted rather than probed: startup info never gates or delays the
        session.
        """
        try:
            import importlib.metadata

            pydle_version = importlib.metadata.version("pydle")
        except importlib.metadata.PackageNotFoundError:  # pragma: no cover
            pydle_version = None
        rows: list[list[dict[str, Any]]] = [
            [
                {"name": "server", "value": f"{self.server}:{self.port}"},
                {"name": "nickname", "value": self.nickname},
            ],
            [
                {"name": "channels", "value": ", ".join(self.channels)},
            ],
        ]
        if pydle_version:
            rows[1].append(
                {"name": "pydle_version", "value": pydle_version, "label": "pydle"}
            )
        return {"rows": rows}
