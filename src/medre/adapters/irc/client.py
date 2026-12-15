"""The pydle-backed IRC connection.

This is the only module in the distribution that imports pydle. It
implements the frozen :class:`~medre.adapters.irc.protocols.IrcConnection`
seam: the session drives one :class:`IrcClient` per connection lifetime
without knowing pydle exists. Behaviour follows the measured pydle 1.2.0
facts (K report): constructor kwargs are whitelisted here because pydle logs
and ignores unknown ones, TLS verification is passed explicitly because
pydle defaults it off, the SASL deadline is adapter-owned because pydle's
timer never fires, the 904 failure path is short-circuited because stock
pydle ping-pongs aborts with the server, pydle's own reconnect is disabled
because the session owns replacement, and the read loop plus per-message
handlers are tracked so :meth:`close` leaves no task behind, and close()
absorbs every way a server can tear the connection down while it is
closing. Cleanup completion remains distinct from closing admission.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import logging
import socket
import ssl
from collections.abc import Awaitable, Callable, Coroutine
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import uuid4

import pydle
from medre.core.contracts import AdapterPermanentError, AdapterSendError
from pydle import protocol as pydle_protocol
from pydle.connection import Connection
from pydle.features import rfc1459
from pydle.features.ircv3 import cap as _cap
from pydle.features.ircv3.sasl import EMPTY_MESSAGE, RESPONSE_LIMIT

from .config import IrcConfig, channel_key, parse_address
from .protocols import InboundLine, OutboundLine, SendCancelled

__all__ = ["IrcClient"]

logger = logging.getLogger(__name__)

#: One wire line is 512 bytes including CRLF (RFC 1459).
IRC_LINE_BYTES = 512

#: Client-only echo-correlation tag (IRCv3 message-tags: client-only tags
#: must start with ``+``). Secondary aid only; servers may strip it.
CLIENT_ONLY_TAG = "+medre"

_SASL_WORDING = "IRC SASL authentication failed; check sasl_username and sasl_password"
_NO_SASL_WORDING = (
    "IRC server does not offer SASL; refusing to connect without authentication"
)
_TLS_WORDING = (
    "IRC TLS certificate verification failed; check the server certificate or CA bundle"
)
_NICK_WORDING = "IRC nickname in use and no fallback nickname was accepted"

#: Case mappings the adapter accepts from a server's ISUPPORT 005 line.
#: Channel identity folds with RFC1459 rules regardless (see channel_key).
_SUPPORTED_CASEMAPPINGS = frozenset({"rfc1459", "ascii"})

# Teardown graces. The session bounds close() from outside; these bound how
# long close() itself waits for pydle's read loop and queued handlers before
# cancelling them so no task is ever left behind.
_READ_LOOP_GRACE_SECONDS = 2.0
_HANDLER_GRACE_SECONDS = 2.0
# A stop must never be extendable by a stalled drain or a peer that never
# completes the TCP/TLS close (N-2): pydle's SEND_TIMEOUT is 30 s, far
# beyond the session's five-second stop budget, so the QUIT attempt and
# the final wait_closed each get their own bounded grace.
_QUIT_GRACE_SECONDS = 1.0
_SOCKET_CLOSE_GRACE_SECONDS = 2.0


def _split_source(source: str) -> tuple[str | None, str | None, str | None]:
    """Split an IRC source like ``nick!user@host`` into its parts."""
    if not source:
        return None, None, None
    nick, _, userhost = source.partition("!")
    user, _, host = userhost.partition("@")
    if not userhost:
        return nick or None, None, None
    return nick or None, user or None, host or None


def _parse_time_tag(value: object) -> datetime | None:
    """Parse an IRCv3 ``time`` tag (ISO 8601 with offset; ``Z`` allowed).

    Only timezone-aware values are timestamps. A missing, unparsable or
    naive tag yields ``None`` so the session falls back to its clock —
    a line is never lost because of a bad tag (the adapter counts the
    fact as ``invalid_time_tag``).
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _tag_str(value: object) -> str | None:
    """Coerce a decoded tag value to a string; valueless tags become None."""
    if isinstance(value, str) and value.strip():
        return value
    return None


@dataclass
class _PendingEcho:
    """One in-flight write waiting for its server echo."""

    channel_key: str
    text: str
    future: asyncio.Future[str | None]
    token: str
    written: bool = False
    write_started: bool = False
    #: A server echo matched this write (the token came back), even when
    #: the echo carried no msgid; distinct from the socket-loss resolution.
    echoed: bool = False


_ACTIVE_WRITE: ContextVar[_PendingEcho | None] = ContextVar(
    "irc_active_write", default=None
)


class _SafeSdkLogger(logging.LoggerAdapter):
    """Render SDK diagnostics through the owning connection, without tracebacks."""

    def __init__(self, base: logging.Logger, sanitize: Callable[[str], str]) -> None:
        super().__init__(base, {})
        self._sanitize = sanitize

    def log(self, level, msg, *args, **kwargs):
        if self.isEnabledFor(level):
            message = str(msg) % args if args else str(msg)
            if kwargs.pop("exc_info", None):
                message += " (SDK exception details omitted)"
            kwargs.pop("stack_info", None)
            self.logger.log(level, self._sanitize(message), **kwargs)


class _MedreConnection(Connection):
    """pydle connection with an injectable TLS context factory (tests only)."""

    def __init__(
        self,
        *args: object,
        context_factory: Callable[[], ssl.SSLContext] | None = None,
        **kwargs: object,
    ) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._context_factory = context_factory
        self.retired_writer: asyncio.StreamWriter | None = None

    async def disconnect(self):
        if self.writer is not None:
            self.retired_writer = self.writer
        await super().disconnect()

    async def send(self, data):
        """Record the application handoff before the cancellable drain."""
        pending = _ACTIVE_WRITE.get()
        command = data.partition(b" ")[2] if data.startswith(b"@") else data
        if pending is None or not command.startswith(b"PRIVMSG "):
            await super().send(data)
            return
        # The pinned SDK writes synchronously and then awaits StreamWriter.drain.
        # Preserve that boundary instead of treating drain failure as no write.
        writer = self.writer
        if writer is None:
            raise ConnectionError("IRC transport writer unavailable")
        # Once the native write is invoked, even a synchronous exception
        # cannot establish that no bytes reached the socket.
        pending.write_started = True
        writer.write(data)
        pending.written = True
        await writer.drain()

    def create_tls_context(self) -> ssl.SSLContext:
        if self._context_factory is not None:
            # Test seam: the factory decides trust; the configured client
            # certificate chain (SASL EXTERNAL) is loaded on top so the
            # seam cannot silently drop it.
            context = self._context_factory()
            if self.tls_certificate_file:
                context.load_cert_chain(
                    self.tls_certificate_file,
                    self.tls_certificate_keyfile,
                    password=self.tls_certificate_password,
                )
            return context
        return super().create_tls_context()


class _MedreClient(pydle.Client):
    """pydle client subclass carrying every adapter-side guard.

    One instance per connection lifetime. All adapter state lives on the
    owning :class:`IrcClient` (``self._medre``) because pydle wipes its
    own attributes on every disconnect.
    """

    # The session owns reconnection with bounded backoff (K R4: pydle's own
    # reconnect is blind, capped at three flat attempts, then gives up).
    RECONNECT_ON_ERROR = False

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        # Fields below must survive pydle's _reset_attributes(); set them
        # here, never in _reset_attributes().
        self._medre: IrcClient | None = None
        self._raw_tasks: set[asyncio.Task] = set()
        self._read_task: asyncio.Task | None = None

    @property
    def logger(self):
        return self._safe_logger

    @logger.setter
    def logger(self, value):
        # pydle replaces its logger on registration. Wrap each assignment,
        # without mutating shared loggers or retaining secrets globally.
        self._safe_logger = _SafeSdkLogger(value, self._sanitize_log)

    def _sanitize_log(self, text: str) -> str:
        owner = getattr(self, "_medre", None)
        return owner._sanitize(text) if owner is not None else text

    # -- TLS seam ----------------------------------------------------------

    async def _connect(
        self,
        hostname,
        port,
        reconnect=False,
        password=None,
        encoding=pydle_protocol.DEFAULT_ENCODING,
        channels=None,
        tls=False,
        tls_verify=False,
        source_address=None,
    ):
        """Connect through :class:`_MedreConnection` (TLS context injection)."""
        self.password = password
        if not reconnect:
            self._autojoin_channels = channels or []
            assert self._medre is not None
            self.connection = _MedreConnection(
                hostname,
                port,
                source_address=source_address,
                tls=tls,
                tls_verify=tls_verify,
                tls_certificate_file=self.tls_client_cert,
                tls_certificate_keyfile=self.tls_client_cert_key,
                tls_certificate_password=self.tls_client_cert_password,
                context_factory=self._medre._tls_context_factory,
            )
            self.encoding = encoding
        await self.connection.connect()

    # -- read loop and handler tracking (K B.2/B.12) -----------------------

    _REDACTED = "[redacted]"

    @staticmethod
    def _redact_outgoing(line: str) -> str:
        """Mask base64 SASL payloads before a line reaches the DEBUG log.

        pydle logs every outgoing wire line verbatim (``client.py`` _send,
        ``logger.debug(">> %s", ...)``); the SASL exchange carries the
        operator's credential base64-encoded, which is trivially decodable.
        The wire bytes are never touched — only the log rendering is.
        """
        parts = line.split(" ")
        if parts and len(parts) > 1 and parts[0] in ("AUTHENTICATE", "PASS"):
            if parts[0] == "PASS" or parts[1] not in ("PLAIN", "EXTERNAL", "+", "*"):
                parts[1] = _MedreClient._REDACTED
            return " ".join(parts)
        return line

    async def _send(self, input):
        """pydle's _send with the credential redaction above."""
        if not isinstance(input, (bytes, str)):
            input = str(input)
        if isinstance(input, str):
            input = input.encode(self.encoding)
        self.logger.debug(
            ">> %s",
            self._redact_outgoing(input.decode(self.encoding, errors="replace")),
        )
        if (
            _ACTIVE_WRITE.get() is not None
            and self._medre is not None
            and not self._medre.ready
        ):
            raise AdapterSendError("IRC connection is not available for sending")
        try:
            await self.connection.send(input)
        except asyncio.TimeoutError:
            self.logger.error(
                "send() timed out - connection appears dead, disconnecting"
            )
            await self.disconnect(expected=False)
            raise

    async def handle_forever(self):
        """Record the read-loop task so close() can await its exit."""
        self._read_task = asyncio.current_task()
        try:
            await super().handle_forever()
        except Exception as exc:
            logger.debug("IRC read loop ended with %s", type(exc).__name__)
        finally:
            if self._medre is not None:
                self._medre._on_socket_gone()

    async def on_raw(self, message):
        """Track the per-message task, decode MEDRE facts, then dispatch.

        Dispatch always runs, including after the socket is gone: pydle's
        per-message tasks are created from the reader's parse buffer and a
        disconnect can complete synchronously (Connection.disconnect only
        closes the writer) before a queued task ever starts. Dropping a
        line here would lose the server's own closing story — the ERROR
        reason WARNING and pydle's expected-disconnect bookkeeping on the
        echoed QUIT — which is exactly the oper-KILL record operators need.
        Lines handled after closure are recorded only: every handler that
        could start a lifecycle action calls pydle's disconnect(), which
        no-ops once ``connected`` is False, and the ingress decode below
        fences itself on the closed state, so nothing is resurrected.
        """
        task = asyncio.current_task()
        assert task is not None and self._medre is not None
        self._raw_tasks.add(task)
        try:
            try:
                await self._medre._record_own_join_from_raw(message)
                await self._medre._on_raw_message(message)
            except Exception as exc:
                logger.warning(
                    "Failed to process inbound IRC line: %s", type(exc).__name__
                )
            await super().on_raw(message)
        finally:
            self._raw_tasks.discard(task)

    # -- capability negotiation (K B.4/B.5) --------------------------------

    async def on_raw_cap_ls(self, params):
        """Accumulate one 302 capability listing before evaluating it.

        pydle evaluates each ``CAP * LS`` line on its own: a fragment whose
        capabilities are all unsupported marks them False and, finding
        nothing to request, ends negotiation immediately — before the
        remaining fragments arrive. On servers whose capability list spans
        several lines (ergo and large networks reply that way to
        ``CAP LS 302``) registration then proceeds with no ``sasl`` and no
        ``echo-message`` at all. IRCv3 multi-value listings mark every
        continuation line with the ``*`` parameter; the terminating line
        carries no ``*``. The adapter accumulates the fragments and
        evaluates the union once, at the terminator — exactly one CAP REQ
        for everything supported, or one CAP END, never an early one. A
        single-line listing (no ``*`` anywhere) evaluates directly.
        """
        assert self._medre is not None
        pending = self._medre._cap_ls_pending
        if params and params[0] == "*":
            pending.append(params[1] if len(params) > 1 else "")
            return
        if pending:
            pending.append(params[0] if params else "")
            union = " ".join(pending)
            pending.clear()
            params = [union]
        names = {
            item.split("=", 1)[0].lstrip("-~=")
            for item in (params[0] if params else "").split()
        }
        if (
            self._medre._sasl_configured
            and not self._medre._sasl_authenticated
            and "sasl" not in names
        ):
            await self._medre._fail_open(
                AdapterPermanentError(_NO_SASL_WORDING), log=_NO_SASL_WORDING
            )
            return
        await super().on_raw_cap_ls(params)

    async def on_raw_cap_nak(self, params):
        """Re-request SASL alone when a combined CAP REQ is refused.

        A server that refuses any capability of a combined ``CAP REQ``
        NAKs the entire requested list (IRCv3 capability negotiation), so
        a NAK carrying ``sasl`` cannot prove the server refused SASL
        itself. The adapter settles the optional refusals through pydle,
        then requests SASL alone; only a refusal of that single request
        is the permanent no-SASL case. Optional capability refusals never
        stop startup.
        """
        assert self._medre is not None
        items = (params[0] if params else "").split()
        names = {item.lstrip("-~=").split("=", 1)[0] for item in items}
        if "sasl" in names and not self._medre._sasl_authenticated:
            if self._medre._sasl_retry_requested:
                await self._medre._fail_open(
                    AdapterPermanentError(_NO_SASL_WORDING), log=_NO_SASL_WORDING
                )
                return
            self._medre._sasl_retry_requested = True
            others = [
                item for item in items if item.lstrip("-~=").split("=", 1)[0] != "sasl"
            ]
            if others:
                await super().on_raw_cap_nak([" ".join(others)])
            await self.rawmsg("CAP", "REQ", "sasl")
            return
        await super().on_raw_cap_nak(params)

    async def on_capability_server_time_available(self, value):
        """pydle 1.2.0 never requests server-time on its own (K B.5)."""
        return True

    async def on_capability_sasl_enabled(self):
        """Validate the mechanism against the server list before pydle does.

        pydle returns a lowercase ``cap.failed`` constant that does not
        exist, raising inside the ACK dispatch and stalling registration
        forever (K R7). The adapter fails the open with a permanent error
        (never falling back to unauthenticated) and un-asks the capability
        with the real ``FAILED`` constant instead.
        """
        assert self._medre is not None
        mechanism = self.sasl_mechanism or "PLAIN"
        if self._sasl_mechanisms and mechanism not in self._sasl_mechanisms:
            await self._medre._on_sasl_mechanism_mismatch(mechanism)
            return _cap.FAILED
        return await super().on_capability_sasl_enabled()

    async def _sasl_start(self, mechanism):
        """Send AUTHENTICATE without pydle's timer.

        pydle schedules ``partial(self._sasl_abort, timeout=True)`` — a
        partial of a coroutine function — with ``call_later``; it never
        aborts anything, and under asyncio debug mode scheduling itself
        raises and aborts the CAP ACK loop (K B.4). The adapter owns the
        deadline instead.
        """
        await self.rawmsg("AUTHENTICATE", mechanism)

    async def on_raw_authenticate(self, message):
        """Accumulate the challenge without rescheduling pydle's timer."""
        response = " ".join(message.params)
        if response != EMPTY_MESSAGE:
            self._sasl_challenge += base64.b64decode(response)
        if len(response) % RESPONSE_LIMIT > 0:
            await self._sasl_respond()
        # A chunked challenge continues; the adapter-owned SASL deadline
        # covers a stalled exchange (pydle's own timer is broken, K B.4).

    async def on_raw_903(self, message):
        assert self._medre is not None
        if not self._medre._sasl_failure_seen:
            self._medre._sasl_authenticated = True
        await super().on_raw_903(message)

    async def on_raw_906(self, message):
        assert self._medre is not None
        await self._medre._on_sasl_failure()

    async def on_raw_907(self, message):
        assert self._medre is not None
        await self._medre._on_sasl_failure()

    async def on_raw_904(self, message):
        """Short-circuit the 904 retry loop (K R1)."""
        assert self._medre is not None
        await self._medre._on_sasl_failure()

    async def on_raw_905(self, message):
        """Same failure family as 904; same short-circuit."""
        assert self._medre is not None
        await self._medre._on_sasl_failure()

    # -- state-tracking overrides -----------------------------------------

    async def _create_user(self, nickname):
        """Skip WHOXSupport's WHOIS-per-unknown-user (K R2)."""
        rfc1459.RFC1459Support._create_user(self, nickname)

    async def _rename_user(self, user, new):
        """Skip AccountSupport's WHOIS-per-rename (second amplification site)."""
        await rfc1459.RFC1459Support._rename_user(self, user, new)

    async def on_raw_005(self, message):
        """Check the advertised case mapping before trusting channel identity.

        The adapter folds channel identity with RFC1459 rules everywhere
        (:func:`channel_key`), which is the conservative choice: RFC1459
        folding merges at least as much as an ASCII server does, so no two
        distinct server-side channels ever alias into one adapter-side
        channel. A server advertising ``rfc1459`` or ``ascii``
        (case-insensitively) is accepted; any other advertised mapping is
        refused permanently with the value and the two supported mappings
        named. A server that advertises no CASEMAPPING is accepted with
        pydle's RFC1459 default. The remaining ISUPPORT items on the line
        keep pydle's processing: this check never short-circuits it.
        """
        assert self._medre is not None
        # ISUPPORT items live in params[1:-1]; the final parameter is the
        # trailing "are supported by this server" note, which pydle skips
        # the same way (pydle.features.isupport.on_raw_005). Iterating the
        # identical slice keeps this acceptance decision and pydle's
        # ISUPPORT bookkeeping in exact parity.
        for item in message.params[1:-1]:
            name, _, value = item.partition("=")
            if (
                name.upper() == "CASEMAPPING"
                and value.lower() not in _SUPPORTED_CASEMAPPINGS
            ):
                # The refusal text travels to startup_reason(); the same
                # server-side echo that could carry a credential into the
                # log must not carry it into the operator-facing reason.
                value = self._medre._sanitize(value)
                wording = (
                    f"IRC network advertises unsupported CASEMAPPING={value}; "
                    "this adapter supports RFC1459 or ASCII case mapping"
                )
                await self._medre._fail_open(
                    AdapterPermanentError(wording), log=wording
                )
                return
        await super().on_raw_005(message)

    async def on_raw_433(self, message):
        """Surface nickname exhaustion instead of pydle's underscore cycle.

        pydle falls back to ``<nick>_<underscores>`` forever, which can
        never surface an error; the adapter reports permanent failure once
        the configured nicknames are exhausted.
        """
        assert self._medre is not None
        if not self.registered and not self._attempt_nicknames:
            self._medre._on_nick_exhausted()
            return
        await super().on_raw_433(message)

    async def on_connect(self):
        """Registration banner done: check SASL, then join the channels."""
        await super().on_connect()
        assert self._medre is not None
        await self._medre._on_registration_complete()

    async def on_join(self, channel, user):
        await super().on_join(channel, user)
        assert self._medre is not None
        if channel_key(user) == channel_key(self.nickname):
            self._medre._on_own_join(channel)

    async def on_kick(self, channel, target, by, reason=None):
        await super().on_kick(channel, target, by, reason)
        assert self._medre is not None
        if channel_key(target) == channel_key(self.nickname):
            self._medre._on_own_kick(channel, by, reason)

    async def on_part(self, channel, user, message=None):
        await super().on_part(channel, user, message)
        if channel_key(user) == channel_key(self.nickname):
            assert self._medre is not None
            self._medre._joined.discard(channel_key(channel))

    async def on_raw_471(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_473(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_474(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_475(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_403(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_405(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_error(self, message):
        """The server is closing the connection with an ERROR command.

        pydle's own path logs "Encountered error on socket." at ERROR with
        the exception attached; the adapter owns the server's reason
        instead: one WARNING carrying the text, then the same disconnect
        pydle would run. What happens next (bounded reconnect or stop) is
        the session's record, never "giving up".
        """
        params = getattr(message, "params", None) or ()
        reason = " ".join(str(part) for part in params) or "unknown reason"
        assert self._medre is not None
        logger.warning(
            "IRC server is closing the connection: %s", self._medre._sanitize(reason)
        )
        await self.disconnect(expected=False)

    async def on_raw_221(self, message):
        """RPL_UMODEIS: ergo replies to pydle's own MODE query at
        registration; without this handler pydle logs the numeric at
        WARNING on every single registration."""

    async def on_disconnect(self, expected):
        """Track the loss; suppress pydle's unexpected-disconnect story.

        pydle's base logs "Unexpected disconnect. Giving up." at ERROR for
        every unexpected loss — false here, because the session owns
        replacement and logs its own bounded-reconnect record. No pydle
        feature mixin overrides on_disconnect, and with reconnection
        disabled the base's unexpected branch does nothing but log, so
        skipping it for unexpected losses loses no behaviour. Expected
        closes still run the base.
        """
        assert self._medre is not None
        self._medre._on_socket_gone()
        if expected:
            await super().on_disconnect(expected)


class IrcClient:
    """One pydle client per connection lifetime, behind the frozen seam.

    Constructor arguments are mapped explicitly from :class:`IrcConfig`
    onto the exact pydle 1.2.0 constructor kwargs (K B.1: pydle only logs
    unknown keyword arguments, so a typo would silently disable SASL or
    TLS). ``tls_context_factory`` and ``read_timeout_seconds`` are test-only
    seams; production code passes neither.
    """

    def __init__(
        self,
        config: IrcConfig,
        receive: Callable[[InboundLine], Awaitable[None] | None],
        *,
        tls_context_factory: Callable[[], ssl.SSLContext] | None = None,
        read_timeout_seconds: float | None = None,
    ) -> None:
        """Bind one lifetime; ``receive`` may be sync or async."""
        self._config = config
        self._receive = receive
        self._tls_context_factory = tls_context_factory
        self._allowed_keys = {channel_key(channel) for channel in config.channels}

        # Constructor kwargs, whitelisted against pydle 1.2.0 (K B.1).
        kwargs: dict[str, object] = {
            "nickname": config.nickname,
            "fallback_nicknames": list(config.fallback_nicknames),
        }
        if config.sasl_mechanism == "EXTERNAL":
            kwargs["sasl_mechanism"] = "EXTERNAL"
        elif (
            config.sasl_mechanism == "PLAIN"
            and config.sasl_username
            and config.sasl_password
        ):
            kwargs["sasl_mechanism"] = "PLAIN"
            kwargs["sasl_username"] = config.sasl_username
            kwargs["sasl_password"] = config.sasl_password
        if config.tls_client_cert:
            kwargs["tls_client_cert"] = config.tls_client_cert
            kwargs["tls_client_cert_key"] = config.tls_client_key
        self._sasl_configured = "sasl_mechanism" in kwargs

        self._client = _MedreClient(**kwargs)
        self._client._medre = self
        if read_timeout_seconds is not None:
            self._client.READ_TIMEOUT = read_timeout_seconds

        # Adapter-owned state; deliberately not in pydle's reset path.
        self._closed = False
        self._close_task: asyncio.Task[None] | None = None
        self._quit_attempted = False
        self._retiring_writer: asyncio.StreamWriter | None = None
        self._closed_event = asyncio.Event()
        self._failure: AdapterSendError | None = None
        self._open_future: asyncio.Future | None = None
        self._open_task: asyncio.Task | None = None
        self._open_succeeded = False
        self._sasl_failure_seen = False
        self._sasl_authenticated = False
        # A combined CAP REQ was NAKed and SASL alone has been re-requested
        # (see on_raw_cap_nak); a second NAK then names SASL by itself.
        self._sasl_retry_requested = False
        self._send_lock = asyncio.Lock()
        self._pending_echoes: list[_PendingEcho] = []
        self._joined: set[str] = set()
        self._refused: set[str] = set()
        # One bounded-rate retry task per refused configured channel (M-3).
        self._join_retry_tasks: dict[str, asyncio.Task] = {}
        self._last_send_at: float | None = None
        self._background: set[asyncio.Task] = set()
        # Fragments of an in-flight 302 CAP LS listing (see on_raw_cap_ls).
        self._cap_ls_pending: list[str] = []

    def _sanitize(self, text: str) -> str:
        password = self._config.sasl_password
        username = self._config.sasl_username
        if not password:
            return text.replace("\r", " ").replace("\n", " ").replace("\x00", "")
        values = {password, repr(password)[1:-1]}
        for material in (
            password,
            f"\x00{username}\x00{password}",
            f"{username}\x00{username}\x00{password}",
        ):
            values.add(base64.b64encode(material.encode("utf-8")).decode("ascii"))
        for value in sorted(values, key=len, reverse=True):
            if value:
                text = text.replace(value, "[redacted]")
        return text.replace("\r", " ").replace("\n", " ").replace("\x00", "")

    def _spawn(self, coroutine: Coroutine[Any, Any, None]) -> asyncio.Task:
        """Track a background task so close() can leave no task behind."""
        task = asyncio.get_running_loop().create_task(coroutine)
        self._background.add(task)

        def settled(done: asyncio.Task) -> None:
            self._background.discard(done)
            if not done.cancelled():
                exc = done.exception()
                if exc is not None:
                    logger.warning("IRC background task failed: %s", type(exc).__name__)

        task.add_done_callback(settled)
        return task

    # -- seam surface ------------------------------------------------------

    @property
    def ready(self) -> bool:
        """Authenticated registration with at least one joined channel."""
        return bool(
            not self._closed
            and not self._closed_event.is_set()
            and self._failure is None
            and self._open_succeeded
            and self._client.connected
            and self._client.registered
            and self._joined & self._allowed_keys
        )

    @property
    def healthy(self) -> bool:
        """Registered, joined to every allowed channel, and still connected."""
        return self.ready and self._joined >= self._allowed_keys

    @property
    def failed(self) -> bool:
        """A permanent, non-retryable failure was observed (never resets)."""
        return isinstance(self._failure, AdapterPermanentError)

    async def open(self) -> None:
        """Connect, negotiate, authenticate and join — or raise.

        Bounded by ``connect_timeout_seconds``: the SDK connect (TCP and
        TLS handshake included) and the registration both run inside that
        deadline, so a silent SASL exchange cannot hold the connection
        beyond it (pydle's own SASL timer never fires, K B.4 — the adapter
        never schedules it). Raises :class:`AdapterPermanentError` when a
        retry cannot help and :class:`AdapterSendError` for ordinary
        transport failure. :meth:`close` cancels an in-flight connect so a
        handshake-stalled open is released inside the caller's budget.
        """
        if self._closed:
            raise AdapterSendError("IRC connection was closed before it was opened")
        if self._open_future is not None:
            raise AdapterSendError("IRC connection open was already attempted")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._config.connect_timeout_seconds
        self._open_future = loop.create_future()
        connect_task = loop.create_task(
            self._client.connect(
                self._config.server,
                self._config.port,
                tls=True,
                tls_verify=True,
                channels=(),
                encoding=pydle_protocol.DEFAULT_ENCODING,
            )
        )
        self._open_task = connect_task
        try:
            try:
                # Shielded so close() can cancel the connect alone; the
                # timeout below cancels the shield wrapper only, and the
                # connect is cancelled explicitly right after.
                await asyncio.wait_for(
                    asyncio.shield(connect_task), self._remaining(deadline)
                )
            except asyncio.TimeoutError:
                connect_task.cancel()
                try:
                    await connect_task
                except BaseException:
                    pass
                raise
            await asyncio.wait_for(self._open_future, self._remaining(deadline))
        except asyncio.TimeoutError:
            await self._abort_open(
                "IRC connection did not finish registering in time", transient=True
            )
            raise AdapterSendError(
                "IRC connection timed out before registration completed"
            ) from None
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if (
                self._closed
                and connect_task.cancelled()
                and current is not None
                and not current.cancelling()
            ):
                # close() released the in-flight handshake; surface the
                # typed outcome to the caller, never a bare cancellation.
                raise AdapterSendError("IRC connection open was cancelled") from None
            await self.close()
            raise
        except ssl.SSLCertVerificationError:
            await self._abort_open(_TLS_WORDING, transient=False)
            raise AdapterPermanentError(_TLS_WORDING) from None
        except ssl.SSLError as exc:
            detail = f"IRC TLS handshake failed: {type(exc).__name__}"
            await self._abort_open(detail, transient=True)
            raise AdapterSendError(detail) from None
        except (ConnectionRefusedError, socket.gaierror, TimeoutError, OSError) as exc:
            detail = f"IRC connection failed: {type(exc).__name__}"
            await self._abort_open(detail, transient=True)
            raise AdapterSendError(detail) from None
        except AdapterSendError:
            if self.failed:
                # The typed refusal is already recorded; the session must
                # read it inside its own startup deadline, so the error
                # travels while cleanup continues in a tracked background
                # task (the connection stays owned until close() finishes).
                self._spawn(self.close())
                raise
            await self.close()
            raise
        finally:
            if not self._open_future.done():
                self._open_future.cancel()
            elif not self._open_future.cancelled():
                self._open_future.exception()

    async def wait_closed(self) -> None:
        """Resolve exactly once, when the socket is gone."""
        await self._closed_event.wait()

    async def close(self) -> None:
        """Fence new work and await the one owned native cleanup task."""
        self._closed = True
        if self._close_task is None or (
            self._close_task.done()
            and (
                self._close_task.cancelled() or self._close_task.exception() is not None
            )
        ):
            self._close_task = asyncio.create_task(
                self._close(), name="irc-client-close"
            )
        await asyncio.shield(self._close_task)

    async def _close(self) -> None:
        connect_task = self._open_task
        if connect_task is not None and not connect_task.done():
            connect_task.cancel()
            await asyncio.gather(connect_task, return_exceptions=True)
        client = self._client
        if self._retiring_writer is None and client.connection is not None:
            self._retiring_writer = client.connection.writer or getattr(
                client.connection, "retired_writer", None
            )
        try:
            if client.connected and client.registered and not self._quit_attempted:
                self._quit_attempted = True
                try:
                    await asyncio.wait_for(client.quit(), _QUIT_GRACE_SECONDS)
                except asyncio.TimeoutError:
                    logger.debug(
                        "IRC QUIT drain did not finish within %.1f s; "
                        "continuing the close without it",
                        _QUIT_GRACE_SECONDS,
                    )
                except (AttributeError, TimeoutError, OSError) as exc:
                    logger.debug(
                        "IRC QUIT during close hit a dead socket: %s",
                        type(exc).__name__,
                    )
            if client.connection is not None:
                await self._disconnect_quietly(client)
            await self._cancel_background()
            self._join_retry_tasks.clear()
            await self._await_read_loop()
            await self._drain_raw_tasks()
            writer = self._retiring_writer
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(
                        writer.wait_closed(), _SOCKET_CLOSE_GRACE_SECONDS
                    )
                except asyncio.TimeoutError:
                    # A peer that never completes the close cannot hold the
                    # session past its budget: record the abandonment and
                    # move on (N-2).
                    logger.debug(
                        "IRC socket close did not finish within %.1f s; " "abandoned",
                        _SOCKET_CLOSE_GRACE_SECONDS,
                    )
                except OSError as exc:
                    if not writer.is_closing():
                        raise
                    logger.debug(
                        "IRC socket ended during close with %s", type(exc).__name__
                    )
                self._retiring_writer = None
        finally:
            self._on_socket_gone()

    async def send(self, line: OutboundLine) -> str | None:
        """Write one line; only a correlated echo can confirm its identity."""
        try:
            target = parse_address(line.target)
        except ValueError:
            raise AdapterPermanentError(
                "IRC destination must be a configured channel"
            ) from None
        if target not in self._config.channels:
            raise AdapterPermanentError("IRC destination must be a configured channel")
        text = line.text
        # U+0001 opens CTCP framing: a body starting with it would reach
        # receiving clients as an ACTION/VERSION request, not channel text.
        if any(character in text for character in ("\r", "\n", "\x00", "\x01")):
            raise AdapterPermanentError(
                "IRC wire line must not contain control characters"
            )
        if not text or not text.strip():
            raise AdapterPermanentError("IRC message text must not be empty")
        wire = f"PRIVMSG {target} :{text}".encode("utf-8")
        if len(wire) + 2 > IRC_LINE_BYTES:
            raise AdapterPermanentError(
                "IRC line exceeds the 512-byte wire budget; refusing to split"
            )
        if not self.ready:
            raise AdapterSendError("IRC connection is not available for sending")
        key = channel_key(target)
        if key not in self._joined:
            # Per-destination membership gate (M-3): a still-joined channel
            # keeps delivering while another configured channel is unjoined
            # (degraded, never blocked); an unjoined destination is refused
            # transiently until its join retry succeeds.
            raise AdapterSendError(
                f"IRC channel {target} is not joined; "
                "delivery refused until the join retry succeeds"
            )
        loop = asyncio.get_running_loop()
        pending: _PendingEcho | None = None
        echo_expected = False
        try:
            async with asyncio.timeout(self._config.send_timeout_seconds):
                async with self._send_lock:
                    await self._respect_pace()
                    if not self.ready or channel_key(target) not in self._joined:
                        raise AdapterSendError(
                            "IRC connection is not available for sending"
                        )
                    token = uuid4().hex
                    tags = None
                    if (
                        self._client._capabilities.get("message-tags") is True
                        and len(wire) + len(f"@{CLIENT_ONLY_TAG}={token} ") + 2
                        <= IRC_LINE_BYTES
                    ):
                        tags = {CLIENT_ONLY_TAG: token}
                    pending = _PendingEcho(
                        channel_key(target),
                        text,
                        loop.create_future(),
                        token if tags else "",
                    )
                    echo_expected = bool(
                        tags and self._client._capabilities.get("echo-message") is True
                    )
                    if echo_expected:
                        self._pending_echoes.append(pending)
                    owner = _ACTIVE_WRITE.set(pending)
                    try:
                        if tags:
                            await self._client.rawmsg(
                                "PRIVMSG", target, text, tags=tags
                            )
                        else:
                            await self._client.rawmsg("PRIVMSG", target, text)
                    finally:
                        _ACTIVE_WRITE.reset(owner)
                        if pending.written:
                            self._last_send_at = loop.time()
            assert pending is not None
            if not pending.written:
                raise AdapterSendError("IRC SDK returned without a transport write")
            if not echo_expected:
                return None
            try:
                await asyncio.wait_for(
                    asyncio.shield(pending.future), self._config.echo_window_seconds
                )
            except TimeoutError:
                pass
            msgid: str | None = None
            if pending.future.done() and not pending.future.cancelled():
                msgid = pending.future.result()
            if msgid is not None:
                return msgid
            if pending.echoed:
                # A matched echo without a msgid arrived: the transport
                # handoff stands even if the socket then dropped. Local
                # evidence, never a retryable failure.
                return None
            if self._closed_event.is_set():
                # The line may already have been processed. IRC has no
                # native idempotency key: fence fresh replay and leave the
                # operator to reconcile the unknown outcome.
                raise AdapterSendError(
                    "IRC post-write outcome is unknown; inspect before replay",
                    transient=False,
                ) from None
            # Socket alive, echo window elapsed (or an echo without a
            # msgid): the transport proves the handoff, the server never
            # confirmed it. local_transport evidence, never a failed send.
            return None
        except asyncio.CancelledError:
            if pending is not None and pending.written:
                raise SendCancelled(self._echo_result(pending)) from None
            raise
        except (AttributeError, TimeoutError, OSError):
            if pending is not None and pending.write_started:
                # A failed drain does not prove the server missed the line.
                # Preserve an already matched echo, even without a msgid.
                msgid = self._echo_result(pending)
                echoed = pending.echoed
                self._on_socket_gone()
                if msgid is not None or echoed:
                    return msgid
                raise AdapterSendError(
                    "IRC post-write outcome is unknown; inspect before replay",
                    transient=False,
                ) from None
            raise AdapterSendError("IRC connection closed during send") from None
        except Exception:
            if pending is not None and pending.write_started:
                msgid = self._echo_result(pending)
                echoed = pending.echoed
                self._on_socket_gone()
                if msgid is not None or echoed:
                    return msgid
                raise AdapterSendError(
                    "IRC post-write outcome is unknown; inspect before replay",
                    transient=False,
                ) from None
            raise
        finally:
            if pending is not None:
                if pending in self._pending_echoes:
                    self._pending_echoes.remove(pending)
                if not pending.future.done():
                    pending.future.cancel()

    @staticmethod
    def _echo_result(pending: _PendingEcho) -> str | None:
        if pending.future.done() and not pending.future.cancelled():
            return pending.future.result()
        return None

    # -- inbound decoding --------------------------------------------------

    async def _on_raw_message(self, message: object) -> None:
        """Decode one raw server message into an :class:`InboundLine` fact.

        Only channel PRIVMSG facts in the allowed list reach ``receive``;
        own lines are marked ``own=True`` (case-mapped nickname comparison,
        which follows nick changes) and CTCP payloads are marked
        ``action=True``. Tags are decoded here because pydle's convenience
        handlers carry none (K B.6).
        """
        command = getattr(message, "command", None)
        params = getattr(message, "params", None) or ()
        if self._closed or self._closed_event.is_set() or self._failure is not None:
            return
        if command != "PRIVMSG" or len(params) < 2:
            return
        target, text = params[0], params[1]
        key = channel_key(target)
        if key not in self._allowed_keys or key not in self._joined:
            return
        nick, user, host = _split_source(getattr(message, "source", "") or "")
        own = bool(
            nick is not None
            and self._client.nickname
            and channel_key(nick) == channel_key(self._client.nickname)
        )
        tags = dict(getattr(message, "tags", None) or {})
        msgid = _tag_str(tags.get("msgid"))
        account = _tag_str(tags.get("account"))
        raw_time = tags.get("time")
        timestamp = _parse_time_tag(raw_time)
        invalid_time_tag = "time" in tags and timestamp is None
        action = text.startswith("\x01")
        token = _tag_str(tags.get(CLIENT_ONLY_TAG))
        if own and not action:
            self._resolve_pending_echo(key, text, msgid, token)
        if self._closed:
            return
        # The session's ingress hook is deliberately synchronous (a
        # non-blocking queue put on the reader's task); support both sync
        # and async callbacks so a sync enqueue never surfaces as a failed
        # inbound line.
        outcome = self._receive(
            InboundLine(
                channel=target,
                nick=nick or "",
                text=text,
                user=user,
                host=host,
                account=account,
                msgid=msgid,
                timestamp=timestamp,
                own=own,
                action=action,
                invalid_time_tag=invalid_time_tag,
            )
        )
        if inspect.isawaitable(outcome):
            await outcome

    # -- open-path callbacks (invoked from pydle handlers) ------------------

    def _remaining(self, deadline: float) -> float:
        return max(deadline - asyncio.get_running_loop().time(), 0.05)

    async def _on_sasl_failure(self) -> None:
        """One-shot 904/905 handler: end SASL, record, tear down (K R1)."""
        if self._sasl_failure_seen:
            return
        self._sasl_failure_seen = True
        await self._fail_open(AdapterPermanentError(_SASL_WORDING), log=_SASL_WORDING)

    def _on_nick_exhausted(self) -> None:
        self._spawn(
            self._fail_open(AdapterPermanentError(_NICK_WORDING), log=_NICK_WORDING)
        )

    async def _on_registration_complete(self) -> None:
        """on_connect (376/422): SASL check, then JOIN the allowed channels."""
        if self._closed or self._failure is not None:
            return
        if self._sasl_configured and not self._sasl_authenticated:
            await self._fail_open(
                AdapterPermanentError(_NO_SASL_WORDING), log=_NO_SASL_WORDING
            )
            return
        for channel in self._config.channels:
            try:
                await self._client.join(channel)
            except pydle.AlreadyInChannel:
                self._on_own_join(channel)

    async def _record_own_join_from_raw(self, message: object) -> None:
        """Record the bot's own JOIN before the SDK dispatch can suspend.

        pydle's JOIN handler awaits its ancillary MODE write before it
        calls :meth:`on_join`; under transport backpressure a channel
        PRIVMSG dispatched while that write is suspended would be dropped
        as unjoined. The raw layer records the authoritative membership
        first; :meth:`_on_own_join` is idempotent, so the later SDK
        callback adds nothing.
        """
        if self._closed or self._failure is not None:
            return
        if getattr(message, "command", None) != "JOIN":
            return
        params = getattr(message, "params", None) or ()
        if not params:
            return
        nick, _, _ = _split_source(getattr(message, "source", "") or "")
        if nick is None or not self._client.nickname:
            return
        if channel_key(nick) != channel_key(self._client.nickname):
            return
        for channel in params[0].split(","):
            self._on_own_join(channel)

    def _on_own_join(self, channel: str) -> None:
        key = channel_key(channel)
        if self._closed or self._failure is not None or key not in self._allowed_keys:
            return
        if key in self._joined:
            return
        self._joined.add(key)
        self._refused.discard(key)
        task = self._join_retry_tasks.pop(key, None)
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
        logger.info("Joined IRC channel %s", channel)
        self._settle_open()

    def _on_join_refusal(self, params: tuple[str, ...]) -> None:
        if len(params) < 2:
            return
        channel = params[1]
        key = channel_key(channel)
        if key not in self._allowed_keys:
            return
        self._joined.discard(key)
        self._refused.add(key)
        logger.warning(
            "IRC refused the join of %s; retrying at a bounded rate", channel
        )
        self._schedule_join_retry(channel)
        self._settle_open()

    def _on_own_kick(self, channel: str, by: str, reason: str | None) -> None:
        key = channel_key(channel)
        self._joined.discard(key)
        logger.warning(
            "Kicked from %s by %s; attempting one rejoin%s",
            channel,
            self._sanitize(by),
            f" ({self._sanitize(reason)})" if reason else "",
        )
        if key in self._allowed_keys and not self._closed and self._client.connected:
            self._spawn(self._rejoin(channel))

    async def _rejoin(self, channel: str) -> None:
        """One immediate rejoin per kick; refusal hands over to the retries."""
        try:
            await self._client.join(channel)
        except pydle.AlreadyInChannel:
            self._on_own_join(channel)
        except Exception as exc:
            logger.warning("Rejoin of %s failed: %s", channel, type(exc).__name__)

    def _schedule_join_retry(self, channel: str) -> None:
        """Keep one bounded-rate retry task per refused configured channel."""
        key = channel_key(channel)
        existing = self._join_retry_tasks.get(key)
        if existing is not None and not existing.done():
            return
        self._join_retry_tasks[key] = self._spawn(self._retry_join(channel))

    async def _retry_join(self, channel: str) -> None:
        """Retry a refused join at a bounded rate while the connection lives.

        A refused join used to leave the channel unjoined until the socket
        died, wedging outbound delivery to it for the lifetime of the
        connection (M-3). The delay follows the same bounded doubling as
        the session's reconnect backoff and resets only through a fresh
        refusal schedule; the loop exits when the channel joins, the
        connection dies, or the client closes, so no task is left behind.
        """
        key = channel_key(channel)
        delay = self._config.reconnect_delay_seconds
        try:
            while (
                not self._closed
                and not self._closed_event.is_set()
                and key not in self._joined
                and self._client.connected
            ):
                await asyncio.sleep(delay)
                if (
                    self._closed
                    or self._closed_event.is_set()
                    or key in self._joined
                    or not self._client.connected
                ):
                    return
                logger.debug("Retrying the join of %s", channel)
                try:
                    await self._client.join(channel)
                except pydle.AlreadyInChannel:
                    self._on_own_join(channel)
                    return
                except Exception as exc:
                    logger.warning(
                        "Rejoin of %s failed: %s", channel, type(exc).__name__
                    )
                delay = min(delay * 2, self._config.reconnect_max_delay_seconds)
        finally:
            self._join_retry_tasks.pop(key, None)

    def _on_socket_gone(self) -> None:
        if (
            self._open_future is not None
            and not self._open_future.done()
            and not self._open_succeeded
        ):
            failure: AdapterSendError
            if self._failure is not None:
                # A typed failure (SASL, nickname, capability) already
                # recorded during teardown; keep its wording.
                failure = self._failure
            else:
                failure = AdapterSendError(
                    "IRC connection was lost before registration completed"
                )
            self._open_future.set_exception(failure)
        self._closed_event.set()
        for pending in self._pending_echoes:
            if not pending.future.done():
                pending.future.set_result(None)

    # -- echo correlation ---------------------------------------------------

    def _resolve_pending_echo(
        self, key: str, text: str, msgid: str | None, token: str | None
    ) -> None:
        # An untagged echo may belong to an expired identical write. Never
        # assign it to the current write on body equality alone.
        if token is None:
            return
        for pending in self._pending_echoes:
            if (
                not pending.future.done()
                and pending.token == token
                and pending.channel_key == key
                and pending.text == text
            ):
                pending.echoed = True
                pending.future.set_result(msgid)
                return

    # -- failure and teardown plumbing --------------------------------------

    def _record_permanent_failure(self, wording: str) -> None:
        self._failure = AdapterPermanentError(wording)

    async def _on_sasl_mechanism_mismatch(self, mechanism: str) -> None:
        wording = (
            f"IRC server does not support SASL mechanism {mechanism}; "
            "refusing to connect without authentication"
        )
        await self._fail_open(AdapterPermanentError(wording), log=wording)

    def _settle_open(self) -> None:
        if self._open_future is None or self._open_future.done():
            return
        if self._allowed_keys <= (self._joined | self._refused):
            if not self._joined:
                failure = AdapterPermanentError(
                    "IRC server refused all configured channel joins"
                )
                self._failure = failure
                self._open_future.set_exception(failure)
                return
            self._open_succeeded = True
            self._open_future.set_result(None)

    async def _fail_open(self, failure: AdapterSendError, *, log: str) -> None:
        """Record *failure*, abort open() with it, and tear the socket down."""
        self._failure = failure
        logger.error("%s", self._sanitize(log))
        if self._open_future is not None and not self._open_future.done():
            self._open_future.set_exception(failure)
        # Signal before cleanup: the session owns retirement, including a
        # handler currently reporting this failure. Avoid self-joining it.
        self._on_socket_gone()

    async def _abort_open(self, log: str, *, transient: bool) -> None:
        """Tear down after open() failed; the typed error is raised by open()."""
        failure: AdapterSendError
        if not transient:
            failure = AdapterPermanentError(log)
        else:
            failure = AdapterSendError(log)
        if self._failure is None:
            self._failure = failure
        logger.error("%s", self._sanitize(log))
        await self.close()

    async def _await_read_loop(self) -> None:
        task = self._client._read_task
        if task is None:
            return
        if task.done():
            # Retrieve (and truthfully record) an exception the reader
            # already ended with; leaving it unretrieved surfaces
            # "Task exception was never retrieved" later with no operator
            # context.
            if not task.cancelled():
                exc = task.exception()
                if exc is not None:
                    logger.debug(
                        "IRC read task had ended with %s before close",
                        type(exc).__name__,
                    )
            return
        try:
            await asyncio.wait_for(asyncio.shield(task), _READ_LOOP_GRACE_SECONDS)
        except asyncio.TimeoutError:
            task.cancel()
            try:
                await asyncio.gather(task, return_exceptions=True)
            except asyncio.CancelledError:
                raise
        except Exception as exc:
            # A server can tear the TLS session down in an ugly way right
            # after QUIT (ergo 2.7.0: APPLICATION_DATA_AFTER_CLOSE_NOTIFY
            # raised inside the reader). The socket being gone is exactly
            # what close() means; the session still reaches STOPPED. The
            # class is logged, never the payload.
            logger.debug("IRC read task ended during close with %s", type(exc).__name__)

    async def _drain_raw_tasks(self) -> None:
        current = asyncio.current_task()
        pending = [
            task
            for task in self._client._raw_tasks
            if not task.done() and task is not current
        ]
        if pending:
            await asyncio.wait(pending, timeout=_HANDLER_GRACE_SECONDS)
        stragglers = [
            task
            for task in self._client._raw_tasks
            if not task.done() and task is not current
        ]
        for task in stragglers:
            task.cancel()
        if stragglers:
            await asyncio.gather(*stragglers, return_exceptions=True)

    async def _cancel_background(self) -> None:
        current = asyncio.current_task()
        targets = [
            task for task in self._background if not task.done() and task is not current
        ]
        for task in targets:
            task.cancel()
        if targets:
            await asyncio.gather(*targets, return_exceptions=True)

    async def _disconnect_quietly(self, client: _MedreClient) -> None:
        """Disconnect without letting a dead socket fail the close."""
        try:
            await client.disconnect(expected=True)
        except (AttributeError, asyncio.TimeoutError, OSError) as exc:
            if client.connected:
                raise
            logger.debug(
                "IRC disconnect during close hit a dead socket: %s",
                type(exc).__name__,
            )

    # -- pacing --------------------------------------------------------------

    async def _respect_pace(self) -> None:
        """Wait for a pace slot; starved past ``send_timeout_seconds`` fails."""
        pace = self._config.send_pace_seconds
        budget = self._config.send_timeout_seconds
        if pace <= 0:
            return
        loop = asyncio.get_running_loop()
        if self._last_send_at is None:
            return
        delay = self._last_send_at + pace - loop.time()
        if delay <= 0:
            return
        if delay > budget:
            raise AdapterSendError(
                "IRC send pace is starved; no line was written", transient=True
            )
        await asyncio.sleep(delay)
