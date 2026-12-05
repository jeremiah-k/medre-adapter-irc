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
closing — a socket that is gone in an ugly way IS a successful close.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import logging
import socket
import ssl
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pydle
from medre.core.contracts import AdapterPermanentError, AdapterSendError
from pydle import protocol as pydle_protocol
from pydle.connection import Connection
from pydle.features import rfc1459
from pydle.features.ircv3 import cap as _cap
from pydle.features.ircv3.sasl import EMPTY_MESSAGE, RESPONSE_LIMIT

from .config import IrcConfig, channel_key
from .protocols import InboundLine, OutboundLine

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

# Teardown graces. The session bounds close() from outside; these bound how
# long close() itself waits for pydle's read loop and queued handlers before
# cancelling them so no task is ever left behind.
_READ_LOOP_GRACE_SECONDS = 2.0
_HANDLER_GRACE_SECONDS = 2.0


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
    if isinstance(value, str) and value:
        return value
    return None


def _is_action(text: str) -> bool:
    """Whether a PRIVMSG body is a CTCP ``ACTION`` (``/me``) payload."""
    return (
        text.startswith("\x01")
        and text.endswith("\x01")
        and text[1:-1].upper().startswith("ACTION ")
    )


@dataclass
class _PendingEcho:
    """One in-flight write waiting for its server echo."""

    channel_key: str
    text: str
    future: asyncio.Future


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
        await super().handle_forever()

    async def on_raw(self, message):
        """Track the per-message task, decode MEDRE facts, then dispatch."""
        task = asyncio.current_task()
        assert task is not None and self._medre is not None
        self._raw_tasks.add(task)
        try:
            try:
                await self._medre._on_raw_message(message)
            except Exception:
                logger.exception("Failed to process inbound IRC line.")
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
        pending = self._medre._cap_ls_pending
        if params and params[0] == "*":
            pending.append(params[1] if len(params) > 1 else "")
            return
        if pending:
            pending.append(params[0] if params else "")
            union = " ".join(pending)
            pending.clear()
            params = [union]
        await super().on_raw_cap_ls(params)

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
        if self.is_same_nick(user, self.nickname):
            self._medre._on_own_join(channel)

    async def on_kick(self, channel, target, by, reason=None):
        await super().on_kick(channel, target, by, reason)
        assert self._medre is not None
        if self.is_same_nick(target, self.nickname):
            self._medre._on_own_kick(channel, by, reason)

    async def on_raw_471(self, message):
        assert self._medre is not None
        self._medre._on_join_refusal(message.params)

    async def on_raw_473(self, message):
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
        logger.warning("IRC server is closing the connection: %s", reason)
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
        self._closed_event = asyncio.Event()
        self._failure: AdapterSendError | None = None
        self._open_future: asyncio.Future | None = None
        self._open_task: asyncio.Task | None = None
        self._open_succeeded = False
        self._sasl_failure_seen = False
        self._pending_echoes: list[_PendingEcho] = []
        self._joined: set[str] = set()
        self._refused: set[str] = set()
        self._last_send_at: float | None = None
        self._background: set[asyncio.Task] = set()
        # Fragments of an in-flight 302 CAP LS listing (see on_raw_cap_ls).
        self._cap_ls_pending: list[str] = []

    def _spawn(self, coroutine: Coroutine[Any, Any, None]) -> asyncio.Task:
        """Track a background task so close() can leave no task behind."""
        task = asyncio.get_running_loop().create_task(coroutine)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    # -- seam surface ------------------------------------------------------

    @property
    def healthy(self) -> bool:
        """Registered, joined to every allowed channel, and still connected."""
        if self._closed or self._failure is not None or not self._open_succeeded:
            return False
        if not self._client.connected or not self._client.registered:
            return False
        return self._joined >= self._allowed_keys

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
        except asyncio.TimeoutError as exc:
            await self._abort_open(
                "IRC connection did not finish registering in time", transient=True
            )
            raise AdapterSendError(
                "IRC connection timed out before registration completed"
            ) from exc
        except asyncio.CancelledError:
            if self._closed and self._open_task is connect_task:
                # close() released the in-flight handshake; surface the
                # typed outcome to the caller, never a bare cancellation.
                await self._abort_open(
                    "IRC connection open was cancelled", transient=True
                )
                raise AdapterSendError("IRC connection open was cancelled") from None
            await self._abort_open("IRC connection open was cancelled", transient=True)
            raise
        except ssl.SSLCertVerificationError as exc:
            await self._abort_open(_TLS_WORDING, transient=False)
            raise AdapterPermanentError(_TLS_WORDING) from exc
        except ssl.SSLError as exc:
            await self._abort_open(f"IRC TLS handshake failed: {exc}", transient=True)
            raise AdapterSendError(f"IRC TLS handshake failed: {exc}") from exc
        except (ConnectionRefusedError, socket.gaierror, TimeoutError, OSError) as exc:
            detail = f"IRC connection failed: {exc}"
            await self._abort_open(detail, transient=True)
            raise AdapterSendError(detail) from exc
        except AdapterSendError:
            raise

    async def wait_closed(self) -> None:
        """Resolve exactly once, when the socket is gone."""
        await self._closed_event.wait()

    async def close(self) -> None:
        """QUIT and tear everything down; idempotent; no task left behind."""
        if self._closed:
            return
        self._closed = True
        try:
            connect_task = self._open_task
            if connect_task is not None and not connect_task.done():
                # A TCP/TLS handshake in flight holds the transport inside
                # the SDK's connect coroutine, unreachable from here;
                # cancellation is the only way to release it, and the
                # unwinding connect closes the socket.
                connect_task.cancel()
                try:
                    await connect_task
                except BaseException:
                    pass
            client = self._client
            if client.connected:
                try:
                    await client.quit()
                except (AttributeError, asyncio.TimeoutError, OSError) as exc:
                    # The socket died under the QUIT (SSL teardown, RST,
                    # dead pipe): a connection that is gone in an ugly way
                    # IS a successful close. The disconnect below finishes
                    # the local teardown; the class is logged, never the
                    # payload.
                    logger.debug(
                        "IRC QUIT during close hit a dead socket: %s",
                        type(exc).__name__,
                    )
                    await self._disconnect_quietly(client)
            elif client.connection is not None:
                await self._disconnect_quietly(client)
            await self._cancel_background()
            await self._await_read_loop()
            await self._drain_raw_tasks()
        finally:
            for pending in self._pending_echoes:
                if not pending.future.done():
                    pending.future.set_result(None)
            self._pending_echoes.clear()
            self._closed_event.set()

    async def send(self, line: OutboundLine) -> str | None:
        """Write exactly one PRIVMSG; return the echo ``msgid`` or None.

        The body must already be one safe line (the renderer flattens line
        breaks); any CR, LF or NUL still reaching this point is refused
        before any write, never rewritten. The echo must be observed inside
        ``echo_window_seconds``; a missing echo returns None after the
        write and never invents an identity.
        """
        if self._closed or not self._client.connected or not self._open_succeeded:
            raise AdapterSendError("IRC connection is not available for sending")
        text = line.text
        if any(character in text for character in ("\r", "\n", "\x00")):
            # The renderer flattens line breaks before the byte arithmetic;
            # anything that still carries a control character here would let
            # a bridged message inject a second IRC command (pydle's
            # construct raises ProtocolViolation for exactly these bytes,
            # rfc1459 protocol.py:55), so refuse before any write.
            raise AdapterPermanentError(
                "IRC wire line must not contain control characters"
            )
        if not text or not text.strip():
            raise AdapterPermanentError("IRC message text must not be empty")
        wire = (f"@{CLIENT_ONLY_TAG}=1 PRIVMSG {line.target} :{text}").encode("utf-8")
        if len(wire) + 2 > IRC_LINE_BYTES:
            raise AdapterPermanentError(
                "IRC line exceeds the 512-byte wire budget; refusing to split"
            )
        await self._respect_pace()
        loop = asyncio.get_running_loop()
        pending = _PendingEcho(
            channel_key=channel_key(line.target),
            text=text,
            future=loop.create_future(),
        )
        self._pending_echoes.append(pending)
        try:
            await self._client.rawmsg(
                "PRIVMSG", line.target, text, tags={CLIENT_ONLY_TAG: "1"}
            )
        except (AttributeError, asyncio.TimeoutError) as exc:
            # pydle's dead-writer AttributeError (K B.2/R3), never surfaced raw.
            self._pending_echoes.remove(pending)
            raise AdapterSendError("IRC connection closed during send") from exc
        self._last_send_at = loop.time()
        try:
            return await asyncio.wait_for(
                pending.future, self._config.echo_window_seconds
            )
        except asyncio.TimeoutError:
            return None

    # -- inbound decoding --------------------------------------------------

    async def _on_raw_message(self, message: object) -> None:
        """Decode one raw server message into an :class:`InboundLine` fact.

        Only channel PRIVMSG facts in the allowed list reach ``receive``;
        own lines are marked ``own=True`` (case-mapped nickname comparison,
        which follows nick changes) and CTCP ACTION payloads are marked
        ``action=True``. Tags are decoded here because pydle's convenience
        handlers carry none (K B.6).
        """
        command = getattr(message, "command", None)
        params = getattr(message, "params", None) or ()
        if command != "PRIVMSG" or len(params) < 2:
            return
        target, text = params[0], params[1]
        key = channel_key(target)
        if key not in self._allowed_keys:
            return
        nick, user, host = _split_source(getattr(message, "source", "") or "")
        own = bool(
            nick is not None
            and self._client.nickname
            and self._client.is_same_nick(nick, self._client.nickname)
        )
        tags = dict(getattr(message, "tags", None) or {})
        msgid = _tag_str(tags.get("msgid"))
        account = _tag_str(tags.get("account"))
        raw_time = tags.get("time")
        timestamp = _parse_time_tag(raw_time)
        invalid_time_tag = raw_time is not None and timestamp is None
        action = _is_action(text)
        if own and not action:
            self._resolve_pending_echo(key, text, msgid)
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
        await self._client._sasl_end()
        await self._fail_open(AdapterPermanentError(_SASL_WORDING), log=_SASL_WORDING)

    def _on_nick_exhausted(self) -> None:
        self._spawn(
            self._fail_open(AdapterPermanentError(_NICK_WORDING), log=_NICK_WORDING)
        )

    async def _on_registration_complete(self) -> None:
        """on_connect (376/422): SASL check, then JOIN the allowed channels."""
        if self._closed:
            return
        if self._sasl_configured and self._client._capabilities.get("sasl") is not True:
            await self._fail_open(
                AdapterPermanentError(_NO_SASL_WORDING), log=_NO_SASL_WORDING
            )
            return
        for channel in self._config.channels:
            try:
                await self._client.join(channel)
            except pydle.AlreadyInChannel:
                self._on_own_join(channel)

    def _on_own_join(self, channel: str) -> None:
        key = channel_key(channel)
        self._joined.add(key)
        self._refused.discard(key)
        logger.info("Joined IRC channel %s", channel)
        self._settle_open()

    def _on_join_refusal(self, params: tuple[str, ...]) -> None:
        if len(params) < 2:
            return
        channel = params[1]
        key = channel_key(channel)
        if key not in self._allowed_keys:
            return
        self._refused.add(key)
        logger.warning("IRC refused the join of %s; leaving it unjoined", channel)
        self._settle_open()

    def _on_own_kick(self, channel: str, by: str, reason: str | None) -> None:
        key = channel_key(channel)
        self._joined.discard(key)
        logger.warning(
            "Kicked from %s by %s; attempting one rejoin%s",
            channel,
            by,
            f" ({reason})" if reason else "",
        )
        if key in self._allowed_keys and not self._closed and self._client.connected:
            self._spawn(self._rejoin(channel))

    async def _rejoin(self, channel: str) -> None:
        """One immediate rejoin per kick; refusal leaves the channel unjoined."""
        try:
            await self._client.join(channel)
        except pydle.AlreadyInChannel:
            self._on_own_join(channel)
        except Exception:
            logger.exception("Rejoin of %s failed", channel)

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

    # -- echo correlation ---------------------------------------------------

    def _resolve_pending_echo(self, key: str, text: str, msgid: str | None) -> None:
        for pending in self._pending_echoes:
            if pending.future.done():
                continue
            if pending.channel_key == key and pending.text == text:
                pending.future.set_result(msgid)
                self._pending_echoes.remove(pending)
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
            self._open_succeeded = True
            self._open_future.set_result(None)

    async def _fail_open(self, failure: AdapterSendError, *, log: str) -> None:
        """Record *failure*, abort open() with it, and tear the socket down."""
        self._failure = failure
        logger.error("%s", log)
        await self._teardown()
        if self._open_future is not None and not self._open_future.done():
            self._open_future.set_exception(failure)

    async def _abort_open(self, log: str, *, transient: bool) -> None:
        """Tear down after open() failed; the typed error is raised by open()."""
        failure: AdapterSendError
        if not transient:
            failure = AdapterPermanentError(log)
        else:
            failure = AdapterSendError(log)
        self._failure = failure
        logger.error("%s", log)
        await self._teardown()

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
                await task
            except BaseException:
                pass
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
            logger.debug(
                "IRC disconnect during close hit a dead socket: %s",
                type(exc).__name__,
            )

    async def _teardown(self) -> None:
        """Disconnect without depending on the socket being healthy."""
        client = self._client
        if client.connected:
            try:
                await client.disconnect(expected=True)
            except (AttributeError, asyncio.TimeoutError):
                pass
        await self._cancel_background()
        await self._await_read_loop()
        await self._drain_raw_tasks()
        self._closed_event.set()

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
