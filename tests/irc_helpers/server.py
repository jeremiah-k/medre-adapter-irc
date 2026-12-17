"""Loopback fake IRC server and drivers for the client tests.

Offline only: every socket binds ``127.0.0.1`` on an ephemeral port. The
server implements just enough of RFC 1459 plus the IRCv3 caps the adapter
negotiates (SASL PLAIN/EXTERNAL, message-tags, server-time, echo-message,
extended-join, multi-prefix, account-tag, cap-notify) to exercise every
client obligation and failure-matrix row locally. Scenario knobs select one
behaviour per test; wire logs and counters let tests prove what crossed the
socket (echoes, WHOIS amplification, SASL abort loops, join attempts).
"""

from __future__ import annotations

import asyncio
import base64
import ssl
from datetime import UTC, datetime
from pathlib import Path

__all__ = [
    "FakeIrcServer",
    "DEFAULT_ADVERTISED_CAPS",
    "openssl_available",
    "generate_certificate",
]

DEFAULT_ADVERTISED_CAPS = (
    "sasl echo-message server-time message-tags multi-prefix "
    "extended-join account-tag cap-notify"
)

_RST_AFTER_QUIT_DELAY = 0.15

_REFUSAL_LINES = {
    "473": "Cannot join channel (+i)",
    "474": "Cannot join channel (+b)",
    "475": "Cannot join channel (+k)",
    "471": "Cannot join channel (+l)",
    "403": "No such channel",
}


def openssl_available() -> bool:
    """Whether the ``openssl`` CLI needed for throwaway test certificates exists."""
    import shutil

    return shutil.which("openssl") is not None


def generate_certificate(
    directory: Path, common_name: str = "fake.invalid"
) -> tuple[str, str]:
    """Generate a throwaway self-signed certificate pair under *directory*.

    The key never leaves the directory the caller chose (a pytest ``tmp_path``
    in the tests) and is never committed. Returns ``(cert_path, key_path)``.
    """
    import subprocess

    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / "server.crt"
    key = directory / "server.key"
    if not cert.exists() or not key.exists():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "2",
                "-nodes",
                "-subj",
                f"/CN={common_name}",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:fake.invalid,DNS:localhost",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
    return str(cert), str(key)


def build_server_tls_context(
    cert_path: str, key_path: str, *, client_ca: str | None = None
) -> ssl.SSLContext:
    """Build the fake server's TLS context, optionally requesting client certs."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    if client_ca is not None:
        context.verify_mode = ssl.CERT_OPTIONAL
        context.load_verify_locations(client_ca)
    return context


class _ConnectionState:
    """Bookkeeping for one accepted client connection."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self.writer = writer
        self.nick: str | None = None
        self.user_sent = False
        self.registered = False
        self.cap_negotiating = False
        self.sasl_mechanism: str | None = None
        self.sasl_ok = False
        self.acked_caps: set[str] = set()
        self.joined: set[str] = set()

    def client_cert(self) -> bool:
        """Whether the TLS peer presented a certificate.

        Evaluated lazily: at handler start the TLS handshake may still be
        in flight, so the EXTERNAL decision reads the certificate only
        when it is actually needed.
        """
        ssl_object = self.writer.get_extra_info("ssl_object")
        return bool(ssl_object and ssl_object.getpeercert())


class FakeIrcServer:
    """One fake IRC network on loopback with scenario knobs and wire logs."""

    def __init__(
        self,
        *,
        advertised_caps: str = DEFAULT_ADVERTISED_CAPS,
        nak_caps: frozenset[str] | set[str] = frozenset(),
        taken_nicks: frozenset[str] | set[str] = frozenset(),
        refused_channels: dict[str, str] | None = None,
        sasl_username: str = "bridge",
        sasl_password: str = "secret",
        require_sasl: bool = True,
        silent: bool = False,
        close_on_first_line: bool = False,
        sasl_challenge_delay: float = 0.0,
        tls_context: ssl.SSLContext | None = None,
        cap_ls_lines: list[str] | None = None,
        rst_on_quit: bool = False,
        suppress_echo: bool = False,
        echo_without_msgid: bool = False,
        isupport_lines: list[str] | None = None,
    ) -> None:
        self.suppress_echo = suppress_echo
        #: Acknowledge echo-message but strip ``msgid`` from every echoed
        #: line, keeping the client's own correlation tags: the server
        #: confirms the echo without granting a native identity.
        self.echo_without_msgid = echo_without_msgid
        #: ISUPPORT (005) lines sent during registration, one per entry;
        #: empty (the default) keeps the historical no-005 behaviour.
        self.isupport_lines = list(isupport_lines or [])
        self.advertised_caps = advertised_caps
        self.nak_caps = set(nak_caps)
        self.taken_nicks = set(taken_nicks)
        self.refused_channels = dict(refused_channels or {})
        self.sasl_username = sasl_username
        self.sasl_password = sasl_password
        self.require_sasl = require_sasl
        self.silent = silent
        self.close_on_first_line = close_on_first_line
        self.sasl_challenge_delay = sasl_challenge_delay
        self.tls_context = tls_context
        #: Split CAP LS reply, ergo-style: every entry but the last is sent
        #: as a `*` continuation line, the last as the terminating line.
        self.cap_ls_lines = list(cap_ls_lines) if cap_ls_lines else None
        #: Answer QUIT with an abrupt RST instead of a clean close (the
        #: real-server teardown shape the shutdown fix covers).
        self.rst_on_quit = rst_on_quit
        self.host = "127.0.0.1"
        self.port = 0
        self._server: asyncio.Server | None = None
        self.connections: list[_ConnectionState] = []
        self.received: list[str] = []
        self.received_times: list[float] = []
        self.sent: list[str] = []
        self.whois_count = 0
        self.abort_authenticate_count = 0
        self.ping_count = 0
        self.msgid_counter = 0
        self.join_attempts: dict[str, int] = {}

    # -- lifecycle ---------------------------------------------------------

    @classmethod
    async def start(cls, **kwargs: object) -> FakeIrcServer:
        """Bind on 127.0.0.1 port 0 and serve until :meth:`stop`."""
        server = cls(**kwargs)
        server._server = await asyncio.start_server(
            server._handle, server.host, 0, ssl=server.tls_context
        )
        server.port = server._server.sockets[0].getsockname()[1]
        return server

    async def stop(self) -> None:
        """Close every connection and the listener.

        The writers are closed BEFORE waiting: on Python 3.12+
        ``Server.wait_closed()`` waits for the per-connection handlers,
        and a handler blocks in ``readline()`` until the client sees EOF —
        which only happens once the server side closes its writer. Waiting
        first would deadlock against any client that is still open (for
        example in a test that failed before closing its connection).
        """
        if self._server is not None:
            self._server.close()
            self._server = None
        for connection in list(self.connections):
            try:
                connection.writer.close()
            except Exception:
                pass
        for connection in list(self.connections):
            try:
                await connection.writer.wait_closed()
            except Exception:
                pass

    @property
    def current(self) -> _ConnectionState | None:
        """The most recently accepted connection, if any."""
        return self.connections[-1] if self.connections else None

    # -- scenario triggers -------------------------------------------------

    async def send_line(self, line: str) -> None:
        """Send one raw server line to the current client connection."""
        connection = self.current
        if connection is None:
            raise RuntimeError("no client connection is open")
        self._send(connection, line)

    async def send_privmsg(
        self, channel: str, nick: str, text: str, *, account: str = "someone"
    ) -> None:
        """Deliver a tagged channel PRIVMSG the way the server would.

        Tags follow the negotiated capabilities: ``msgid`` (unique) and
        ``account`` under ``message-tags``, ``time`` under ``server-time``.
        """
        connection = self.current
        if connection is None:
            raise RuntimeError("no client connection is open")
        prefix = self._message_tags(connection, account)
        self._send(connection, f"{prefix}:{nick}!user@host PRIVMSG {channel} :{text}")

    async def kick(self, channel: str, *, reason: str = "bye") -> None:
        """Kick the client's own nick from *channel* on the current connection."""
        connection = self.current
        if connection is None or connection.nick is None:
            raise RuntimeError("no registered client connection is open")
        connection.joined.discard(channel)
        self._send(
            connection,
            f":op!op@fake KICK {channel} {connection.nick} :{reason}",
        )

    async def drop_connection(self) -> None:
        """Close the current client socket mid-session."""
        connection = self.current
        if connection is None:
            raise RuntimeError("no client connection is open")
        connection.writer.close()

    def abort_connection(self) -> None:
        """Abruptly close the current client socket, bypassing asyncio's
        polite close.

        transport.abort() would feed EOF to the client's reader (the clean
        path pydle already handles); a kernel-level RST — the raw socket
        closed with SO_LINGER 0 — is what real servers deliver when they
        tear a session down badly, and it makes the CLIENT's readline raise
        an OSError subclass instead. ergo's QUIT teardown lands the same
        family of error in the reader (APPLICATION_DATA_AFTER_CLOSE_NOTIFY
        during the client-side TLS shutdown).
        """
        connection = self.current
        if connection is None:
            raise RuntimeError("no client connection is open")
        connection.writer.transport.abort()
        # An abrupt close WITHOUT close_notify: asyncio force-closes the
        # TLS session, so the peer never sees a graceful shutdown — the
        # ugly half of what real servers deliver (ergo's QUIT teardown
        # lands APPLICATION_DATA_AFTER_CLOSE_NOTIFY in the reader). A
        # kernel-level RST cannot be synthesized from inside the server's
        # own event loop without corrupting its fd bookkeeping, so the
        # OSError-subclass.raises-in-the-reader shape is covered by the
        # injected-reader-task tests.

    # -- wire helpers ------------------------------------------------------

    def _send(self, connection: _ConnectionState, line: str) -> None:
        if connection.writer.is_closing():
            return
        connection.writer.write((line + "\r\n").encode("utf-8"))
        self.sent.append(line)

    # -- protocol ----------------------------------------------------------

    async def _sleep_until_closing(
        self, connection: _ConnectionState, delay: float
    ) -> None:
        """Sleep *delay* in small steps, stopping early when the socket dies."""
        remaining = delay
        while remaining > 0.0 and not connection.writer.is_closing():
            step = min(0.05, remaining)
            await asyncio.sleep(step)
            remaining -= step

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        connection = _ConnectionState(writer)
        self.connections.append(connection)
        try:
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                self.received.append(line)
                self.received_times.append(asyncio.get_running_loop().time())
                if self.close_on_first_line:
                    break
                if await self._dispatch(connection, line):
                    break
        except (ConnectionResetError, asyncio.IncompleteReadError, BrokenPipeError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, connection: _ConnectionState, line: str) -> bool:
        """Handle one client line. Returns True when the socket must close."""
        original_line = line
        if line.startswith("@"):
            # Strip the IRCv3 message-tags block before dispatching.
            _, _, line = line.partition(" ")
        verb = line.split(" ", 1)[0].upper()
        args = line.split(" ")[1:]
        if verb == "DROP":
            return True
        if verb == "AUTHENTICATE":
            await self._authenticate(connection, args[0] if args else "")
            return False
        if verb == "CAP":
            return self._cap(connection, line, args)
        if verb == "NICK":
            self._nick(connection, args[0].lstrip(":") if args else None)
            return False
        if verb == "USER":
            connection.user_sent = True
            self._maybe_register(connection)
            return False
        if verb == "JOIN":
            await self._join(connection, args[0].lstrip(":") if args else "")
            return False
        if verb == "PRIVMSG":
            self._privmsg(connection, original_line)
            return False
        if verb == "PING":
            self.ping_count += 1
            if not self.silent:
                token = args[0].lstrip(":") if args else "fake"
                self._send(connection, f"PONG :{token}")
            return False
        if verb == "WHOIS":
            self.whois_count += 1
            nick = connection.nick or "anon"
            target = args[0].lstrip(":") if args else nick
            self._send(connection, f":fake 311 {nick} {target} bridge fake * :bridge")
            self._send(connection, f":fake 318 {nick} {target} :End of /WHOIS list")
            return False
        if verb == "WHO":
            nick = connection.nick or "anon"
            target = args[0].lstrip(":") if args else nick
            self._send(connection, f":fake 315 {nick} {target} :End of WHO list")
            return False
        if verb == "QUIT":
            if self.rst_on_quit:
                # Ergo's teardown races the bridge's close: keep the socket
                # alive for a beat after QUIT so the reader is provably
                # still inside the read task when the bridge awaits it,
                # then abort (RST, no close_notify).
                await asyncio.sleep(_RST_AFTER_QUIT_DELAY)
                connection.writer.transport.abort()
            return True
        return False

    def _cap(self, connection: _ConnectionState, line: str, args: list[str]) -> bool:
        sub = args[0].upper() if args else ""
        if sub == "LS":
            connection.cap_negotiating = True
            if self.cap_ls_lines:
                for index, fragment in enumerate(self.cap_ls_lines):
                    terminator = index == len(self.cap_ls_lines) - 1
                    star = "" if terminator else " *"
                    self._send(connection, f":fake CAP * LS{star} :{fragment}")
                return False
            self._send(connection, f":fake CAP * LS :{self.advertised_caps}")
            return False
        if sub == "REQ":
            rest = line.split(" ", 2)[2] if line.count(" ") >= 2 else ""
            requested = rest[1:] if rest.startswith(":") else rest
            names = [name.lstrip("-~=") for name in requested.split()]
            offered = {
                cap.split("=", 1)[0]
                for cap in " ".join(self.cap_ls_lines or [self.advertised_caps]).split()
            }
            if any(name in self.nak_caps or name not in offered for name in names):
                self._send(connection, f":fake CAP * NAK :{requested}")
            else:
                self._send(connection, f":fake CAP * ACK :{requested}")
                connection.acked_caps.update(names)
            return False
        if sub == "END":
            connection.cap_negotiating = False
            self._maybe_register(connection)
            return False
        return False

    def _nick(self, connection: _ConnectionState, nick: str | None) -> None:
        if nick is None:
            return
        if nick in self.taken_nicks:
            self._send(connection, f":fake 433 * {nick} :Nickname is already in use")
            return
        connection.nick = nick
        self._maybe_register(connection)

    async def _authenticate(self, connection: _ConnectionState, payload: str) -> None:
        if payload in ("PLAIN", "EXTERNAL"):
            connection.sasl_mechanism = payload
            if self.silent:
                return
            if self.sasl_challenge_delay > 0.0:
                await self._sleep_until_closing(connection, self.sasl_challenge_delay)
                if connection.writer.is_closing():
                    return
            self._send(connection, "AUTHENTICATE +")
            return
        if payload == "+":
            # Empty continuation: only EXTERNAL decides here, on the TLS cert.
            if connection.sasl_mechanism == "EXTERNAL":
                if connection.client_cert():
                    self._sasl_success(connection)
                else:
                    self._send(connection, ":fake 904 * :SASL authentication failed")
            return
        if payload == "*":
            # Answer the abort marker with a fresh 904, like real ircds and
            # like K's measured ping-pong provoker.
            self.abort_authenticate_count += 1
            self._send(connection, ":fake 904 * :SASL authentication failed")
            return
        if self.silent:
            return
        ok = connection.sasl_mechanism == "PLAIN" and self._check_plain(payload)
        if ok:
            self._sasl_success(connection)
        else:
            self._send(connection, ":fake 904 * :SASL authentication failed")

    def _check_plain(self, payload: str) -> bool:
        try:
            blob = base64.b64decode(payload).decode("utf-8")
            parts = blob.split("\x00")
            return (
                len(parts) == 3
                and parts[1] == self.sasl_username
                and parts[2] == self.sasl_password
            )
        except Exception:
            return False

    def _sasl_success(self, connection: _ConnectionState) -> None:
        connection.sasl_ok = True
        self._send(
            connection,
            ":fake 900 * * bridge!bridge@fake :You are now logged in as bridge",
        )
        self._send(connection, ":fake 903 * :SASL authentication successful")
        self._maybe_register(connection)

    def _maybe_register(self, connection: _ConnectionState) -> None:
        if connection.registered or connection.cap_negotiating:
            return
        if connection.nick is None or not connection.user_sent:
            return
        if self.require_sasl and not connection.sasl_ok:
            return
        connection.registered = True
        nick = connection.nick
        for number, text in (
            ("001", f"Welcome to the Fake IRC Network {nick}!bridge@fake"),
            ("002", "Your host is fake"),
            ("003", "This server was created now"),
        ):
            self._send(connection, f":fake {number} {nick} :{text}")
        self._send(connection, f":fake 004 {nick} fake 1.0 iowx msovkbv bkloveuh")
        for entry in self.isupport_lines:
            self._send(
                connection,
                f":fake 005 {nick} {entry} :are supported by this server",
            )
        self._send(connection, f":fake MODE {nick} +i")
        self._send(connection, f":fake 375 {nick} :- fake message of the day -")
        self._send(connection, f":fake 372 {nick} :proof-of-life fake server")
        self._send(connection, f":fake 376 {nick} :End of /MOTD command")

    async def _join(self, connection: _ConnectionState, channel: str) -> None:
        if not channel:
            return
        if not connection.registered:
            # Real ircds refuse pre-registration JOINs; granting membership
            # here would let a client that skipped authentication satisfy
            # healthy-state assertions without proving it waited.
            self._send(
                connection,
                f":fake 451 {connection.nick or '*'} :You have not registered",
            )
            return
        self.join_attempts[channel] = self.join_attempts.get(channel, 0) + 1
        nick = connection.nick or "anon"
        refusal = self.refused_channels.get(channel)
        if refusal is not None:
            reason = _REFUSAL_LINES.get(refusal, "Cannot join channel")
            self._send(connection, f":fake {refusal} {nick} {channel} :{reason}")
            return
        mask = f"{nick}!bridge@fake"
        if "extended-join" in connection.acked_caps:
            self._send(connection, f":{mask} JOIN {channel} * :Bridge")
        else:
            self._send(connection, f":{mask} JOIN {channel}")
        self._send(connection, f":fake 353 {nick} = {channel} :@{nick}")
        self._send(connection, f":fake 366 {nick} {channel} :End of /NAMES list")
        connection.joined.add(channel)

    def _privmsg(self, connection: _ConnectionState, line: str) -> None:
        client_tags: list[str] = []
        if line.startswith("@"):
            if "message-tags" not in connection.acked_caps:
                return
            raw_tags, _, line = line.partition(" ")
            client_tags = [
                tag for tag in raw_tags[1:].split(";") if tag.startswith("+")
            ]
        parts = line.split(" ", 2)
        target = parts[1] if len(parts) > 1 else ""
        body = parts[2] if len(parts) > 2 else ""
        if body.startswith(":"):
            body = body[1:]
        if not connection.registered or target not in connection.joined:
            return
        if self.suppress_echo or "echo-message" not in connection.acked_caps:
            return
        nick = connection.nick or "anon"
        prefix = self._message_tags(
            connection, "bridge", client_tags, with_msgid=not self.echo_without_msgid
        )
        self._send(connection, f"{prefix}:{nick}!bridge@fake PRIVMSG {target} :{body}")

    def _message_tags(
        self,
        connection: _ConnectionState,
        account: str,
        client_tags: list[str] | None = None,
        *,
        with_msgid: bool = True,
    ) -> str:
        fields: list[str] = []
        if "message-tags" in connection.acked_caps:
            if with_msgid:
                self.msgid_counter += 1
                fields.append(f"msgid=msg-{self.msgid_counter}")
            fields.extend(client_tags or ())
        if "account-tag" in connection.acked_caps:
            fields.append(f"account={account}")
        if "server-time" in connection.acked_caps:
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            fields.insert(0, f"time={now}")
        return "@" + ";".join(fields) + " " if fields else ""
