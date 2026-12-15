"""Client-lane proof of the pydle IRC connection (``sdk`` lane only).

Every test drives the real :class:`~medre.adapters.irc.client.IrcClient`
against the loopback fake IRC server in :mod:`tests.irc_helpers`, offline
only. The module stays collectable without pydle: the SDK import happens
inside :func:`_load`, mirroring telegram's sdk-marker discipline.
"""

import asyncio
import base64
import logging
import pathlib

import pytest
from irc_helpers import (
    FakeIrcServer,
    build_server_tls_context,
    client_tls_context_factory,
    generate_certificate,
    openssl_available,
    wait_until,
)
from medre.core.contracts import AdapterPermanentError, AdapterSendError

from medre.adapters.irc.config import IrcConfig

pytestmark = pytest.mark.sdk


TLS_WORDING = (
    "IRC TLS certificate verification failed; check the server certificate or CA bundle"
)
SASL_WORDING = "IRC SASL authentication failed; check sasl_username and sasl_password"
NO_SASL_WORDING = (
    "IRC server does not offer SASL; refusing to connect without authentication"
)
NICK_WORDING = "IRC nickname in use and no fallback nickname was accepted"


def _own_listening_ports() -> set[int]:
    """Listening loopback ports owned by this process, via fd inodes.

    /proc/net/tcp is system-wide; matching its inode column against this
    process's socket fds keeps the leak proof deterministic on a busy
    machine. On any failure the check degrades to "nothing provable".
    """
    try:
        own_inodes = set()
        for link in pathlib.Path("/proc/self/fd").iterdir():
            try:
                target = str(link.readlink())
            except FileNotFoundError:
                continue
            if target.startswith("socket:["):
                own_inodes.add(target[len("socket:[") : -1])
    except OSError:
        pytest.skip("process socket inventory is unavailable")
    ports: set[int] = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            content = pathlib.Path(path).read_text()
        except OSError:
            pytest.skip("process TCP inventory is unavailable")
        for row in content.splitlines()[1:]:
            fields = row.split()
            if len(fields) > 9 and fields[3] == "0A" and fields[9] in own_inodes:
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return ports


def _load():
    """Import the client (and thus pydle) only where pydle is installed."""
    pytest.importorskip("pydle")
    pytest.importorskip("puresasl")
    from medre.adapters.irc import client

    return client


class Recorder:
    """Receive callback recording every inbound fact handed upward."""

    def __init__(self) -> None:
        self.lines: list[object] = []

    async def __call__(self, line) -> None:
        self.lines.append(line)

    async def wait(self, count: int, timeout: float = 4.0) -> list:
        await wait_until(lambda: len(self.lines) >= count, timeout=timeout)
        return self.lines


@pytest.fixture
def tls_paths(tmp_path: pathlib.Path):
    if not openssl_available():
        pytest.skip("openssl CLI is not available for throwaway test certificates")
    return generate_certificate(tmp_path / "tls")


@pytest.fixture
async def server(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key)
    )
    yield instance
    await instance.stop()


def make_config(server, **overrides):
    values = {
        "adapter_id": "irc",
        "server": "127.0.0.1",
        "channels": ("#medre",),
        "port": server.port,
        "nickname": "medrebot",
        "sasl_mechanism": "PLAIN",
        "sasl_username": "bridge",
        "sasl_password": "secret",
        "connect_timeout_seconds": 5.0,
        "echo_window_seconds": 1.0,
        "send_pace_seconds": 0.0,
        "send_timeout_seconds": 2.0,
    }
    values.update(overrides)
    return IrcConfig(**values)


def make_connection(server, tls_paths, **overrides):
    module = _load()
    connection_kwargs = overrides.pop("connection_kwargs", {})
    config = make_config(server, **overrides)
    recorder = Recorder()
    connection = module.IrcClient(
        config,
        recorder,
        tls_context_factory=client_tls_context_factory(tls_paths[0]),
        **connection_kwargs,
    )
    return connection, recorder


async def assert_no_leftover_tasks(*servers) -> None:
    """Prove no asyncio task outlives the connection (server side settles too).

    The fake server's handler retires when its socket closes; the callers
    pass their servers so the check waits for that instead of racing it.
    """

    def server_sockets_closed() -> bool:
        return all(
            connection.writer.transport.is_closing()
            for instance in servers
            for connection in instance.connections
        )

    if servers:
        await wait_until(server_sockets_closed, timeout=3.0)
    tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
    for _ in range(100):
        if not tasks:
            break
        await asyncio.sleep(0.02)
        tasks = [
            task for task in asyncio.all_tasks() if task is not asyncio.current_task()
        ]
    assert not tasks, f"leftover asyncio tasks: {[task.get_name() for task in tasks]}"


# ---------------------------------------------------------------------------
# open(): registration, caps, joins
# ---------------------------------------------------------------------------


async def test_open_reaches_registered_and_joined_with_caps(server, tls_paths):
    _load()
    from medre.adapters.irc import protocols

    connection, _ = make_connection(server, tls_paths)
    assert isinstance(connection, protocols.IrcConnection)
    await connection.open()
    assert connection.healthy is True
    assert connection.failed is False
    caps = connection._client._capabilities
    for name in ("sasl", "message-tags", "echo-message", "server-time"):
        assert caps.get(name) is True, caps
    # K R2: no WHOIS amplification at registration or on new users.
    assert server.whois_count == 0
    # K R1: no SASL abort ping-pong.
    assert server.abort_authenticate_count == 0
    # Negotiation actually ended before registration completed.
    assert "CAP END" in server.received
    await connection.close()


@pytest.mark.parametrize(
    "cap_ls_lines",
    [
        pytest.param(
            [
                "account-notify away-notify batch cap-notify chghost "
                "draft/multiline=max-bytes=4096 echo-message extended-join "
                "invite-notify message-tags multi-prefix sasl=PLAIN,EXTERNAL "
                "server-time setname account-tag",
                "znc.in/playback znc.in/self-message",
            ],
            id="ergo-layout-supported-and-final-znc",
        ),
        pytest.param(
            [
                "account-notify away-notify chghost",
                "echo-message message-tags multi-prefix sasl server-time "
                "account-tag cap-notify",
            ],
            id="supported-caps-only-on-final-line",
        ),
        pytest.param(
            [
                "multi-prefix message-tags",
                "account-notify chghost",
                "sasl echo-message server-time account-tag cap-notify " "extended-join",
            ],
            id="sasl-on-a-later-line",
        ),
        pytest.param(
            [
                "echo-message message-tags multi-prefix sasl server-time "
                "account-tag cap-notify",
                "",
            ],
            id="empty-terminator-fragment",
        ),
    ],
)
async def test_multiline_cap_ls_302_negotiates_once_and_completes(
    tls_paths, cap_ls_lines
):
    """A 302 capability listing spread over lines must negotiate once.

    Stock pydle evaluates each ``CAP * LS`` line on its own, so a listing
    whose FIRST line offers nothing pydle wants ends negotiation (CAP END)
    before the later fragments arrive — registration then proceeds with no
    sasl and no echo-message, and the adapter refuses to connect on every
    server whose list spans several lines (lab-proven against ergo 2.7:
    ``CAP * LS * :account-notify ... sasl=PLAIN,EXTERNAL ...`` then
    ``CAP * LS :znc.in/playback znc.in/self-message``). The client
    accumulates the ``*`` fragments and evaluates the union once at the
    terminator: every supported capability ACKed, exactly one CAP REQ,
    exactly one CAP END, SASL completed.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        cap_ls_lines=cap_ls_lines,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        assert connection.healthy is True
        caps = connection._client._capabilities
        for name in (
            "sasl",
            "message-tags",
            "echo-message",
            "server-time",
            "account-tag",
            "cap-notify",
        ):
            assert caps.get(name) is True, (name, caps)
        requests = [
            line
            for line in instance.received
            if line.startswith("CAP REQ") or " CAP REQ " in line
        ]
        assert len(requests) == 1, instance.received
        ends = [line for line in instance.received if line == "CAP END"]
        assert len(ends) == 1, instance.received
        assert any(" 903 " in line for line in instance.sent)  # SASL completed
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_account_tag_is_requested_and_echo_populates_account(server, tls_paths):
    """account-tag is the eighth negotiated capability, and optional.

    Real ircds attach the ``account`` tag only when account-tag was
    negotiated (lab-proven against ergo: the echo then carries time and
    msgid but no account). pydle requests it whenever it is advertised
    (IRCv3.2Support.on_capability_account_tag_available); the adapter
    pins that and proves a server without it still connects, with
    ``account`` honestly absent from the inbound fact.
    """
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    caps = connection._client._capabilities
    assert caps.get("account-tag") is True
    requests = [
        line
        for line in server.received
        if line.startswith("CAP REQ") or " CAP REQ " in line
    ]
    assert len(requests) == 1 and "account-tag" in requests[0]
    await server.send_privmsg("#medre", "river", "tagged hello")
    lines = await recorder.wait(1)
    assert lines[0].account == "someone"
    await connection.close()


async def test_server_without_account_tag_still_connects(tls_paths):
    cert, key = tls_paths
    caps = (
        "sasl echo-message server-time message-tags multi-prefix "
        "extended-join cap-notify"
    )
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, recorder = make_connection(instance, tls_paths)
        await connection.open()
        assert connection.healthy is True
        assert connection.failed is False
        assert connection._client._capabilities.get("account-tag") is not True
        await instance.send_privmsg("#medre", "river", "untagged hello")
        lines = await recorder.wait(1)
        assert lines[0].account is None
        assert lines[0].msgid is not None  # message-tags still carried msgid
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_constructor_mapping_whitelists_pydle_kwargs(server, tls_paths):
    module = _load()
    config = make_config(
        server,
        nickname="medrebot",
        fallback_nicknames=("medrebot2",),
        sasl_mechanism="PLAIN",
        sasl_username="bridge",
        sasl_password="secret",
        tls_client_cert=tls_paths[0],
        tls_client_key=tls_paths[1],
    )
    connection = module.IrcClient(
        config, Recorder(), tls_context_factory=client_tls_context_factory(tls_paths[0])
    )
    client = connection._client
    # Every mapped kwarg landed on the real pydle attribute (a typo'd kwarg
    # would be logged and silently dropped by pydle, K B.1).
    assert client._nicknames == ["medrebot", "medrebot2"]
    assert client.sasl_mechanism == "PLAIN"
    assert client.sasl_username == "bridge"
    assert client.sasl_password == "secret"
    assert client.tls_client_cert == tls_paths[0]
    assert client.tls_client_cert_key == tls_paths[1]
    assert client._medre is connection
    assert type(client).RECONNECT_ON_ERROR is False
    assert client.READ_TIMEOUT == 300
    # Test-only knobs stay out of the production path.
    fast = module.IrcClient(config, Recorder(), read_timeout_seconds=0.5)
    assert fast._client.READ_TIMEOUT == 0.5
    unconfigured = module.IrcClient(
        make_config(server, sasl_username="", sasl_password=""), Recorder()
    )
    assert unconfigured._client.sasl_mechanism is None
    assert unconfigured._sasl_configured is False
    external = module.IrcClient(
        make_config(server, sasl_mechanism="EXTERNAL"), Recorder()
    )
    assert external._client.sasl_mechanism == "EXTERNAL"
    assert external._sasl_configured is True


# ---------------------------------------------------------------------------
# SASL failure matrix rows (permanent)
# ---------------------------------------------------------------------------


async def test_sasl_plain_failure_is_permanent_and_does_not_ping_pong(
    server, tls_paths
):
    connection, _ = make_connection(server, tls_paths, sasl_password="wrong")
    with pytest.raises(Exception, match=r"SASL authentication failed") as excinfo:
        await connection.open()
    assert excinfo.type.__name__ == "AdapterPermanentError"
    assert connection.failed is True
    assert connection.healthy is False
    # K R1: exactly one 904, zero AUTHENTICATE * aborts, no ping-pong.
    nines = [line for line in server.sent if " 904 " in line]
    assert len(nines) == 1
    assert server.abort_authenticate_count == 0
    await assert_no_leftover_tasks(server)


async def test_sasl_cap_nak_is_permanent(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        nak_caps={"sasl"},
        require_sasl=False,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        with pytest.raises(Exception, match="does not offer SASL") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert connection.failed is True
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_sasl_cap_not_offered_is_permanent(tls_paths):
    cert, key = tls_paths
    caps = "echo-message server-time message-tags multi-prefix extended-join account-tag cap-notify"
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        require_sasl=False,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        with pytest.raises(Exception, match="does not offer SASL") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert connection.failed is True
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_optional_capability_refusal_does_not_block_sasl(tls_paths):
    """A NAK of a combined CAP REQ names every requested capability.

    A server that accepts SASL but refuses one optional capability must
    NAK the whole combined request, ``sasl`` included (IRCv3 capability
    negotiation). The adapter re-requests SASL alone instead of reading
    that NAK as a SASL refusal; only a refusal of SASL by itself is
    permanent. The refused optional capability stays disabled and the
    connection registers.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        nak_caps={"echo-message"},
        require_sasl=False,
    )
    try:
        connection, recorder = make_connection(instance, tls_paths)
        await connection.open()
        assert connection.ready is True
        assert connection._client._capabilities.get("sasl") is True
        assert connection._client._capabilities.get("echo-message") is False
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_sasl_mechanism_mismatch_is_permanent(tls_paths):
    """K R7: the mismatch must fail fast, never stall registration."""
    cert, key = tls_paths
    caps = "sasl=EXTERNAL echo-message message-tags cap-notify"
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        require_sasl=True,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        with pytest.raises(Exception, match="SASL mechanism PLAIN") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# SASL EXTERNAL over TLS
# ---------------------------------------------------------------------------


async def test_sasl_external_success_with_client_certificate(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key, client_ca=cert)
    )
    try:
        connection, _ = make_connection(
            instance,
            tls_paths,
            sasl_mechanism="EXTERNAL",
            sasl_username="",
            sasl_password="",
            tls_client_cert=cert,
            tls_client_key=key,
        )
        await connection.open()
        assert connection.healthy is True
        assert connection._client._capabilities.get("sasl") is True
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_sasl_external_without_certificate_is_permanent(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key, client_ca=cert)
    )
    try:
        connection, _ = make_connection(
            instance,
            tls_paths,
            sasl_mechanism="EXTERNAL",
            sasl_username="",
            sasl_password="",
        )
        with pytest.raises(Exception, match=r"SASL authentication failed") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert connection.failed is True
        assert instance.abort_authenticate_count == 0
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# TLS and transport failure matrix rows
# ---------------------------------------------------------------------------


async def test_tls_verification_rejects_untrusted_certificate(server):
    """Production path (system store): the self-signed fake must be rejected."""
    module = _load()
    config = make_config(server)
    recorder = Recorder()
    connection = module.IrcClient(config, recorder)  # no injected factory
    with pytest.raises(
        Exception, match="TLS certificate verification failed"
    ) as excinfo:
        await connection.open()
    assert excinfo.type.__name__ == "AdapterPermanentError"
    assert connection.failed is True
    await assert_no_leftover_tasks(server)


async def test_tls_context_factory_allows_trusted_certificate(server, tls_paths):
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    assert connection.healthy is True
    ssl_object = connection._client.connection.writer.get_extra_info("ssl_object")
    assert ssl_object is not None
    await connection.close()


async def test_connect_refused_is_transient(tls_paths):
    cert, key = tls_paths
    gone = await FakeIrcServer.start(tls_context=build_server_tls_context(cert, key))
    port = gone.port
    await gone.stop()
    module = _load()
    connection = module.IrcClient(
        make_config(gone, port=port),
        Recorder(),
        tls_context_factory=client_tls_context_factory(cert),
    )
    with pytest.raises(Exception, match="IRC connection failed") as excinfo:
        await connection.open()
    assert excinfo.type.__name__ == "AdapterSendError"
    assert excinfo.value.transient is True
    assert connection.failed is False
    await assert_no_leftover_tasks(gone)


async def test_silent_server_times_out_open(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key), silent=True
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, connect_timeout_seconds=0.6),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        with pytest.raises(Exception, match="timed out before registration") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterSendError"
        assert excinfo.value.transient is True
        await asyncio.wait_for(connection.wait_closed(), 2)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Nickname fallback rows
# ---------------------------------------------------------------------------


async def test_nick_in_use_falls_back_to_next_nickname(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        taken_nicks={"medrebot"},
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, fallback_nicknames=("medrebot2",)),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        await connection.open()
        assert connection._client.nickname == "medrebot2"
        assert connection.healthy is True
        assert connection.failed is False
        await connection.close()
    finally:
        await instance.stop()


async def test_nick_exhaustion_is_permanent(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        taken_nicks={"medrebot", "medrebot2"},
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, fallback_nicknames=("medrebot2",)),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        with pytest.raises(
            Exception, match="no fallback nickname was accepted"
        ) as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert connection.failed is True
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# Inbound decoding
# ---------------------------------------------------------------------------


async def test_echo_tags_and_own_flag_decoded(server, tls_paths):
    from datetime import datetime

    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    await server.send_privmsg("#medre", "someone", "hello bridge")
    lines = await recorder.wait(1)
    line = lines[0]
    assert (line.channel, line.nick, line.text) == ("#medre", "someone", "hello bridge")
    assert line.user == "user" and line.host == "host"
    assert line.own is False and line.action is False
    assert isinstance(line.msgid, str) and line.msgid
    assert line.account == "someone"
    assert isinstance(line.timestamp, datetime)
    assert line.timestamp.tzinfo is not None
    # Own echo comes back as an ordinary PRIVMSG (K B.7) and is marked own.
    msgid = await connection.send(_outbound("#medre", "self echo probe"))
    assert isinstance(msgid, str) and msgid.startswith("msg-")
    own = [item for item in recorder.lines if item.own]
    assert own and own[0].text == "self echo probe"
    assert own[0].msgid == msgid
    await connection.close()


async def test_non_allowed_notice_and_action_filtering(server, tls_paths):
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    await server.send_privmsg("#other", "someone", "wrong channel")
    await server.send_line(":someone!user@host NOTICE #medre :a notice")
    await server.send_privmsg("#medre", "someone", "kept line")
    await server.send_line(":someone!user@host PRIVMSG #medre :\x01ACTION greets\x01")
    lines = await recorder.wait(2)
    assert [item.text for item in lines] == ["kept line", "\x01ACTION greets\x01"]
    assert lines[0].action is False
    assert lines[1].action is True
    await connection.close()


async def test_no_whois_amplification_on_foreign_speakers(server, tls_paths):
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    for index in range(3):
        await server.send_privmsg("#medre", f"speaker{index}", f"hi {index}")
    await recorder.wait(3)
    await wait_until(lambda: not connection._client._raw_tasks)
    await connection._client.rawmsg("PING", "whois-barrier")
    await wait_until(lambda: server.ping_count > 0)
    assert server.whois_count == 0
    await connection.close()


# ---------------------------------------------------------------------------
# send(): pace, budget, echo window
# ---------------------------------------------------------------------------


def _outbound(target: str, text: str):
    from medre.adapters.irc.protocols import OutboundLine

    return OutboundLine(target=target, text=text)


async def test_send_paces_two_lines(server, tls_paths):
    connection, _ = make_connection(server, tls_paths, send_pace_seconds=0.3)
    await connection.open()
    del server.received[:]
    del server.received_times[:]
    await connection.send(_outbound("#medre", "first"))
    first_sent = connection._last_send_at
    await connection.send(_outbound("#medre", "second"))
    privmsgs = [line for line in server.received if " PRIVMSG " in line]
    assert len(privmsgs) == 2
    assert first_sent is not None and connection._last_send_at is not None
    assert connection._last_send_at - first_sent >= 0.3
    await connection.close()


async def test_pace_starvation_fails_without_writing(server, tls_paths):
    connection, _ = make_connection(
        server, tls_paths, send_pace_seconds=0.5, send_timeout_seconds=0.1
    )
    await connection.open()
    await connection.send(_outbound("#medre", "goes out"))
    with pytest.raises(Exception, match="pace is starved") as excinfo:
        await connection.send(_outbound("#medre", "never written"))
    assert excinfo.type.__name__ == "AdapterSendError"
    assert excinfo.value.transient is True
    privmsgs = [line for line in server.received if " PRIVMSG " in line]
    assert len(privmsgs) == 1
    await connection.close()


async def test_send_returns_the_echo_id_when_the_drain_fails_after_it(
    server, tls_paths
):
    """A drain failure after the server echo is delivery evidence, not loss.

    The reader resolves the echo future while send() is still waiting for
    the write's drain. When that drain then fails, send() reports the
    recorded msgid — the server provably processed the line — instead of
    a transient failure that would make core retry and duplicate it.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    writer = connection._client.connection.writer
    original_drain = writer.drain

    async def failing_drain():
        pending = connection._pending_echoes[0] if connection._pending_echoes else None
        if pending is not None:
            await wait_until(lambda: pending.future.done(), timeout=4.0)
            if not pending.future.cancelled() and pending.future.result() is not None:
                raise OSError("drain failed after the echo")
        return await original_drain()

    writer.drain = failing_drain
    try:
        msgid = await connection.send(_outbound("#medre", "evidenced"))
        assert msgid is not None
    finally:
        writer.drain = original_drain
    await connection.close()
    await assert_no_leftover_tasks(server)


async def test_matched_echo_without_msgid_confirms_local_handoff(server, tls_paths):
    """An echo that arrived without a msgid is handoff evidence.

    An echo matching the correlation token resolves the wait even when
    the server sent no msgid. A socket loss signalled after that echo is
    not a lost write: send() reports the local handoff instead of the
    transient lost-before-echo failure that would make core retry.
    """
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(tls_paths[0], tls_paths[1]),
        suppress_echo=True,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        send_task = asyncio.ensure_future(
            connection.send(_outbound("#medre", "token only"))
        )
        await wait_until(lambda: connection._pending_echoes, timeout=4.0)
        pending = connection._pending_echoes[0]
        assert pending.token, "the write carried the correlation tag"
        # A matched echo without a msgid resolves the wait ...
        connection._resolve_pending_echo(
            pending.channel_key, pending.text, None, pending.token
        )
        await wait_until(lambda: pending.future.done(), timeout=4.0)
        # ... and a socket loss signalled afterwards must not turn the
        # delivered line into a retryable failure.
        connection._on_socket_gone()
        assert await send_task is None
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_send_returns_echo_msgid(server, tls_paths):
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    msgid = await connection.send(_outbound("#medre", "confirmed line"))
    assert isinstance(msgid, str) and msgid.startswith("msg-")
    echo = [line for line in server.sent if "PRIVMSG #medre :confirmed line" in line]
    assert len(echo) == 1 and "msgid=" in echo[0]
    await connection.close()


async def test_send_returns_none_without_echo(tls_paths):
    cert, key = tls_paths
    caps = (
        "sasl echo-message server-time message-tags multi-prefix extended-join "
        "account-tag cap-notify"
    )
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        suppress_echo=True,
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, echo_window_seconds=0.3),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        await connection.open()
        assert connection.healthy is True
        started = asyncio.get_running_loop().time()
        msgid = await connection.send(_outbound("#medre", "unconfirmed"))
        elapsed = asyncio.get_running_loop().time() - started
        assert msgid is None
        assert elapsed >= 0.3
        await connection.close()
    finally:
        await instance.stop()


async def test_send_refuses_ctcp_framed_body(server, tls_paths):
    """Outbound text opening with U+0001 would reach IRC as a CTCP request.

    The connection refuses CR, LF and NUL before any write; CTCP framing
    (U+0001) is refused the same way so a relay without a prefix cannot
    emit a PRIVMSG whose body receiving clients parse as ACTION, VERSION
    or another CTCP request instead of channel text.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    del server.received[:]
    with pytest.raises(AdapterPermanentError, match="control characters"):
        await connection.send(_outbound("#medre", "\x01VERSION\x01"))
    assert connection.failed is False  # per-delivery refusal, not fatal
    assert not [line for line in server.received if "PRIVMSG" in line]
    await connection.close()
    await assert_no_leftover_tasks(server)


async def test_send_refuses_oversize_body(server, tls_paths):
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    body = "x" * 600
    with pytest.raises(Exception, match="wire budget") as excinfo:
        await connection.send(_outbound("#medre", body))
    assert excinfo.type.__name__ == "AdapterPermanentError"
    assert not [line for line in server.received if "PRIVMSG" in line]
    await connection.close()


async def test_send_refuses_line_break_injection(server, tls_paths):
    """A CR/LF still reaching the connection is refused before any write.

    The renderer flattens line breaks before the byte arithmetic, so a
    rendered body is one safe line. The connection is the backstop behind
    that guarantee: it refuses — never rewrites — any body carrying CR, LF
    or NUL, because such bytes would let a bridged message inject a second
    IRC command (pydle's construct refuses them too, FORBIDDEN_CHARACTERS,
    rfc1459 protocol.py:55).
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    del server.received[:]
    for body in ("hello\r\nQUIT :injected", "nul\x00byte", "cr\rlf"):
        with pytest.raises(Exception) as excinfo:
            await connection.send(_outbound("#medre", body))
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert "control characters" in str(excinfo.value)
    assert server.received == []  # nothing was ever written
    assert connection.failed is False  # the refusal is per-delivery, not fatal
    result = await connection.send(_outbound("#medre", "still fine"))
    assert result is None or isinstance(result, str)
    await connection.close()


async def test_inbound_escapes_decode_once_and_stay_text(server, tls_paths):
    """Tag escapes unescape exactly once; backslash text is never a command.

    pydle applies the IRCv3 tag unescape table exactly once while parsing
    (tags.py TAG_CONVERSIONS, tags.py:66-77) and never to the message text;
    the decoded body reaches ``receive`` verbatim and nothing is
    re-interpreted as a command.
    """
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    await server.send_line(r":someone!user@host PRIVMSG #medre :literal \n stays")
    lines = await recorder.wait(1)
    assert lines[0].text == r"literal \n stays"
    await connection.close()


async def test_sync_receive_callback_is_supported(server, tls_paths, caplog):
    """The session's ingress hook is synchronous; awaiting it is a bug.

    The production session passes its sync ``_enqueue`` (a non-blocking
    queue put) as the receive callback. Awaiting a sync callable raises
    ``TypeError: object NoneType can't be used in 'await' expression`` and
    every inbound line used to be logged as "Failed to process inbound IRC
    line" — the enqueue side effect still happened, so the bug hid behind
    an error log. The client must accept sync callbacks silently.
    """
    module = _load()
    config = make_config(server)
    sent: list[object] = []

    def sync_receive(line) -> None:
        sent.append(line)

    connection = module.IrcClient(
        config,
        sync_receive,
        tls_context_factory=client_tls_context_factory(tls_paths[0]),
    )
    with caplog.at_level(logging.DEBUG):
        await connection.open()
        await server.send_privmsg("#medre", "river", "sync callback")
        await wait_until(lambda: len(sent) == 1)
        assert sent[0].text == "sync callback"
        assert sent[0].own is False
        await connection.send(_outbound("#medre", "own echo is fine too"))
        await wait_until(lambda: len(sent) == 2)
        assert sent[1].own is True
    failures = [
        record
        for record in caplog.records
        # The processing failure is logged at WARNING; filtering at ERROR
        # would let an unawaited sync callback pass this assertion
        # vacuously, because the callback already appended its line.
        if record.levelno >= logging.WARNING
        and "Failed to process inbound IRC line" in record.getMessage()
    ]
    assert failures == []
    await connection.close()


async def test_sasl_payload_never_reaches_the_debug_log(server, tls_paths, caplog):
    """pydle logs every outgoing line at DEBUG, credentials included.

    The SASL PLAIN response is the credential, base64-encoded — trivially
    decodable — so the client redacts AUTHENTICATE payload chunks in the
    log rendering while the wire bytes stay intact (the SASL exchange
    still succeeds).
    """
    config = make_config(server)
    connection, recorder = make_connection(server, tls_paths)
    blob = base64.b64encode(b"\x00bridge\x00" + config.sasl_password.encode()).decode()
    with caplog.at_level(logging.DEBUG):
        await connection.open()
    logged = [record.getMessage() for record in caplog.records]
    outgoing = [message for message in logged if message.startswith(">>")]
    assert outgoing, "the run must log outgoing lines to prove the redaction"
    for message in outgoing:
        assert blob not in message
    authenticate_lines = [message for message in outgoing if "AUTHENTICATE" in message]
    assert any("[redacted]" in message for message in authenticate_lines)
    # A PASS line would carry the credential verbatim; the rendering is
    # masked at the same single emission site (R2 P1-B).
    assert connection._client._redact_outgoing("PASS hunter2") == "PASS [redacted]"
    await connection.close()


async def test_echo_for_another_channel_never_confirms_a_send(server, tls_paths):
    """Echo correlation is per channel: an A-channel echo cannot confirm a
    send to B (suite-blind mutation found by R2: the channel check in
    `_resolve_pending_echo` could be removed with every test passing).
    """
    cert, key = tls_paths
    caps = (
        "sasl echo-message server-time message-tags multi-prefix extended-join "
        "account-tag cap-notify"
    )
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        suppress_echo=True,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        module = _load()
        config = make_config(instance, channels=("#alpha", "#beta"))
        connection = module.IrcClient(
            config,
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        await connection.open()
        send_task = asyncio.ensure_future(
            connection.send(_outbound("#beta", "correlate me"))
        )
        await wait_until(
            lambda: any("PRIVMSG #beta" in line for line in instance.received),
            timeout=4,
        )
        # The same body, echoed for the OTHER channel: must not confirm.
        tag = next(
            line.split(" ", 1)[0][1:]
            for line in instance.received
            if "PRIVMSG #beta" in line
        )
        await instance.send_line(
            f"@msgid=wrong;{tag} :medrebot!bridge@fake PRIVMSG #alpha :correlate me"
        )
        await asyncio.sleep(0.2)
        assert not send_task.done()
        # The matching beta echo confirms with the server's msgid.
        await instance.send_line(
            f"@msgid=iso-1;{tag} :medrebot!bridge@fake PRIVMSG #beta :correlate me"
        )
        msgid = await asyncio.wait_for(send_task, 4)
        assert msgid == "iso-1"
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_empty_body_is_refused_before_any_write(server, tls_paths):
    """An empty or blank body is refused permanently with nothing written
    (suite-blind mutation found by R2: removing the refusal passed every
    other test)."""
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    del server.received[:]
    for body in ("", "   "):
        with pytest.raises(Exception) as excinfo:
            await connection.send(_outbound("#medre", body))
        assert excinfo.type.__name__ == "AdapterPermanentError"
    assert server.received == []
    assert connection.failed is False
    await connection.close()


async def test_send_after_close_is_transient(server, tls_paths):
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    await connection.close()
    with pytest.raises(Exception, match="not available for sending") as excinfo:
        await connection.send(_outbound("#medre", "too late"))
    assert excinfo.type.__name__ == "AdapterSendError"
    assert excinfo.value.transient is True


# ---------------------------------------------------------------------------
# close(), wait_closed(), task hygiene
# ---------------------------------------------------------------------------


async def test_close_quits_idempotent_and_leaves_no_tasks(server, tls_paths):
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    await server.send_privmsg("#medre", "someone", "before close")
    await recorder.wait(1)
    await connection.close()
    assert server.received[-1].startswith("QUIT")
    await asyncio.wait_for(connection.wait_closed(), 2)
    assert connection.healthy is False
    await connection.close()  # idempotent
    await assert_no_leftover_tasks(server)


async def test_close_during_sasl_negotiation(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_challenge_delay=30.0,
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        open_task = asyncio.ensure_future(connection.open())
        await wait_until(lambda: "AUTHENTICATE PLAIN" in instance.received, timeout=5)
        await connection.close()
        with pytest.raises(AdapterSendError):
            await asyncio.wait_for(open_task, 5)
        await asyncio.wait_for(connection.wait_closed(), 2)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_close_during_connect(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key), silent=True
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, connect_timeout_seconds=1.0),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        open_task = asyncio.ensure_future(connection.open())
        await wait_until(lambda: instance.connections, timeout=5)
        await connection.close()  # arrives while connect/registration in flight
        with pytest.raises(AdapterSendError):
            await asyncio.wait_for(open_task, 5)
        await asyncio.wait_for(connection.wait_closed(), 2)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_cancelled_open_tears_down(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key), silent=True
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance, connect_timeout_seconds=10.0),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
        )
        open_task = asyncio.ensure_future(connection.open())
        await wait_until(lambda: instance.connections, timeout=5)
        open_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await open_task
        await connection.close()
        await asyncio.wait_for(connection.wait_closed(), 2)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_wait_closed_resolves_once_on_server_drop(server, tls_paths):
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    await server.drop_connection()
    await asyncio.wait_for(connection.wait_closed(), 3)
    await asyncio.wait_for(connection.wait_closed(), 0.2)
    assert connection.healthy is False
    # receive is never called after the socket is gone
    count = len(recorder.lines)
    await asyncio.sleep(0.2)
    assert len(recorder.lines) == count
    await connection.close()
    await assert_no_leftover_tasks(server)


async def test_ping_timeout_surfaces_closure(tls_paths):
    """K B.2 read-timeout row: PING probe, no reply, disconnect surfaces."""
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key)
    )
    try:
        module = _load()
        connection = module.IrcClient(
            make_config(instance),
            Recorder(),
            tls_context_factory=client_tls_context_factory(cert),
            read_timeout_seconds=0.4,
        )
        await connection.open()
        instance.silent = True  # PONG suppressed from now on
        started = asyncio.get_running_loop().time()
        await asyncio.wait_for(connection.wait_closed(), 5)
        elapsed = asyncio.get_running_loop().time() - started
        assert elapsed < 4.5
        assert instance.ping_count >= 1
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


# ---------------------------------------------------------------------------
# KICK rows
# ---------------------------------------------------------------------------


async def test_own_join_membership_is_recorded_before_sdk_dispatch(server, tls_paths):
    """Channel lines dispatched during the SDK's post-JOIN MODE write arrive.

    pydle's JOIN handler awaits its own ancillary MODE write before it
    calls on_join; under transport backpressure a channel PRIVMSG
    dispatched while that write is suspended would be dropped as
    unjoined. The raw layer records the authoritative membership before
    the SDK dispatch, so the line is admitted.
    """
    connection, recorder = make_connection(server, tls_paths)
    await connection.open()
    assert connection.ready is True
    mode_gate = asyncio.Event()
    attempted: list[bytes] = []
    original_send = connection._client.connection.send

    async def gated_send(data):
        if isinstance(data, bytes) and data.startswith(b"MODE"):
            attempted.append(data)
            await mode_gate.wait()
        return await original_send(data)

    connection._client.connection.send = gated_send
    try:
        await server.kick("#medre", reason="bounce")
        await wait_until(lambda: bool(attempted), timeout=4.0)
        # The rejoin JOIN is back and its MODE write is suspended: a line
        # dispatched in this window must still be admitted.
        await server.send_privmsg("#medre", "river", "during mode write")
        await wait_until(lambda: recorder.lines, timeout=4.0)
        assert recorder.lines[-1].text == "during mode write"
    finally:
        mode_gate.set()
        connection._client.connection.send = original_send
        await wait_until(lambda: connection._client.in_channel("#medre"), timeout=4.0)
        await connection.close()
        await assert_no_leftover_tasks(server)


async def test_permanent_open_failure_surfaces_before_cleanup_waits(tls_paths):
    """The typed refusal travels before the close path finishes.

    A refused final configured channel fails the open permanently while
    the connection is registered, so the close path still attempts QUIT.
    open() must raise the recorded AdapterPermanentError without waiting
    for that cleanup (QUIT grace, read-loop and socket graces), so the
    session reads the refusal inside its own deadline instead of a
    timeout. Cleanup itself still completes.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        refused_channels={"#medre": "473"},
        require_sasl=False,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        quit_gate = asyncio.Event()
        open_task = asyncio.ensure_future(connection.open())
        await wait_until(
            lambda: getattr(connection._client, "connection", None) is not None,
            timeout=4.0,
        )
        original_send = connection._client.connection.send

        async def hanging_quit_send(data):
            if isinstance(data, bytes) and data.startswith(b"QUIT"):
                await quit_gate.wait()
            return await original_send(data)

        connection._client.connection.send = hanging_quit_send
        try:
            with pytest.raises(AdapterPermanentError, match="refused all"):
                await asyncio.wait_for(asyncio.shield(open_task), 0.5)
        finally:
            quit_gate.set()
            connection._client.connection.send = original_send
        assert connection.failed is True
        await asyncio.wait_for(connection.wait_closed(), 5.0)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


@pytest.mark.parametrize("refusal_numeric", ["473", "474"])
async def test_kick_rejoins_once_then_refusal_degrades(
    server, tls_paths, refusal_numeric
):
    """One bounded rejoin per kick; a refusal numeric (invite-only 473 or
    ban 474) hands the channel to the bounded join retries."""
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    assert connection.healthy is True
    await server.kick("#medre", reason="first")
    await wait_until(lambda: server.join_attempts.get("#medre") == 2, timeout=4)
    await wait_until(lambda: connection.healthy, timeout=4)
    # Arm the refusal numeric: the next (single) rejoin attempt must fail
    # and hand the channel over to the bounded join retries.
    server.refused_channels["#medre"] = refusal_numeric
    await server.kick("#medre", reason="second")
    await wait_until(lambda: server.join_attempts.get("#medre") == 3, timeout=4)
    await asyncio.sleep(0.2)
    assert server.join_attempts["#medre"] == 3  # one bounded rejoin per kick
    assert connection.healthy is False
    assert connection.failed is False  # degraded, not permanent
    await connection.close()


# ---------------------------------------------------------------------------
# Suite-level leak proof
# ---------------------------------------------------------------------------


async def test_no_leftover_listening_sockets():
    """Every fake server fixture stopped: this process holds no listener."""
    await assert_no_leftover_tasks()
    ports = _own_listening_ports()
    assert not ports, f"listening sockets left open: {sorted(ports)}"


async def test_close_during_tls_handshake_is_bounded_and_clean(tls_paths):
    """close() during a stalled handshake returns inside any sane budget.

    R2 measured the pre-fix behaviour lingering about 9.7 seconds: the
    handshake holds the transport inside the SDK's connect coroutine,
    unreachable from close(). The client now tracks the connect task and
    close() cancels it, so the open surfaces a typed outcome, the socket
    is released, and no task is left behind.
    """
    import asyncio
    import time

    hello_seen = asyncio.Event()

    async def stalling_server(reader, writer):
        # Accept TCP, read the ClientHello, then hold until the peer
        # closes: the TLS handshake never completes.
        try:
            if await reader.read(1024):
                hello_seen.set()
            await reader.read(1024)
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(stalling_server, "127.0.0.1", 0)
    try:
        module = _load()
        config = make_config(
            type("Server", (), {"port": server.sockets[0].getsockname()[1]})(),
            connect_timeout_seconds=30.0,
        )
        connection = module.IrcClient(config, Recorder())
        open_task = asyncio.ensure_future(connection.open())
        await asyncio.wait_for(hello_seen.wait(), 4)
        started = time.monotonic()
        await asyncio.wait_for(connection.close(), 2.0)
        elapsed = time.monotonic() - started
        assert elapsed < 2.0, elapsed
        # The typed outcome is interpreter-dependent (3.11 surfaces the
        # cancelled SSL handshake as an empty OSError that open() maps to
        # its transport-failure wording); both are transient types.
        with pytest.raises(AdapterSendError, match="cancelled|connection failed"):
            await asyncio.wait_for(open_task, 2.0)
        await asyncio.wait_for(connection.wait_closed(), 2.0)
        tasks = [
            task for task in asyncio.all_tasks() if task is not asyncio.current_task()
        ]
        for _ in range(50):
            if not tasks:
                break
            await asyncio.sleep(0.02)
            tasks = [
                task
                for task in asyncio.all_tasks()
                if task is not asyncio.current_task()
            ]
        assert tasks == [], [task.get_name() for task in tasks]
    finally:
        server.close()
        await server.wait_closed()


# ---------------------------------------------------------------------------
# close() tolerates every ugly server teardown (real-ergo shutdown fix)
# ---------------------------------------------------------------------------


async def test_quit_answered_with_reset_still_closes_cleanly(tls_paths, caplog):
    """ergo answers QUIT with a TLS teardown that kills the reader.

    Real evidence (fix-T6VhP6 campaign): after the bridge's QUIT, the read
    task died with ssl.SSLError APPLICATION_DATA_AFTER_CLOSE_NOTIFY and
    close() re-raised it, so the session reported ABANDONED and stop()
    failed. A socket that is gone in an ugly way IS a successful close.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username="bridge",
        sasl_password="secret",
        rst_on_quit=True,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        with caplog.at_level(logging.DEBUG):
            await asyncio.wait_for(connection.close(), 5.0)
        await asyncio.wait_for(connection.wait_closed(), 2.0)
        assert connection._client._read_task.done()
        false_stories = [
            record.getMessage()
            for record in caplog.records
            if record.levelno >= logging.ERROR and "Giving up" in record.getMessage()
        ]
        assert false_stories == []
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_read_task_dead_with_exception_closes_cleanly(server, tls_paths, caplog):
    """A reader that already died with an exception before close() is absorbed.

    The pre-fix code returned early when the read task was already done and
    never retrieved its exception, leaving "Task exception was never
    retrieved" to surface later with no operator context. close() retrieves
    it and records the exception class.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()

    async def already_dead():
        raise ConnectionResetError("reader died before close")

    task = asyncio.ensure_future(already_dead())
    await wait_until(lambda: task.done(), timeout=4)
    original = connection._client._read_task
    connection._client._read_task = task
    try:
        with caplog.at_level(logging.DEBUG):
            await asyncio.wait_for(connection.close(), 5.0)
        absorbed = [
            record.getMessage()
            for record in caplog.records
            if "read task" in record.getMessage()
        ]
        assert any("ConnectionResetError" in message for message in absorbed)
        assert not any(
            "exception was never retrieved" in message for message in absorbed
        )
    finally:
        connection._client._read_task = original
    await asyncio.wait_for(connection.wait_closed(), 2.0)
    await assert_no_leftover_tasks(server)


async def test_join_before_registration_is_refused_by_the_fake(tls_paths):
    """The fake never grants membership before registration completes.

    A client that sends JOIN before SASL and CAP END complete must receive
    451 and no membership, so a client that skips authentication cannot
    satisfy healthy-state assertions through the fake.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        require_sasl=True,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            instance.port,
            ssl=client_tls_context_factory(tls_paths[0])(),
        )
        try:
            writer.write(b"JOIN #medre\r\n")
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), 4.0)
            assert line.startswith(b":fake 451"), line
            assert instance.join_attempts.get("#medre") is None
        finally:
            writer.write(b"QUIT\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_quit_write_failure_during_close_still_completes(tls_paths, caplog):
    """A QUIT write that fails with an OSError is still a bounded close.

    A transport abort does not guarantee the QUIT write itself raises —
    the client's reader can observe the loss first, in which case close()
    skips QUIT and the regression passes without exercising the failed
    write. The failure is injected at the QUIT write boundary, and the
    test requires the write to have been attempted and its failure to
    have reached the close path before the cleanup completes.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        quit_attempts: list[bytes] = []
        original_send = connection._client.connection.send

        async def failing_quit_send(data):
            if isinstance(data, bytes) and data.startswith(b"QUIT"):
                quit_attempts.append(data)
                raise OSError("the peer reset the connection mid-QUIT")
            return await original_send(data)

        connection._client.connection.send = failing_quit_send
        try:
            with caplog.at_level(logging.DEBUG):
                await asyncio.wait_for(connection.close(), 5.0)
        finally:
            connection._client.connection.send = original_send
        assert quit_attempts, "close() must attempt the QUIT write"
        absorbed = [
            record.getMessage()
            for record in caplog.records
            if "QUIT during close hit a dead socket" in record.getMessage()
        ]
        assert absorbed, "the injected failure must reach the close path"
        await asyncio.wait_for(connection.wait_closed(), 2.0)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_unexpected_drop_has_no_false_giveup_records(tls_paths, caplog):
    """pydle's disconnect narratives are false under session-owned reconnect.

    "Unexpected disconnect. Giving up." and "Encountered error on socket."
    claim the adapter gave up or would try pydle's own reconnect; the
    session owns replacement and logs its own bounded-reconnect WARNING.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        with caplog.at_level(logging.DEBUG):
            instance.abort_connection()
            await wait_until(lambda: connection._client._read_task.done(), timeout=4)
            await asyncio.wait_for(connection.close(), 5.0)
    finally:
        await connection.close()
        await instance.stop()
    false_stories = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
        and (
            "Giving up" in record.getMessage()
            or "Attempting to reconnect" in record.getMessage()
            or "Encountered error on socket" in record.getMessage()
        )
    ]
    assert false_stories == []


async def test_rpl_umodeis_does_not_log_unknown_command(server, tls_paths, caplog):
    """ergo answers pydle's own MODE query with 221 on every registration.

    pydle has no handler for the numeric and logs it at WARNING on every
    single registration; the adapter carries a no-op handler so the
    operator log stays quiet without hiding anything (the mode reply is
    pydle's own query answer, not network state the bridge needs).
    """
    connection, recorder = make_connection(server, tls_paths)
    with caplog.at_level(logging.INFO):
        await connection.open()
        await server.send_line(":fake 221 medrebot +Zi")
        # Elapsed time does not establish readiness: the 221 is provably
        # dispatched once a line sent after it has been processed, because
        # raw messages dispatch in wire order.
        await server.send_privmsg("#medre", "river", "after the mode reply")
        await recorder.wait(1)
    unknown = [
        record.getMessage()
        for record in caplog.records
        if "Unknown command" in record.getMessage()
    ]
    assert unknown == []
    await connection.close()


async def test_close_absorbs_an_exception_from_the_live_read_task(
    server, tls_paths, caplog
):
    """The ergo shape: the reader dies exactly while close() awaits it.

    Real traceback (campaign fix-T6VhP6): close() → _await_read_loop →
    wait_for(shield(read task)) re-raised the ssl.SSLError the read task
    died with, and the session could never reach STOPPED. The same await
    is exercised here with a genuinely live task that ends in an OSError
    subclass mid-close.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()

    async def doomed_reader():
        await asyncio.sleep(0.05)
        raise ConnectionResetError("RST after QUIT")

    task = asyncio.ensure_future(doomed_reader())
    original = connection._client._read_task
    connection._client._read_task = task
    try:
        with caplog.at_level(logging.DEBUG):
            await asyncio.wait_for(connection.close(), 5.0)
    finally:
        connection._client._read_task = original
    absorbed = [
        record.getMessage()
        for record in caplog.records
        if "read task" in record.getMessage()
    ]
    assert any("ConnectionResetError" in message for message in absorbed)
    assert "RST after QUIT" not in "".join(absorbed)  # class only, no payload
    await asyncio.wait_for(connection.wait_closed(), 2.0)


# ---------------------------------------------------------------------------
# Capability negotiation: the exact requested set (docs truth pin)
# ---------------------------------------------------------------------------

#: Everything pydle's feature mixins plus the adapter's own handlers ask
#: for when a server advertises it — the set real ergo 2.7.0 was asked
#: for and ACKed during the hardware qualification.
ALL_ADVERTISED = (
    "server-time cap-notify account-tag invite-notify message-tags sasl "
    "chghost extended-join away-notify userhost-in-names multi-prefix "
    "echo-message account-notify"
)

#: What the adapter itself uses for relaying (the capability list the
#: documentation names).
ADAPTER_USED = frozenset(
    {
        "sasl",
        "message-tags",
        "echo-message",
        "server-time",
        "account-tag",
        "multi-prefix",
        "extended-join",
        "cap-notify",
    }
)

#: The five extras pydle's stock feature mixins request; relaying does
#: not depend on any of them (the inbound decode path reads only channel
#: PRIVMSG messages plus the time/msgid/account tags).
PYDLE_MIXIN_EXTRAS = frozenset(
    {"account-notify", "away-notify", "chghost", "invite-notify", "userhost-in-names"}
)


async def test_requested_capability_set_is_pinned(tls_paths):
    """Pin the exact CAP REQ set so the docs cannot drift again.

    The adapter itself asks for eight capabilities; pydle's stock feature
    mixins add five more whenever the server advertises them. ergo 2.7.0
    ACKed all thirteen.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=ALL_ADVERTISED,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        requests = [line for line in instance.received if line.startswith("CAP REQ")]
        assert len(requests) == 1
        requested = frozenset(requests[0].split(":", 1)[1].split())
        assert requested == ADAPTER_USED | PYDLE_MIXIN_EXTRAS
        acked = connection._client._capabilities
        assert all(acked.get(name) is True for name in requested)
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_adapter_subset_request_when_server_offers_less(tls_paths):
    """A server advertising only the documented eight gets exactly those."""
    cert, key = tls_paths
    caps = "sasl echo-message server-time message-tags multi-prefix extended-join account-tag cap-notify"
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        advertised_caps=caps,
        sasl_username="bridge",
        sasl_password="secret",
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        requests = [line for line in instance.received if line.startswith("CAP REQ")]
        assert len(requests) == 1
        requested = frozenset(requests[0].split(":", 1)[1].split())
        assert requested == ADAPTER_USED
        await connection.close()
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


class _BlackHoleWriter:
    """A writer that accepts bytes but never drains and never closes."""

    def __init__(self) -> None:
        self.written: list[bytes] = []

    def write(self, data) -> None:
        self.written.append(bytes(data))

    async def drain(self) -> None:
        await asyncio.sleep(3600)

    def close(self) -> None:
        pass

    def is_closing(self) -> bool:
        return True

    async def wait_closed(self) -> None:
        await asyncio.sleep(3600)


async def test_close_bounds_a_black_holed_socket(server, tls_paths):
    """A stalled drain or a peer that never closes cannot extend the close.

    pydle's SEND_TIMEOUT is 30 s and StreamWriter.wait_closed waits for the
    peer to complete the TCP close: either could hold a stop past the
    session's five-second budget (N-2). Both awaits are bounded on the
    close path; the close finishes and the connection ends closed.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    stub = _BlackHoleWriter()
    original = connection._client.connection.writer
    connection._client.connection.writer = stub
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(connection.close(), 9.0)
    elapsed = loop.time() - started
    assert elapsed < 8.0, f"close took {elapsed:.2f}s with a black-holed socket"
    assert connection._closed_event.is_set()
    # The stub never sent a FIN: end the real socket so the server retires.
    connection._client.connection.writer = original
    original.close()
    try:
        await asyncio.wait_for(original.wait_closed(), 2.0)
    except TimeoutError:
        pass
    await assert_no_leftover_tasks(server)


class _DrainExplodingWriter:
    """A transport writer whose drain always fails, like a reset socket."""

    def __init__(self) -> None:
        self.written: list[bytes] = []

    def write(self, data) -> None:
        self.written.append(bytes(data))

    async def drain(self) -> None:
        raise ConnectionResetError("transport was reset")

    def close(self) -> None:
        pass

    def is_closing(self) -> bool:
        return True

    async def wait_closed(self) -> None:
        return None


async def test_drain_failure_after_the_write_fences_replay(server, tls_paths):
    """Bytes reached the transport; a failed drain cannot prove non-delivery."""
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    writer = _DrainExplodingWriter()
    original = connection._client.connection.writer
    connection._client.connection.writer = writer
    with pytest.raises(AdapterSendError, match="post-write outcome is unknown") as exc:
        await connection.send(_outbound("#medre", "uncertain"))
    assert exc.value.transient is False
    assert writer.written and b"PRIVMSG #medre" in writer.written[0]
    connection._client.connection.writer = original
    await connection.close()
    await assert_no_leftover_tasks(server)


async def test_synchronous_write_exception_fences_replay(server, tls_paths):
    """An exception inside write cannot prove the line was never sent."""

    class ExplodingWriter(_DrainExplodingWriter):
        def write(self, data):
            super().write(data)
            raise OSError("write failed after accepting bytes")

    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    writer = ExplodingWriter()
    original = connection._client.connection.writer
    connection._client.connection.writer = writer
    try:
        with pytest.raises(
            AdapterSendError, match="post-write outcome is unknown"
        ) as exc:
            await connection.send(_outbound("#medre", "uncertain"))
        assert exc.value.transient is False
        assert writer.written and b"PRIVMSG #medre" in writer.written[0]
    finally:
        connection._client.connection.writer = original
        await connection.close()
    await assert_no_leftover_tasks(server)


def _isupport(connection, line: str):
    """Feed one raw server line through the client's own parse path."""
    client = connection._client
    client.encoding = "utf-8"
    client._receive_buffer += line.encode("utf-8") + b"\r\n"
    assert client._has_message()
    return client._parse_message()


async def test_isupport_casemapping_ascii_is_accepted(server, tls_paths):
    """CASEMAPPING=ascii registers; the connection stays open.

    ergo 2.7.0 advertises ``CASEMAPPING=ascii``; the adapter supports
    RFC1459 and ASCII case mapping, so this ISUPPORT item must not fail
    the connection. The rest of the line keeps pydle's processing (the
    NETWORK record below is only set by pydle's own ISUPPORT handler).
    Adapter-side channel identity folds with RFC1459 rules regardless
    (``channel_key``): RFC1459 folding merges at least as much as an
    ASCII server does, so it stays the conservative choice.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection._client.on_raw(
        _isupport(
            connection,
            ":fake 005 medrebot CASEMAPPING=ascii NETWORK=FakeNet"
            " :are supported by this server",
        )
    )
    assert not connection.failed
    assert connection._client._isupport.get("CASEMAPPING") == "ascii"
    assert connection._client._case_mapping == "ascii"
    # Other ISUPPORT items on the same line are not lost.
    assert connection._client.network == "FakeNet"


async def test_isupport_casemapping_value_comparison_is_case_insensitive(
    server, tls_paths
):
    connection, _ = make_connection(server, tls_paths)
    await connection._client.on_raw(
        _isupport(
            connection,
            ":fake 005 medrebot CASEMAPPING=RFC1459 :are supported by this server",
        )
    )
    assert not connection.failed
    assert connection._client._isupport.get("CASEMAPPING") == "RFC1459"


async def test_isupport_without_casemapping_is_accepted(server, tls_paths):
    """No advertised CASEMAPPING keeps the RFC1459 default connection."""
    connection, _ = make_connection(server, tls_paths)
    await connection._client.on_raw(
        _isupport(
            connection,
            ":fake 005 medrebot NETWORK=FakeNet :are supported by this server",
        )
    )
    assert not connection.failed
    assert connection._client._isupport.get("NETWORK") == "FakeNet"


async def test_isupport_items_are_iterated_exactly_as_pydle_does(server, tls_paths):
    """Parity with pydle.features.isupport.on_raw_005: items are [1:-1].

    The final parameter of a 005 line is the trailing human note, never an
    item. Case-mapping text inside that note must neither fail the
    connection nor appear in pydle's ISUPPORT record; otherwise the
    adapter's acceptance decision and pydle's bookkeeping diverge on the
    same line.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection._client.on_raw(
        _isupport(
            connection,
            ":fake 005 medrebot NETWORK=FakeNet"
            " :CASEMAPPING=cp1252 appears only in the note",
        )
    )
    assert not connection.failed
    assert connection._client._isupport.get("NETWORK") == "FakeNet"
    assert "CASEMAPPING" not in connection._client._isupport


async def test_unsupported_casemapping_value_is_redacted_in_the_reason(tls_paths):
    """A credential echoed in CASEMAPPING never reaches the startup reason.

    The refusal redacts the log record; the AdapterPermanentError text
    travels to startup_reason() verbatim, so a server advertising a
    CASEMAPPING value built from the operator's SASL password must not
    expose it there either.
    """
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key),
        isupport_lines=["CASEMAPPING=secret NETWORK=FakeNet"],
        require_sasl=False,
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        with pytest.raises(Exception, match="CASEMAPPING") as excinfo:
            await connection.open()
        assert excinfo.type.__name__ == "AdapterPermanentError"
        assert "secret" not in str(excinfo.value)
        assert "[redacted]" in str(excinfo.value)
        await assert_no_leftover_tasks(instance)
    finally:
        await instance.stop()


async def test_isupport_unsupported_casemapping_refused_with_supported_set(
    server, tls_paths
):
    """A mapping outside {RFC1459, ASCII} fails open, naming the value."""
    connection, _ = make_connection(server, tls_paths)
    await connection._client.on_raw(
        _isupport(
            connection,
            ":fake 005 medrebot CASEMAPPING=cp1252 :are supported by this server",
        )
    )
    assert connection.failed
    wording = str(connection._failure).lower()
    assert "cp1252" in wording
    assert "rfc1459" in wording
    assert "ascii" in wording


async def test_server_error_line_kills_connection_without_false_records(
    server, tls_paths, caplog
):
    """The oper-KILL shape: the server sends ERROR and closes.

    On real ergo the KILL leg delivers `ERROR :Killed (...)` before the
    connection dies: pydle routes that to on_data_error, which logs
    "Encountered error on socket." at ERROR and then — after
    _reset_attributes swapped the logger — "Unexpected disconnect.
    Giving up." on the module logger. Both are false under session-owned
    reconnection; the adapter owns the server's reason instead: exactly
    one WARNING carrying the server's text.
    """
    connection, _ = make_connection(server, tls_paths)
    await connection.open()
    with caplog.at_level(logging.DEBUG):
        # ergo echoes the bridge's own QUIT line back first (it routes
        # through pydle's on_raw_quit as an EXPECTED disconnect), then
        # delivers the ERROR reason, then closes.
        await server.send_line(
            ":medrebot!bridge@fake QUIT :Killed (qualification test)"
        )
        await server.send_line("ERROR :Killed (qualification test)")
        await server.drop_connection()
        await wait_until(lambda: connection._client._read_task.done(), timeout=4)
        await asyncio.wait_for(connection.close(), 5.0)
    false_stories = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.ERROR
        and (
            "Giving up" in record.getMessage()
            or "Attempting to reconnect" in record.getMessage()
            or "Encountered error on socket" in record.getMessage()
        )
    ]
    assert false_stories == []
    reasons = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
        and "Killed (qualification test)" in record.getMessage()
    ]
    assert len(reasons) == 1, reasons
    await asyncio.wait_for(connection.wait_closed(), 2.0)
    await assert_no_leftover_tasks(server)


async def test_late_echo_never_confirms_a_later_identical_write(tls_paths):
    cert, key = tls_paths
    instance = await FakeIrcServer.start(
        tls_context=build_server_tls_context(cert, key), suppress_echo=True
    )
    try:
        connection, _ = make_connection(instance, tls_paths)
        await connection.open()
        assert await connection.send(_outbound("#medre", "same")) is None
        first = next(
            line.split(" ", 1)[0][1:]
            for line in instance.received
            if "PRIVMSG #medre" in line
        )
        task = asyncio.create_task(connection.send(_outbound("#medre", "same")))
        await wait_until(
            lambda: sum("PRIVMSG #medre" in line for line in instance.received) == 2
        )
        second = next(
            line.split(" ", 1)[0][1:]
            for line in reversed(instance.received)
            if "PRIVMSG #medre" in line
        )
        assert first != second
        await instance.send_line(
            f"@msgid=old;{first} :medrebot!bridge@fake PRIVMSG #medre :same"
        )
        await instance.send_line(
            f"@msgid=new;{second} :medrebot!bridge@fake PRIVMSG #medre :same"
        )
        assert await task == "new"
        assert not connection._pending_echoes
        await connection.close()
    finally:
        await instance.stop()
