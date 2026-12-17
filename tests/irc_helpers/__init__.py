"""Loopback fake IRC server and drivers for the IRC client tests.

Importing this package never imports the adapter or pydle; it is plain
asyncio/stdlib test infrastructure used only by the ``sdk`` lane.
"""

from .faults import FaultedWriter, WriteGate
from .server import (
    DEFAULT_ADVERTISED_CAPS,
    FakeIrcServer,
    build_server_tls_context,
    generate_certificate,
    openssl_available,
)

__all__ = [
    "client_privmsg_lines",
    "DEFAULT_ADVERTISED_CAPS",
    "FaultedWriter",
    "FakeIrcServer",
    "WriteGate",
    "build_server_tls_context",
    "client_tls_context_factory",
    "generate_certificate",
    "openssl_available",
    "silence_wire_logging",
    "wait_until",
]


def silence_wire_logging() -> None:
    """Silence the SDK's wire chatter for the suite.

    pydle logs wire lines on the ``pydle.client`` logger before
    registration and on a per-server logger named after the client class
    afterwards (measured: ``_MedreClient:<host>``); a level set on
    ``pydle`` alone never matches the runtime logger. This silences both
    families, including every per-server logger that exists so far. A
    test that must INSPECT the wire records lowers the level itself (the
    redaction proof does).
    """
    import logging

    logging.getLogger("pydle").setLevel(logging.CRITICAL)
    logging.getLogger("pydle.client").setLevel(logging.CRITICAL)
    manager = logging.root.manager
    for name in list(manager.loggerDict):
        if name.startswith("pydle") or name.startswith("_MedreClient"):
            logging.getLogger(name).setLevel(logging.CRITICAL)


def client_tls_context_factory(cert_path: str):
    """Return a factory building a client TLS context that trusts *cert_path*.

    The adapter's TLS always verifies (``tls_verify=True`` against the
    system store in production); the factory seam lets the tests trust the
    throwaway self-signed certificate of the fake server instead.
    """
    import ssl

    def factory() -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cert_path)
        return context

    return factory


async def wait_until(
    predicate, *, timeout: float = 5.0, interval: float = 0.02
) -> None:
    """Await until *predicate* is truthy, polling on the running loop.

    Deterministic alternative to fixed sleeps: the predicate is evaluated as
    soon as the loop schedules the poll, so tests stay fast without racing.
    """
    import asyncio
    import time

    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("condition was not met in time")
        await asyncio.sleep(interval)


def client_privmsg_lines(server) -> list[str]:
    """Wire lines the CLIENT sent as PRIVMSG (server echoes carry a prefix)."""
    found = []
    for line in server.received:
        rest = line.partition(" ")[2] if line.startswith("@") else line
        if rest.startswith("PRIVMSG"):
            found.append(line)
    return found
