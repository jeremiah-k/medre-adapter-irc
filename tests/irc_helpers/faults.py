"""Deterministic client-side fault injection for the IRC outcome fixtures.

The seams here wrap the live transport objects the real client already
holds — the pydle connection's ``StreamWriter`` and the client's ``rawmsg``
entry — so a fixture can place a fault exactly at one boundary of the
native write (before the write, inside the write, inside the drain) and
release it at a chosen instant. Everything is plain asyncio/stdlib: this
module never imports the adapter or pydle, keeping the helper package
importable without the SDK.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

__all__ = [
    "FaultedWriter",
    "WriteGate",
]


class FaultedWriter:
    """StreamWriter stand-in wrapping the live writer with injected faults.

    ``write`` always records the bytes and delegates to the real writer
    first — once the native write is invoked, a fault cannot retroactively
    prove no bytes reached the socket — and then raises ``fail_write()``.
    ``drain`` waits for ``gate`` (an optional future the fixture resolves),
    raises ``fail_drain()`` when set, and otherwise delegates. Every other
    attribute (``transport``, ``close``, ``is_closing``, ``wait_closed``)
    reaches the wrapped writer unchanged.
    """

    def __init__(
        self,
        writer: object,
        *,
        fail_write: Callable[[], Exception] | None = None,
        fail_drain: Callable[[], Exception] | None = None,
        gate: asyncio.Future[None] | None = None,
    ) -> None:
        self.writer = writer
        self.fail_write = fail_write
        self.fail_drain = fail_drain
        self.gate = gate
        self.written: list[bytes] = []

    def write(self, data) -> None:
        self.written.append(bytes(data))
        self.writer.write(data)
        if self.fail_write is not None:
            raise self.fail_write()

    async def drain(self) -> None:
        if self.gate is not None and not self.gate.done():
            await self.gate
        if self.fail_drain is not None:
            raise self.fail_drain()
        await self.writer.drain()

    def __getattr__(self, name: str):
        return getattr(self.writer, name)


class WriteGate:
    """Hold the first PRIVMSG write closed until the fixture releases it.

    The gate wraps the pydle client's ``rawmsg`` entry, so cancellation can
    be delivered at the boundary immediately before the transport write —
    a point the production code path otherwise suspends on too briefly to
    aim at. Only the first PRIVMSG is gated; later writes pass straight
    through, letting a fixture prove the connection still works after the
    cancelled attempt.
    """

    def __init__(self, client: object) -> None:
        self.gate = asyncio.Event()
        self.armed = True
        self._client = client
        self._original = client.rawmsg
        client.rawmsg = self._rawmsg  # type: ignore[method-assign]

    async def _rawmsg(self, message, *params, **kwargs):
        if self.armed and message == "PRIVMSG":
            self.armed = False
            await self.gate.wait()
        return await self._original(message, *params, **kwargs)

    def release(self) -> None:
        self.gate.set()
