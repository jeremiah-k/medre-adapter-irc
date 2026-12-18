"""Capability declaration shared by real and fake IRC instances."""

from dataclasses import replace
from importlib.metadata import version

from medre.core.contracts import AdapterCapabilities

from .config import MAX_TEXT_BYTES_DEFAULT

VERSION = version("medre-adapter-irc")
CAPABILITIES = AdapterCapabilities(
    # No ratified relayable reply surface on IRC: core plans reply-bearing
    # events as ``fallback_text`` so the renderer degrades them to inline
    # context on the relayed line. Negotiated IRCv3 wire mapping stays a
    # separate, unimplemented surface.
    replies="fallback",
    reactions="unsupported",
    edits="unsupported",
    deletes="unsupported",
    direct_messages=False,
    channels=True,
    topic_rooms=False,
    max_text_bytes=MAX_TEXT_BYTES_DEFAULT,
    max_text_chars=None,
    threads="unsupported",
)


def effective_capabilities(max_text_bytes: int) -> AdapterCapabilities:
    """The shared profile carrying one configured outbound byte budget.

    ``IrcConfig.validate()`` bounds the budget to 50..440, so the copy
    always stays inside the wire ceiling. The static ``CAPABILITIES``
    profile carries the default budget and backs the fake.
    """
    return replace(CAPABILITIES, max_text_bytes=max_text_bytes)
