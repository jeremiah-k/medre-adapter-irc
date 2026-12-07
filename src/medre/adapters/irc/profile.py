"""Capability declaration shared by real and fake IRC instances."""

from importlib.metadata import version

from medre.core.contracts import AdapterCapabilities

VERSION = version("medre-adapter-irc")
CAPABILITIES = AdapterCapabilities(
    replies="unsupported",
    reactions="unsupported",
    edits="unsupported",
    deletes="unsupported",
    direct_messages=False,
    channels=True,
    topic_rooms=False,
    max_text_bytes=440,
    max_text_chars=None,
    threads="unsupported",
)
