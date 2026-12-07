"""Provider-owned test data; no imports from MEDRE's private test suite."""

import asyncio
import logging
from datetime import UTC, datetime

import pytest
from medre.core.contracts.adapter import AdapterContext
from medre.core.rendering.renderer import RenderingContext

from medre.adapters.irc.config import IrcConfig

NOW = datetime(2026, 12, 4, tzinfo=UTC)
SERVER = "irc.example.org"
CHANNEL = "#medre"


@pytest.fixture
def now():
    return NOW


@pytest.fixture
def config():
    return IrcConfig(
        "irc-test",
        server=SERVER,
        channels=(CHANNEL,),
        sasl_username="medre",
        sasl_password="test-only-secret",
    )


@pytest.fixture
def context():
    events = []

    async def publish(event):
        events.append(event)

    return AdapterContext(
        "irc-test",
        publish,
        logging.getLogger("irc-test"),
        lambda: NOW,
        asyncio.Event(),
    )


@pytest.fixture
def render_context():
    """RenderingContext factory pinned to the IRC test target."""

    def _make(**overrides):
        defaults = {
            "target_adapter": "irc-test",
            "target_platform": "irc",
            "delivery_strategy": "direct",
        }
        return RenderingContext(**{**defaults, **overrides})

    return _make
