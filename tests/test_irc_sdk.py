"""SDK-pin discipline for the installed distribution (``sdk`` lane only).

Mirrors telegram's sdk-marker discipline: the module imports only SDK-free
surfaces at the top level (the SDK contract tooling reads installed
metadata), and everything here runs only where the wheel and its pinned
SDK are installed.
"""

import pytest

pytestmark = pytest.mark.sdk


def test_declared_sdk_pins_name_pydle():
    pytest.importorskip("packaging")
    from medre.testing.sdk_contract import declared_sdk_pins

    pins = declared_sdk_pins("medre-adapter-irc")
    assert set(pins) == {"pydle"}, pins
    assert pins["pydle"].version == "1.2.0"
    assert pins["pydle"].specifier == ""


def test_installed_sdk_satisfies_the_declared_pins():
    pytest.importorskip("packaging")
    from medre.testing.sdk_contract import assert_installed_sdk_pins

    assert_installed_sdk_pins("medre-adapter-irc", ["pydle"])
