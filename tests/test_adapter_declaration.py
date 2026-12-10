import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "src/medre/adapters/irc/plugin.py"


def test_registration_declares_the_api_version_literally():
    """The spec declares the literal API generation instead of the core constant."""
    module = ast.parse(PLUGIN.read_text(encoding="utf-8"))
    spec_call = next(
        node
        for node in ast.walk(module)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "AdapterSpec"
    )
    declaration = next(
        keyword.value for keyword in spec_call.keywords if keyword.arg == "api_version"
    )
    assert isinstance(declaration, ast.Constant)
    assert type(declaration.value) is int
    assert declaration.value == 1
    imported = [
        alias.name
        for node in ast.walk(module)
        if isinstance(node, ast.ImportFrom) and node.module == "medre.adapter_spec"
        for alias in node.names
    ]
    assert "ADAPTER_API_VERSION" not in imported
    assert not any(
        (isinstance(node, ast.Name) and node.id == "ADAPTER_API_VERSION")
        or (isinstance(node, ast.Attribute) and node.attr == "ADAPTER_API_VERSION")
        for node in ast.walk(module)
    )
