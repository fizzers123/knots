"""Shared fixtures of the content tests: ADR 0018 section 4's examples as files.

``defender-xdr-v1.yaml`` and ``defender-xdr-v2.yaml`` are the source examples, the
``defender-endpoint`` ones the declarative actions (v1) and the script (v2). Every refusal
test starts from one of them and changes one piece of text (``variant``). All data is
synthetic.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import Compilation, compile_definition

FIXTURES = Path(__file__).parent / "fixtures"
SCRIPT_TEST = b'"""The unit test of endpoint.isolate (replayed responses, CN-023)."""\n'

Text = Callable[[str], bytes]
Compile = Callable[[str], Compilation]


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


def _text(name: str) -> bytes:
    return (FIXTURES / f"{name}.yaml").read_bytes()


@pytest.fixture
def fixture_text() -> Text:
    """``fixture_text(name)``: the bytes of ``fixtures/<name>.yaml``."""
    return _text


@pytest.fixture
def scripts() -> dict[str, bytes]:
    """The folder's ``actions/*.py`` for ``defender-endpoint-v2``."""
    return {
        "actions/endpoint_isolate.py": (FIXTURES / "endpoint_isolate.py.txt").read_bytes(),
        "actions/test_endpoint_isolate.py": SCRIPT_TEST,
    }


@pytest.fixture
def variant() -> Variant:
    """``variant(name, old, new, [old, new, ...])``: the fixture with each ``old`` text
    (which must occur exactly once) replaced by ``new``."""

    def make(name: str, *replacements: str) -> bytes:
        text = _text(name).decode("utf-8")
        assert len(replacements) % 2 == 0
        for old, new in zip(replacements[::2], replacements[1::2], strict=True):
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        return text.encode("utf-8")

    return make


@pytest.fixture
def compiled(scripts: dict[str, bytes]) -> Compile:
    """``compiled(name)``: the fixture compiled (with the scripts of v2)."""

    def make(name: str) -> Compilation:
        return compile_definition(_text(name), scripts=scripts)

    return make
