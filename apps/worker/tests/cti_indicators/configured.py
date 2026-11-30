"""The ``connectors`` versions the AN-038 tests put in force: demo version 2 as shipped
(``taxii-cti`` instance ``cti-mock``) and variants of its ``taxii-cti`` instance (synthetic
values only)."""

from collections.abc import Callable
from pathlib import Path
from typing import Final

from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import compile_connectors

ROOT: Final = Path(__file__).resolve().parents[4]
DEMO_V2: Final = ROOT / "config" / "connectors" / "demo-v2"


def demo_v2(*replacements: tuple[str, str]) -> CompiledConnectors:
    """Demo version 2 of ``connectors``, each ``old`` text (exactly once) replaced."""
    documents: dict[str, bytes] = {}
    for path in sorted(DEMO_V2.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        if path.stem == "instances":
            for old, new in replacements:
                assert text.count(old) == 1, old
                text = text.replace(old, new)
        documents[path.stem] = text.encode("utf-8")
    return compile_connectors(documents)


def in_force(compiled: CompiledConnectors | None) -> Callable[[], CompiledConnectors | None]:
    return lambda: compiled
