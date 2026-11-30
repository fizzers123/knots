"""Edits of the baseline documents for the ``compliance`` domain tests."""

from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import baseline_documents, compile_compliance


def edited(name: str, old: str, new: str, *, count: int = 1) -> dict[str, bytes]:
    """The baseline documents with ``old`` replaced by ``new`` in document ``name``."""
    documents = baseline_documents()
    text = documents[name].decode()
    assert old in text, f"{old!r} not in {name}"
    documents[name] = text.replace(old, new, count).encode()
    return documents


def compiled_with(name: str, old: str, new: str, *, count: int = 1) -> CompiledCompliance:
    return compile_compliance(edited(name, old, new, count=count))


FINMA_INITIAL = "- { anchor: discovered, amount: 24, unit: hours }"
"""The only offset of FINMA's initial report (the first in ``regime-finma``)."""
