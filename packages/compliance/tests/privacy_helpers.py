"""Edits of the shipped ``breach`` document for the privacy tests (AN-012)."""

from pathlib import Path

from vibesoar_compliance.privacy.compiler import baseline_documents

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config/privacy"
GOLDEN = Path(__file__).resolve().parent / "golden" / "privacy-2026-11.snapshot"


def shipped() -> bytes:
    return baseline_documents()["breach"]


def edited(*pairs: tuple[str, str]) -> dict[str, bytes]:
    """The shipped document with each ``(old, new)`` replaced once (``old`` must be there)."""
    text = shipped().decode()
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new, 1)
    return {"breach": text.encode()}


def suite_files() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted((CONFIG / "tests").glob("*.yaml"))}
