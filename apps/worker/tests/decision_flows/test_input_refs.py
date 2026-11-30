"""LY-012: every decision records what it read as ids only (``decisions.input_refs``).

``decisions.request`` is the only place the worker writes a decision row, so every
decision the existing decision tests write carries its subject first (the scan below
keeps it so); the database tests check what is stored."""

import ast
import uuid
from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue

from vibesoar_contracts.decisions import MAX_INPUT_REFS
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import decisions

from .conftest import Sessions

NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)
WORKER_SRC = Path(decisions.__file__).resolve().parents[1]
SIGNAL = "signal:6f1d3c52-8a47-4e0b-9c2d-1b5e7a9f3d64"


def test_the_subject_comes_first_then_every_id_of_the_context_sorted() -> None:
    context: dict[str, JsonValue] = {
        "user": "user:jmeier",
        "nested": {"devices": ["device:laptop-zh-0412", "device:fs-zh01"], "n": 3},
        "signals": [SIGNAL, SIGNAL],
        "subjectAgain": "ticket:SEC-INC-48213",
    }
    assert decisions.input_refs("ticket:SEC-INC-48213", context) == [
        "ticket:SEC-INC-48213",
        "device:fs-zh01",
        "device:laptop-zh-0412",
        SIGNAL,
        "user:jmeier",
    ]


def test_values_never_become_refs() -> None:
    """A path with a slash is not an id, and a kind of one letter is no ``InputRef``."""
    context: dict[str, JsonValue] = {
        "title": "Credential stealer on LAPTOP-ZH-0412",
        "mail": "jana.meier@privatbank.example",
        "path": "file:C:/Users/jmeier/invoice.zip",
        "spaced": "user:j meier",
        "shortKind": "u:jmeier",
        "score": 72,
        "flag": True,
    }
    assert decisions.input_refs("user:jmeier", context) == ["user:jmeier"]


def test_at_most_64_refs() -> None:
    context: dict[str, JsonValue] = {"users": [f"user:u{i:04d}" for i in range(200)]}
    refs = decisions.input_refs("ticket:SEC-INC-48213", context)
    assert len(refs) == MAX_INPUT_REFS
    assert refs[0] == "ticket:SEC-INC-48213"
    assert len(set(refs)) == len(refs)


async def _stored(owner: Sessions, decision_id: uuid.UUID) -> list[str]:
    async with owner() as session, session.begin():
        row = await session.get(db.Decision, decision_id, populate_existing=True)
        assert row is not None
        return list(row.input_refs)


async def test_request_stores_the_refs_with_the_row(sessions: Sessions, owner: Sessions) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        decision_id = await decisions.request(
            session,
            DecisionPoint.SAMPLE_SCORE,
            "user:jmeier",
            {"n": 3, "devices": ["device:laptop-zh-0412"]},
            now=NOW,
        )
    assert await _stored(owner, decision_id) == ["user:jmeier", "device:laptop-zh-0412"]


async def test_a_reused_pending_request_keeps_the_refs_of_its_first_request(
    sessions: Sessions, owner: Sessions
) -> None:
    """``input_refs`` are written at insert only (migration 0021): a reused pending row
    keeps its first refs, and the subject is always among them."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        first = await decisions.request(
            session, DecisionPoint.SAMPLE_SCORE, "user:jmeier", {"n": 1}, now=NOW
        )
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        again = await decisions.request(
            session,
            DecisionPoint.SAMPLE_SCORE,
            "user:jmeier",
            {"n": 2, "device": "device:laptop-zh-0412"},
            now=NOW,
        )
    assert again == first
    assert await _stored(owner, first) == ["user:jmeier"]


def test_request_is_the_only_writer_of_decision_rows_and_always_passes_the_refs() -> None:
    writers: list[str] = []
    for path in sorted(WORKER_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "Decision":
                owner = func.value
                if isinstance(owner, ast.Name) and owner.id == "db":
                    keywords = {k.arg for k in node.keywords}
                    writers.append(f"{path.name}:{'input_refs' in keywords}")
    assert writers == ["decisions.py:True"]
