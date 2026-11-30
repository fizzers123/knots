"""``lint_results``: the findings of a content item per content hash and rule set.

The sync writes them (:func:`record_sync`); the gate and the report read them
(:func:`findings_for`) and lint again, and record, when no result exists for the rule set
in force (a KNOTS release or a bank rule set changed it). A result is written once (the
table refuses updates); a second writer of the same result is ignored.
"""

import asyncio
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from knots.lint import Finding
from pydantic import JsonValue, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.content_lint import engine
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.rules import ActiveRules
from vibesoar_contracts.lint import (
    LOCATION_PATTERN,
    MAX_FINDINGS,
    MAX_LINT_TEXT,
    LintFinding,
    LintSeverity,
)
from vibesoar_db import models as db

_FINDINGS: Final = TypeAdapter(list[dict[str, JsonValue]])
_LOCATION: Final = re.compile(LOCATION_PATTERN)


def location_key(key: str) -> str:
    """The engine's location key as a waiver names it; a key the contract cannot carry (a
    metadata path with characters outside printable ASCII, or too long) is its digest."""
    if _LOCATION.match(key):
        return key
    return "loc-" + hashlib.sha256(key.encode()).hexdigest()[:40]


@dataclass(frozen=True)
class Stored:
    """The findings of one content item, and whether ruff's warnings are among them."""

    item: LintInput
    findings: tuple[LintFinding, ...]
    ruff_ran: bool


def _text(value: JsonValue) -> str:
    return value[:MAX_LINT_TEXT] if isinstance(value, str) else ""


def _int(value: JsonValue, low: int) -> int | None:
    return value if isinstance(value, int) and value >= low else None


def finding_of(item: LintInput, raw: dict[str, JsonValue]) -> LintFinding | None:
    """A stored finding as the contract carries it, or ``None`` when it does not read
    (never shown, and the gate fails closed on the item: :func:`findings_for`)."""
    try:
        return LintFinding(
            content_kind=item.kind,
            content_sha256=item.sha256,
            content_path=item.path,
            rule_id=_text(raw.get("ruleId")),
            severity=LintSeverity(_text(raw.get("severity"))),
            title=_text(raw.get("title")),
            location=location_key(_text(raw.get("location")) or "file"),
            cell=_int(raw.get("cell"), 0),
            line=_int(raw.get("line"), 1),
            message=_text(raw.get("message")),
            fix=_text(raw.get("fix")),
            example=_text(raw.get("example")),
            alias=(a if isinstance(a := raw.get("alias"), str) and len(a) <= 64 else None),
            waivable=raw.get("waivable") is True,
        )
    except (ValueError, ValidationError):
        return None


async def _row(session: AsyncSession, item: LintInput, rules_sha256: str) -> db.LintResult | None:
    return await session.scalar(
        select(db.LintResult).where(
            db.LintResult.content_kind == item.kind.value,
            db.LintResult.content_sha256 == item.sha256,
            db.LintResult.rules_sha256 == rules_sha256,
        )
    )


async def _record(
    session: AsyncSession,
    item: LintInput,
    rules_sha256: str,
    found: Sequence[Finding],
    ruff_ran: bool,
    now: datetime,
) -> None:
    """Insert once; a concurrent writer or a refusal of the write leaves the read intact."""
    statement = (
        insert(db.LintResult)
        .values(
            content_kind=item.kind.value,
            content_sha256=item.sha256,
            rules_sha256=rules_sha256,
            findings=[f.to_json() for f in found],
            ruff_ran=ruff_ran,
            linted_at=now,
        )
        .on_conflict_do_nothing()
    )
    savepoint = await session.begin_nested()
    try:
        await session.execute(statement)
    except DBAPIError:
        await savepoint.rollback()
        return
    await savepoint.commit()


def _parsed(item: LintInput, raw: Sequence[object]) -> tuple[LintFinding, ...] | None:
    try:
        values = _FINDINGS.validate_python(list(raw))
    except ValidationError:
        return None
    found = [finding_of(item, v) for v in values[:MAX_FINDINGS]]
    if any(f is None for f in found):
        return None
    return tuple(f for f in found if f is not None)


async def findings_for(
    session: AsyncSession,
    items: Sequence[LintInput],
    rules: ActiveRules,
    now: datetime,
    *,
    ruff: Path | None = None,
) -> list[Stored] | None:
    """The findings of every item under ``rules``: stored, or linted now and stored.
    ``None`` when a stored result does not read (fail closed)."""
    out: list[Stored] = []
    for item in items:
        row = await _row(session, item, rules.sha256)
        if row is not None:
            parsed = _parsed(item, row.findings)
            if parsed is None:
                return None
            out.append(Stored(item, parsed, row.ruff_ran))
            continue
        found, ran = await asyncio.to_thread(engine.run, item, rules.extra, ruff)
        await _record(session, item, rules.sha256, found, ran, now)
        parsed = _parsed(item, [f.to_json() for f in found])
        if parsed is None:
            return None
        out.append(Stored(item, parsed, ran))
    return out


async def record_sync(
    session: AsyncSession, items: Sequence[LintInput], rules: ActiveRules, now: datetime
) -> None:
    """The sync: lint every new item with the display rules (and ruff where it exists)."""
    if not items:
        return
    ruff = await asyncio.to_thread(engine.ruff_binary)
    await findings_for(session, items, rules, now, ruff=ruff)


__all__ = ["Stored", "finding_of", "findings_for", "location_key", "record_sync"]
