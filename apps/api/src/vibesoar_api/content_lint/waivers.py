"""``lint_waivers``: the rows of a version, their facts for the policy and their views.

The reason and the decision note are Markdown, stored as given (the contract trims and
bounds them) and rendered with ``vibesoar_markdown.render`` (markdown-it with HTML disabled,
then nh3) for every answer; the web sanitises the HTML again. They are never logged and
never in an audit record: the record has their SHA-256 (as the read shadow waiver of
AN-048, ``vibesoar_api.notebooks.waivers``).
"""

import hashlib
from collections.abc import Sequence
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.lint import LintSubjectKind, LintWaiver
from vibesoar_contracts.notebooks import MAX_WAIVERS, ShadowWaiverStatus
from vibesoar_db import models as db
from vibesoar_markdown import deny_all, render
from vibesoar_policy.lint import LintFacts, LintWaiverFacts, waiver_binds, waiver_expired

ROWS: Final = MAX_WAIVERS


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


async def rows(session: AsyncSession, version_ref: str) -> list[db.LintWaiver]:
    """The version row's waivers, newest first."""
    return list(
        await session.scalars(
            select(db.LintWaiver)
            .where(db.LintWaiver.version_ref == version_ref)
            .order_by(db.LintWaiver.requested_at.desc(), db.LintWaiver.id.desc())
            .limit(ROWS)
            .execution_options(populate_existing=True)
        )
    )


def facts_of(row: db.LintWaiver) -> LintWaiverFacts:
    return LintWaiverFacts(
        waiver_id=str(row.id),
        status=ShadowWaiverStatus(row.status),
        version_ref=row.version_ref,
        content_sha256=row.content_sha256,
        rule_id=row.rule_id,
        location=row.location,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        expires_at=row.expires_at,
        decided_by=row.decided_by,
        decided_at=row.decided_at,
    )


def all_facts(found: Sequence[db.LintWaiver]) -> tuple[LintWaiverFacts, ...]:
    return tuple(facts_of(r) for r in found)


def view(row: db.LintWaiver, facts: LintFacts | None) -> LintWaiver:
    """The waiver as the routes answer it: the texts rendered sanitised (NFR-11)."""
    waiver = facts_of(row)
    binding = (
        facts is not None
        and facts.available
        and waiver_binds(facts, waiver)
        and not waiver_expired(waiver, facts.evaluated_at)
    )
    return LintWaiver(
        id=str(row.id),
        subject_kind=LintSubjectKind(row.subject_kind),
        subject_id=row.subject_id,
        version=row.version,
        content_sha256=row.content_sha256,
        rule_id=row.rule_id,
        location=row.location,
        status=ShadowWaiverStatus(row.status),
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        expires_at=row.expires_at,
        reason=row.reason,
        reason_html=render(row.reason, deny_all),
        decided_by=row.decided_by,
        decided_at=row.decided_at,
        decision_note=row.decision_note,
        decision_note_html=render(row.decision_note, deny_all) if row.decision_note else "",
        binding=binding,
    )


__all__ = ["all_facts", "facts_of", "rows", "sha256", "view"]
