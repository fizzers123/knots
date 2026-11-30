"""The suppressions' reads (FT-030 step 2b, ADR 0025 S4, S5): lists, one record, its
matches, and the evidence report for internal audit.

A suppression is read by whoever may read its creating ticket's suppressions
(``suppression.read``: the ticket's team, a SOC lead, an auditor) or decide them
(``suppression.approve``); the database adds row level security following the creating
ticket, and caps each match by its classification. Lists filter per row and never say
what they left out. The evidence report writes one audit record per read
(``suppression.evidence_read``, no activity entry: it has no single ticket) and commits it
before the answer leaves (VS-012 M2).
"""

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions.lifecycle import load, may_see
from vibesoar_api.suppressions.records import (
    approval_view,
    match_day_view,
    match_view,
    revision_view,
    to_contract,
)
from vibesoar_api.tickets import service as tickets
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ApprovalSubjectType, Classification, ErrorCode
from vibesoar_contracts.suppressions import (
    CONTEXT_DAYS,
    MAX_CONTEXT_ITEMS,
    Suppression,
    SuppressionApprovalView,
    SuppressionContext,
    SuppressionContextItem,
    SuppressionContextQuery,
    SuppressionDetail,
    SuppressionEvidence,
    SuppressionEvidenceItem,
    SuppressionEvidenceQuery,
    SuppressionMatchOutcome,
    SuppressionMatchQuery,
    SuppressionMatchRecord,
    SuppressionQuery,
    SuppressionState,
)
from vibesoar_db import models as db
from vibesoar_policy import Action, Resource, ResourceKind, can

BATCH: Final = 200
MAX_EVIDENCE: Final = 1000
EVIDENCE_READ: Final = "suppression.evidence_read"
MAX_CONTEXT_ENTITIES: Final = 50
"""The entities of a work item's signals the context looks up (the first, sorted)."""


def _offset(cursor: str | None) -> int:
    if cursor is None:
        return 0
    if not cursor.isdigit() or len(cursor) > 9:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Unknown cursor")
    return int(cursor)


async def list_suppressions(
    session: AsyncSession, principal: Principal, query: SuppressionQuery, now: datetime
) -> Page[Suppression]:
    statement = select(db.Suppression).order_by(
        db.Suppression.created_at.desc(), db.Suppression.id.desc()
    )
    if query.ticket_id is not None:
        statement = statement.where(db.Suppression.ticket_id == query.ticket_id)
    if query.state is not None:
        statement = statement.where(db.Suppression.state == query.state)
    if query.source_id is not None:
        statement = statement.where(db.Suppression.source_id == query.source_id)
    skip = _offset(query.cursor)
    visible: list[db.Suppression] = []
    scanned = 0
    while len(visible) <= skip + query.limit:
        rows = list(await session.scalars(statement.offset(scanned).limit(BATCH)))
        if not rows:
            break
        scanned += len(rows)
        loaded = await tickets.hydrate(
            session,
            list(
                await session.scalars(
                    select(db.Ticket).where(db.Ticket.id.in_(sorted({r.ticket_id for r in rows})))
                )
            ),
            now,
        )
        readable = {t.row.id for t in loaded if may_see(principal, t)}
        for row in rows:
            if row.ticket_id in readable:
                visible.append(row)
    page = visible[skip : skip + query.limit]
    more = len(visible) > skip + query.limit
    return Page[Suppression](
        items=[to_contract(r) for r in page],
        next_cursor=str(skip + query.limit) if more else None,
    )


async def detail(
    session: AsyncSession, principal: Principal, suppression_id: str, now: datetime
) -> SuppressionDetail:
    loaded = await load(session, principal, suppression_id, now)
    row = loaded.row
    revisions = list(
        await session.scalars(
            select(db.SuppressionRevision)
            .where(db.SuppressionRevision.suppression_id == row.id)
            .order_by(db.SuppressionRevision.revision.desc())
            .limit(10)
        )
    )
    approvals = await approvals_of(session, [row.id])
    days = list(
        await session.scalars(
            select(db.SuppressionMatchDay)
            .where(db.SuppressionMatchDay.suppression_id == row.id)
            .order_by(db.SuppressionMatchDay.day.desc())
            .limit(100)
        )
    )
    count = await session.scalar(
        select(func.count())
        .select_from(db.SuppressionMatch)
        .where(db.SuppressionMatch.suppression_id == row.id)
    )
    return SuppressionDetail(
        suppression=to_contract(row),
        pending_revision=row.pending_revision,
        revisions=[revision_view(r) for r in reversed(revisions)],
        approvals=approvals.get(row.id, [])[:40],
        match_days=[match_day_view(d) for d in days],
        match_count=int(count or 0),
    )


async def approvals_of(
    session: AsyncSession, suppression_ids: Sequence[str]
) -> dict[str, list[SuppressionApprovalView]]:
    """Every decision of each suppression, by revision and step."""
    if not suppression_ids:
        return {}
    patterns = [db.Approval.subject_id.like(f"{s}:%") for s in suppression_ids]
    rows = await session.scalars(
        select(db.Approval)
        .where(db.Approval.subject_type == ApprovalSubjectType.SUPPRESSION, or_(*patterns))
        .order_by(db.Approval.decided_at, db.Approval.step)
    )
    found: dict[str, list[SuppressionApprovalView]] = {}
    for row in rows:
        view = approval_view(row)
        if view is not None:
            found.setdefault(row.subject_id.partition(":")[0], []).append(view)
    return found


async def matches(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    query: SuppressionMatchQuery,
    now: datetime,
) -> Page[SuppressionMatchRecord]:
    loaded = await load(session, principal, suppression_id, now)
    statement = (
        select(db.SuppressionMatch)
        .where(db.SuppressionMatch.suppression_id == loaded.row.id)
        .order_by(db.SuppressionMatch.matched_at.desc(), db.SuppressionMatch.id.desc())
    )
    if query.outcome is not None:
        statement = statement.where(db.SuppressionMatch.outcome == query.outcome)
    skip = _offset(query.cursor)
    rows = list(await session.scalars(statement.offset(skip).limit(query.limit + 1)))
    page = rows[: query.limit]
    flagged = {
        str(ref)
        for ref in await session.scalars(
            select(db.SuppressionReviewRecord.trigger_ref).where(
                db.SuppressionReviewRecord.suppression_id == loaded.row.id,
                db.SuppressionReviewRecord.trigger_ref.in_([f"match:{m.id}" for m in page]),
            )
        )
    }
    return Page[SuppressionMatchRecord](
        items=[match_view(m, flagged=f"match:{m.id}" in flagged) for m in page],
        next_cursor=str(skip + query.limit) if len(rows) > query.limit else None,
    )


def evidence_allowed(principal: Principal) -> bool:
    """``suppression.evidence_read`` (``auditor``, ``soc_lead``)."""
    anywhere = Resource(kind=ResourceKind.TICKET, classification=Classification.INTERNAL)
    return bool(can(principal, Action.SUPPRESSION_EVIDENCE_READ, anywhere))


def report_sha256(items: Sequence[SuppressionEvidenceItem]) -> str:
    body = [i.model_dump(mode="json", by_alias=True) for i in items]
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


async def evidence(
    session: AsyncSession,
    principal: Principal,
    query: SuppressionEvidenceQuery,
    now: datetime,
) -> SuppressionEvidence:
    """Every suppression requested before ``until`` that was not finished before
    ``since``: its approvals, reviews and the matches of the window, by outcome."""
    if not evidence_allowed(principal):
        raise ApiError(
            403, ErrorCode.FORBIDDEN, "The evidence report is for auditors and SOC leads"
        )
    rows = list(
        await session.scalars(
            select(db.Suppression)
            .where(
                db.Suppression.created_at < query.until,
                or_(db.Suppression.ended_at.is_(None), db.Suppression.ended_at >= query.since),
            )
            .order_by(db.Suppression.created_at, db.Suppression.id)
            .limit(MAX_EVIDENCE + 1)
        )
    )
    truncated = len(rows) > MAX_EVIDENCE
    rows = rows[:MAX_EVIDENCE]
    ids = [r.id for r in rows]
    approvals = await approvals_of(session, ids)
    counts: dict[str, Counter[SuppressionMatchOutcome]] = {i: Counter() for i in ids}
    reviews: Counter[str] = Counter()
    if ids:
        for sid, outcome, n in await session.execute(
            select(
                db.SuppressionMatch.suppression_id,
                db.SuppressionMatch.outcome,
                func.count(),
            )
            .where(
                db.SuppressionMatch.suppression_id.in_(ids),
                db.SuppressionMatch.matched_at >= query.since,
                db.SuppressionMatch.matched_at < query.until,
            )
            .group_by(db.SuppressionMatch.suppression_id, db.SuppressionMatch.outcome)
        ):
            counts[str(sid)][SuppressionMatchOutcome(outcome)] = int(n)
        for sid, n in await session.execute(
            select(db.SuppressionReviewRecord.suppression_id, func.count())
            .where(db.SuppressionReviewRecord.suppression_id.in_(ids))
            .group_by(db.SuppressionReviewRecord.suppression_id)
        ):
            reviews[str(sid)] = int(n)
    items = [
        SuppressionEvidenceItem(
            id=r.id,
            ticket_id=r.ticket_id,
            state=r.state,
            created_by=r.created_by,
            created_at=r.created_at,
            source_id=r.source_id,
            width=r.width,
            outcome=r.outcome,
            entity_count=len(r.entity_ids),
            starts_at=r.starts_at,
            expires_at=r.expires_at,
            renewals=r.renewals,
            guardrails_version=r.guardrails_version,
            approvals=approvals.get(r.id, [])[:40],
            review_count=reviews[r.id],
            suppressed=counts[r.id][SuppressionMatchOutcome.SUPPRESSED],
            downgraded=counts[r.id][SuppressionMatchOutcome.DOWNGRADED],
            joined_open_case=counts[r.id][SuppressionMatchOutcome.JOINED_OPEN_CASE],
            canary_not_suppressed=counts[r.id][SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED],
            ended_by=r.ended_by,
            ended_at=r.ended_at,
        )
        for r in rows
    ]
    digest = report_sha256(items)
    emit(
        session,
        event_type=EVIDENCE_READ,
        aggregate_type="suppression",
        aggregate_id="evidence",
        actor_id=principal.user_id,
        payload={
            "since": query.since.isoformat(),
            "until": query.until.isoformat(),
            "items": len(items),
            "truncated": truncated,
            "reportSha256": digest,
        },
    )
    await session.commit()
    return SuppressionEvidence(
        since=query.since,
        until=query.until,
        generated_at=now,
        items=items,
        truncated=truncated,
        report_sha256=digest,
    )


@dataclass(frozen=True)
class EntityCount:
    suppression_id: str
    entity_id: str
    count: int
    last_matched_at: datetime


def context_items(
    counts: Sequence[EntityCount],
    states: dict[str, SuppressionState],
    visible: frozenset[str],
) -> tuple[list[SuppressionContextItem], bool]:
    """The lines the caller may see, most signals first (then newest, then by id), at most
    ``MAX_CONTEXT_ITEMS``; and whether some were left out for that bound."""
    shown = [c for c in counts if c.suppression_id in visible and c.count > 0]
    shown.sort(
        key=lambda c: (-c.count, -c.last_matched_at.timestamp(), c.suppression_id, c.entity_id)
    )
    items = [
        SuppressionContextItem(
            suppression_id=c.suppression_id,
            state=states[c.suppression_id],
            entity_id=c.entity_id,
            count=c.count,
            last_matched_at=c.last_matched_at,
        )
        for c in shown[:MAX_CONTEXT_ITEMS]
    ]
    return items, len(shown) > MAX_CONTEXT_ITEMS


async def ticket_entities(session: AsyncSession, ticket_id: str) -> list[str]:
    """The entities the work item's signals name, and what they resolve to
    (``entity_aliases``), as the review trigger compares them."""
    refs = await session.scalars(
        select(db.Signal.entity_refs).where(db.Signal.ticket_id == ticket_id)
    )
    named = sorted({str(e) for found in refs for e in found})[:MAX_CONTEXT_ENTITIES]
    if not named:
        return []
    rows = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.alias.in_(named)
        )
    )
    aliases = {str(a): str(e) for a, e in rows}
    return list(dict.fromkeys([*named, *(aliases.get(r, r) for r in named)]))


async def context(
    session: AsyncSession, principal: Principal, query: SuppressionContextQuery, now: datetime
) -> SuppressionContext:
    """``getSuppressionContext``: for a work item the caller reads, the signals of the last
    30 days that a suppression hid on the entities of its signals, per suppression and
    entity. Counts only; a suppression the caller may not read is left out without a word,
    and row level security keeps matches above the caller's clearance out of the counts.
    The lines name the entities of the work item's signals, so a ``cid`` work item the
    caller reads only masked is 404, as if it did not exist (NFR-07)."""
    await tickets.require_readable(session, principal, query.ticket_id, now, unmasked=True)
    since = now - timedelta(days=CONTEXT_DAYS)
    counts: list[EntityCount] = []
    for entity in await ticket_entities(session, query.ticket_id):
        rows = await session.execute(
            select(
                db.SuppressionMatch.suppression_id,
                func.count(),
                func.max(db.SuppressionMatch.matched_at),
            )
            .where(
                db.SuppressionMatch.outcome == SuppressionMatchOutcome.SUPPRESSED,
                db.SuppressionMatch.matched_at >= since,
                db.SuppressionMatch.entity_ids.contains([entity]),
            )
            .group_by(db.SuppressionMatch.suppression_id)
        )
        counts += [EntityCount(str(sid), entity, int(n), last) for sid, n, last in rows]
    ids = sorted({c.suppression_id for c in counts})
    states: dict[str, SuppressionState] = {}
    visible: set[str] = set()
    if ids:
        for row in await session.scalars(select(db.Suppression).where(db.Suppression.id.in_(ids))):
            ticket = await tickets.load(session, row.ticket_id, now)
            if ticket is not None and may_see(principal, ticket):
                states[row.id] = SuppressionState(row.state)
                visible.add(row.id)
    items, truncated = context_items(counts, states, frozenset(visible))
    return SuppressionContext(
        ticket_id=query.ticket_id, since=since, until=now, items=items, truncated=truncated
    )
