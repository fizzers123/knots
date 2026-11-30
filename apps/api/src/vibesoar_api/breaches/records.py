"""The stored records of a breach and what their state is.

All queries run in the request's session: the four breach tables follow their ticket under
row level security (migration 0054), and every function here expects a breach the caller
may already read (:func:`load_breach`). The decisions are ``approvals`` rows (subjects
``breach_assessment``, ``breach_draft``, ``breach_notice``), which carry no hash: what they
bind to (a revision, a draft, a notice) never changes, and its stored SHA-256 is checked
against its content every time it is used (409 ``hash_mismatch``, never ignored).

**One request per subject.** A revision, a draft or a notice is decided once: a pending
``approvals`` row per open step; a rejection ends it; a lapsed one (the assessment moved
on) stays in history. A new attempt is a new revision, draft or notice.
"""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket, not_found, require_readable
from vibesoar_contracts.breaches import (
    MAX_BREACH_RECORDS,
    BreachApprovalStatus,
    BreachAssessmentContent,
    BreachNoticeSectionText,
    BreachSignOff,
    breach_subject_id,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, ErrorCode, TicketType
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import BreachAssessmentRevision as RevisionRow
from vibesoar_db.models import BreachDiscoveryRequestRow as DiscoveryRequestRow
from vibesoar_db.models import BreachDraftRow, BreachNoticeRow, BreachRow
from vibesoar_db.models import TicketDiscoveredCorrection as CorrectionRow
from vibesoar_policy.model import ApprovalRecord

SIGNED_STATES = frozenset({"signed_off", "notifying", "closed"})
"""Where an approved sign-off of the current revision is in force."""


def conflict(reason: str, message: str, **details: str | int | Sequence[str]) -> ApiError:
    payload: dict[str, JsonValue] = {"reason": reason}
    for key, value in details.items():
        if isinstance(value, (str, int)):
            payload[key] = value
        else:
            items: list[JsonValue] = [*value]
            payload[key] = items
    return ApiError(409, ErrorCode.CONFLICT, message, payload)


def canonical(value: JsonValue) -> str:
    """Keys sorted, no spaces, ASCII: the text every breach hash is taken of."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value: JsonValue) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def content_json(content: BreachAssessmentContent) -> dict[str, JsonValue]:
    dumped: dict[str, JsonValue] = content.model_dump(mode="json", by_alias=True)
    return dumped


def content_sha256(content: BreachAssessmentContent) -> str:
    """SHA-256 of the canonical JSON of the content (camelCase, every default written)."""
    return digest(content_json(content))


def draft_sha256(regime_id: str, rule_id: str, text_md: str) -> str:
    """Of ``{"regimeId", "ruleId", "textMd"}``: the approval binds to the text and to
    what it is for."""
    return digest({"regimeId": regime_id, "ruleId": rule_id, "textMd": text_md})


def sections_json(sections: Sequence[BreachNoticeSectionText]) -> list[JsonValue]:
    return [s.model_dump(mode="json", by_alias=True) for s in sections]


def notice_sha256(template_id: str, sections: Sequence[BreachNoticeSectionText]) -> str:
    """Of ``{"templateId", "sections"}``, the sections in the order they were given."""
    return digest({"templateId": template_id, "sections": sections_json(sections)})


def _mismatch() -> ApiError:
    return conflict("hash_mismatch", "A stored breach record no longer matches its hash")


@dataclass(frozen=True)
class Breach:
    """A breach the caller reads: its ticket and its controller."""

    ticket: LoadedTicket
    record: BreachRow

    @property
    def id(self) -> str:
        return self.ticket.model.id

    @property
    def state(self) -> str:
        return self.ticket.model.state


async def breach_row(session: AsyncSession, ticket_id: str) -> BreachRow | None:
    return await session.scalar(
        select(BreachRow)
        .where(BreachRow.ticket_id == ticket_id)
        .execution_options(populate_existing=True)
    )


async def load_breach(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> Breach:
    """The breach, or 404 when it does not exist, is no breach, or is hidden."""
    ticket = await require_readable(session, principal, ticket_id, now, for_update=for_update)
    if ticket.model.type is not TicketType.DATA_BREACH:
        raise not_found()
    record = await breach_row(session, ticket_id)
    if record is None:
        raise not_found()
    return Breach(ticket, record)


@dataclass(frozen=True)
class Revision:
    row: RevisionRow
    content: BreachAssessmentContent

    @property
    def number(self) -> int:
        return self.row.revision


def revision_of(row: RevisionRow) -> Revision:
    try:
        content = BreachAssessmentContent.model_validate(row.content)
    except ValidationError:
        raise _mismatch() from None
    if content_sha256(content) != row.sha256:
        raise _mismatch()
    return Revision(row, content)


async def current_revision(session: AsyncSession, ticket_id: str) -> Revision | None:
    row = await session.scalar(
        select(RevisionRow)
        .where(RevisionRow.ticket_id == ticket_id)
        .order_by(RevisionRow.revision.desc())
        .limit(1)
    )
    return None if row is None else revision_of(row)


async def revision_number(session: AsyncSession, ticket_id: str) -> int:
    current = await current_revision(session, ticket_id)
    return 0 if current is None else current.number


async def revision_at(session: AsyncSession, ticket_id: str, number: int) -> Revision | None:
    row = await session.scalar(
        select(RevisionRow).where(
            RevisionRow.ticket_id == ticket_id, RevisionRow.revision == number
        )
    )
    return None if row is None else revision_of(row)


@dataclass(frozen=True)
class Decisions:
    """The ``approvals`` rows of one subject, oldest first."""

    rows: tuple[ApprovalRow, ...]

    @property
    def requested(self) -> bool:
        return bool(self.rows)

    @property
    def pending(self) -> ApprovalRow | None:
        return next((r for r in reversed(self.rows) if r.decision is None), None)

    @property
    def decided(self) -> tuple[ApprovalRow, ...]:
        return tuple(r for r in self.rows if r.decision is not None)

    @property
    def records(self) -> tuple[ApprovalRecord, ...]:
        return tuple(
            ApprovalRecord(
                step=r.step,
                approver_id=r.approver_id or "",
                approved=r.decision is ApprovalDecision.APPROVE,
            )
            for r in self.decided
        )

    @property
    def rejected(self) -> bool:
        return any(r.decision is ApprovalDecision.REJECT for r in self.rows)

    @property
    def approved(self) -> bool:
        """Every step approved: decided rows exist, none rejected, none pending."""
        return bool(self.decided) and not self.rejected and self.pending is None

    @property
    def last_decided(self) -> ApprovalRow | None:
        decided = self.decided
        return decided[-1] if decided else None

    @property
    def requested_by(self) -> str:
        return self.rows[0].requested_by

    @property
    def requested_at(self) -> datetime:
        return self.rows[0].created_at


async def decisions(
    session: AsyncSession, subject_type: ApprovalSubjectType, subject_id: str
) -> Decisions:
    rows = await session.scalars(
        select(ApprovalRow)
        .where(ApprovalRow.subject_type == subject_type, ApprovalRow.subject_id == subject_id)
        .order_by(ApprovalRow.created_at, ApprovalRow.step, ApprovalRow.id)
        .execution_options(populate_existing=True)
    )
    return Decisions(tuple(rows))


def derive_status(decided: Decisions, *, current: bool) -> BreachApprovalStatus:
    """``current``: what was decided is still what the breach is (the revision is the
    latest, and for a sign-off the breach still stands where it waits or where it is
    signed). A rejection stays a rejection."""
    if decided.rejected:
        return BreachApprovalStatus.REJECTED
    if not current:
        return BreachApprovalStatus.LAPSED
    if decided.approved:
        return BreachApprovalStatus.APPROVED
    return BreachApprovalStatus.PENDING


@dataclass(frozen=True)
class SignOff:
    revision: Revision
    decisions: Decisions
    status: BreachApprovalStatus

    def contract(self, note: str | None = None) -> BreachSignOff:
        decided = self.status in {BreachApprovalStatus.APPROVED, BreachApprovalStatus.REJECTED}
        last = self.decisions.last_decided if decided else None
        return BreachSignOff(
            revision=self.revision.number,
            sha256=self.revision.row.sha256,
            status=self.status,
            requested_by=self.decisions.requested_by,
            requested_at=self.decisions.requested_at,
            decided_by=None if last is None else last.approver_id,
            decided_at=None if last is None else last.decided_at,
            note=(note if note is not None else last.note) if last is not None else "",
        )


def _revision_of_subject(ticket_id: str, subject_id: str) -> int | None:
    prefix = f"{ticket_id}:"
    if not subject_id.startswith(prefix):
        return None
    tail = subject_id.removeprefix(prefix)
    return int(tail) if tail.isdigit() else None


async def latest_sign_off(session: AsyncSession, breach: Breach) -> SignOff | None:
    """The latest sign-off request of the breach, with its status."""
    rows = await session.scalars(
        select(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.BREACH_ASSESSMENT,
            ApprovalRow.subject_id.like(f"{breach.id}:%"),
        )
        .order_by(ApprovalRow.created_at.desc(), ApprovalRow.id.desc())
        .limit(1)
    )
    first = next(iter(rows), None)
    if first is None:
        return None
    number = _revision_of_subject(breach.id, first.subject_id)
    if number is None:
        return None
    revision = await revision_at(session, breach.id, number)
    if revision is None:
        raise _mismatch()
    decided = await decisions(session, ApprovalSubjectType.BREACH_ASSESSMENT, first.subject_id)
    latest = await revision_number(session, breach.id)
    waiting = breach.state == "assessing" and not decided.approved
    signed = breach.state in SIGNED_STATES and decided.approved
    status = derive_status(decided, current=number == latest and (waiting or signed))
    return SignOff(revision, decided, status)


async def sign_off_of(session: AsyncSession, breach: Breach, number: int) -> Decisions:
    return await decisions(
        session, ApprovalSubjectType.BREACH_ASSESSMENT, breach_subject_id(breach.id, number)
    )


async def signed_off(session: AsyncSession, breach: Breach) -> SignOff | None:
    """The sign-off in force: approved, of the current revision, while signed."""
    found = await latest_sign_off(session, breach)
    if found is None or found.status is not BreachApprovalStatus.APPROVED:
        return None
    return found


def check_draft(row: BreachDraftRow) -> None:
    if draft_sha256(row.regime_id, row.rule_id, row.text_md) != row.sha256:
        raise _mismatch()


def notice_sections(row: BreachNoticeRow) -> list[BreachNoticeSectionText]:
    try:
        sections = [BreachNoticeSectionText.model_validate(s) for s in row.sections]
    except ValidationError:
        raise _mismatch() from None
    if notice_sha256(row.template_id, sections) != row.sha256:
        raise _mismatch()
    return sections


async def drafts_of(
    session: AsyncSession, ticket_id: str, *, newest_first: bool = False
) -> list[BreachDraftRow]:
    """Every draft, oldest first; ``newest_first``: the latest ``MAX_BREACH_RECORDS``."""
    stmt = select(BreachDraftRow).where(BreachDraftRow.ticket_id == ticket_id)
    if newest_first:
        stmt = stmt.order_by(BreachDraftRow.created_at.desc(), BreachDraftRow.id.desc()).limit(
            MAX_BREACH_RECORDS
        )
    else:
        stmt = stmt.order_by(BreachDraftRow.created_at, BreachDraftRow.id)
    return list(await session.scalars(stmt))


async def notices_of(
    session: AsyncSession, ticket_id: str, *, newest_first: bool = False
) -> list[BreachNoticeRow]:
    """Every notice, oldest first; ``newest_first``: the latest ``MAX_BREACH_RECORDS``."""
    stmt = select(BreachNoticeRow).where(BreachNoticeRow.ticket_id == ticket_id)
    if newest_first:
        stmt = stmt.order_by(BreachNoticeRow.created_at.desc(), BreachNoticeRow.id.desc()).limit(
            MAX_BREACH_RECORDS
        )
    else:
        stmt = stmt.order_by(BreachNoticeRow.created_at, BreachNoticeRow.id)
    return list(await session.scalars(stmt.execution_options(populate_existing=True)))


async def draft_row(session: AsyncSession, ticket_id: str, draft_id: UUID) -> BreachDraftRow:
    """The draft (the caller holds the breach ticket's lock for a decision)."""
    stmt = select(BreachDraftRow).where(
        BreachDraftRow.ticket_id == ticket_id, BreachDraftRow.id == draft_id
    )
    row = await session.scalar(stmt)
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Draft not found")
    return row


async def notice_row(session: AsyncSession, ticket_id: str, notice_id: UUID) -> BreachNoticeRow:
    """The notice (the caller holds the breach ticket's lock for a change)."""
    stmt = select(BreachNoticeRow).where(
        BreachNoticeRow.ticket_id == ticket_id, BreachNoticeRow.id == notice_id
    )
    stmt = stmt.execution_options(populate_existing=True)
    row = await session.scalar(stmt)
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Notice not found")
    return row


async def draft_status(
    session: AsyncSession, row: BreachDraftRow, latest_revision: int
) -> tuple[BreachApprovalStatus, Decisions]:
    decided = await decisions(session, ApprovalSubjectType.BREACH_DRAFT, str(row.id))
    status = derive_status(decided, current=row.assessment_revision == latest_revision)
    return status, decided


async def notice_status(
    session: AsyncSession, row: BreachNoticeRow, latest_revision: int
) -> tuple[BreachApprovalStatus, Decisions]:
    """A sent notice stays approved as it was approved, whatever followed."""
    decided = await decisions(session, ApprovalSubjectType.BREACH_NOTICE, str(row.id))
    sent_as_approved = row.sent_at is not None and decided.approved
    if sent_as_approved:
        return BreachApprovalStatus.APPROVED, decided
    status = derive_status(decided, current=row.assessment_revision == latest_revision)
    return status, decided


def _utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def discovery_sha256(
    ticket_id: str, previous_at: datetime, discovered_at: datetime, reason: str
) -> str:
    """Of ``{"ticketId", "previousAt", "discoveredAt", "reason"}`` (times in UTC, ISO 8601):
    the approval binds to the awareness the request saw, the time it asks for and why."""
    return digest(
        {
            "ticketId": ticket_id,
            "previousAt": _utc(previous_at),
            "discoveredAt": _utc(discovered_at),
            "reason": reason,
        }
    )


def check_discovery(row: DiscoveryRequestRow) -> None:
    if discovery_sha256(row.ticket_id, row.previous_at, row.discovered_at, row.reason) != (
        row.sha256
    ):
        raise _mismatch()


@dataclass(frozen=True)
class DiscoveryRequest:
    """A requested correction of awareness with its decisions and status."""

    row: DiscoveryRequestRow
    decisions: Decisions
    status: BreachApprovalStatus


def discovery_status(
    breach: Breach, row: DiscoveryRequestRow, decided: Decisions
) -> BreachApprovalStatus:
    """Approved once applied, rejected for good; pending while the breach is open and its
    awareness is still the one the request saw, else lapsed (never decided again)."""
    if decided.rejected:
        return BreachApprovalStatus.REJECTED
    if decided.approved:
        return BreachApprovalStatus.APPROVED
    closed = breach.state in workflow_for(TicketType.DATA_BREACH).closed_states
    current = not closed and breach.ticket.row.discovered_at == row.previous_at
    if decided.pending is None or not current:
        return BreachApprovalStatus.LAPSED
    return BreachApprovalStatus.PENDING


async def discovery_requests(session: AsyncSession, breach: Breach) -> list[DiscoveryRequest]:
    """The breach's correction requests, newest first (at most ``MAX_BREACH_RECORDS``), each
    checked against its hash."""
    rows = await session.scalars(
        select(DiscoveryRequestRow)
        .where(DiscoveryRequestRow.ticket_id == breach.id)
        .order_by(DiscoveryRequestRow.created_at.desc(), DiscoveryRequestRow.id.desc())
        .limit(MAX_BREACH_RECORDS)
    )
    found: list[DiscoveryRequest] = []
    for row in rows:
        check_discovery(row)
        decided = await decisions(session, ApprovalSubjectType.BREACH_DISCOVERY, str(row.id))
        found.append(DiscoveryRequest(row, decided, discovery_status(breach, row, decided)))
    return found


async def pending_discovery(session: AsyncSession, breach: Breach) -> DiscoveryRequest | None:
    """The request waiting for a decision: only the latest one can be (one at a time)."""
    latest = await discovery_requests(session, breach)
    if latest and latest[0].status is BreachApprovalStatus.PENDING:
        return latest[0]
    return None


async def discovery_corrections(session: AsyncSession, ticket_id: str) -> list[CorrectionRow]:
    """The corrections applied (0048's rows), oldest first, at most ``MAX_BREACH_RECORDS``."""
    rows = await session.scalars(
        select(CorrectionRow)
        .where(CorrectionRow.ticket_id == ticket_id)
        .order_by(CorrectionRow.created_at, CorrectionRow.id)
        .limit(MAX_BREACH_RECORDS)
    )
    return list(rows)
