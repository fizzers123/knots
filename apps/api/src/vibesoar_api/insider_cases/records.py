"""Loading an insider case and what the policy needs to decide about it (ADR 0029 IR3).

A case is read **in system scope** (``system_writes``): its readers are decided by the
policy (``vibesoar_policy.insider.read_level`` on :attr:`Case.resource`), never by the
caller's row level security alone, since a ``hr_case_officer`` or ``legal_counsel`` decides
steps of cases above their clearance (they then read it masked). Nothing read here leaves
the module except through the serializer (``serialize``) and only after the policy allowed.

The facts of :class:`~vibesoar_policy.model.InsiderCaseFacts` come from the database, never
from a request:

- ``named_ids``: the requester and readers of every reveal, and everyone who decided a
  step of the case (reveal, collection, extension, a whistleblowing case's start);
- ``pending_steps``: the next step of every open request, from the active ``rbac``
  version's ``insider.<step>`` requirement;
- ``revealed_to``: the requester and readers of every reveal that is approved, has two
  approvals by distinct people (the database function checks it again), started and not
  yet ended at the request's clock, on a case that is not closed.
"""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, ErrorCode, TicketType
from vibesoar_contracts.insider import SubjectPseudonym
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import (
    InsiderCaseRaise,
    InsiderCaseRecord,
    InsiderCollection,
    InsiderExtension,
    InsiderReveal,
    InsiderStartApproval,
)
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import system_writes
from vibesoar_policy.four_eyes import next_step
from vibesoar_policy.insider import case_requirement
from vibesoar_policy.model import (
    ApprovalRecord,
    InsiderCaseFacts,
    PendingStep,
    Resource,
    ResourceKind,
)
from vibesoar_policy.policy_set import InsiderStep

PSEUDONYM_SQL = text(
    "SELECT pseudonym_id, pseudonym_label FROM insider_subject_pseudonym(:case_id)"
)
DELETED_PSEUDONYM = SubjectPseudonym(id="psn-0000000000000000", label="Subject Z")
"""What a case whose link the retention sweep deleted shows: no pseudonym is left (IR6)."""


def not_found() -> ApiError:
    """The same answer as for a ticket that does not exist (no oracle)."""
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


@dataclass(frozen=True)
class Case:
    ticket: TicketRow
    record: InsiderCaseRecord
    pseudonym: SubjectPseudonym
    linked: bool
    """The subject link still exists (false once the retention sweep deleted it)."""
    reveals: tuple[InsiderReveal, ...] = ()
    collections: tuple[InsiderCollection, ...] = ()
    extensions: tuple[InsiderExtension, ...] = ()
    starts: tuple[InsiderStartApproval, ...] = ()
    """Legal's approvals of a whistleblowing case's start (AN-044), oldest first."""
    approvals: dict[str, tuple[ApprovalRow, ...]] = field(default_factory=dict)
    """Decided steps by subject id (a reveal's, collection's, extension's or start
    approval's id)."""
    raises: tuple[InsiderCaseRaise, ...] = ()
    """The raises of its classification after the opening (AN-054), oldest first."""
    now: datetime | None = None

    @property
    def closed(self) -> bool:
        return is_closed_state(TicketType.INSIDER_CASE, self.ticket.state)

    @property
    def start_approved(self) -> bool:
        """Legal approved the start (AN-044, ADR 0029 IR2): a start approval ``approved``
        with Legal's approving step by someone other than its requester."""
        for start in self.starts:
            if start.status != "approved":
                continue
            approvers = {r.approver_id for r in self.records(start.id) if r.approved}
            if approvers - {start.requested_by}:
                return True
        return False

    def decision_note(self, subject_id: UUID | str) -> str | None:
        """The note of the last decided step of a request (a start approval's Legal note)."""
        rows = self.approvals.get(str(subject_id), ())
        return rows[-1].note if rows else None

    def records(self, subject_id: UUID | str) -> tuple[ApprovalRecord, ...]:
        return tuple(
            ApprovalRecord(a.step, a.approver_id, a.decision is ApprovalDecision.APPROVE)
            for a in self.approvals.get(str(subject_id), ())
            if a.approver_id is not None and a.decision is not None
        )

    def active_reveals(self, now: datetime) -> list[InsiderReveal]:
        """Approved, begun and not ended at ``now``, with two distinct approvers who are
        neither the requester nor a reader; never on a closed case."""
        if self.closed:
            return []
        found: list[InsiderReveal] = []
        for reveal in self.reveals:
            if reveal.status != "approved" or reveal.approved_at is None:
                continue
            if reveal.expires_at is None or not reveal.approved_at <= now < reveal.expires_at:
                continue
            approvers = [r.approver_id for r in self.records(reveal.id) if r.approved]
            parties = {reveal.requested_by, *reveal.readers}
            if len(set(approvers)) >= 2 and not set(approvers) & parties:
                found.append(reveal)
        return found

    def revealed_to(self, now: datetime) -> frozenset[str]:
        return frozenset(
            person for r in self.active_reveals(now) for person in (r.requested_by, *r.readers)
        )

    def facts(self, now: datetime) -> InsiderCaseFacts:
        named: set[str] = set()
        pending: list[PendingStep] = []
        for reveal in self.reveals:
            named.update({reveal.requested_by, *reveal.readers})
        for rows in self.approvals.values():
            named.update(a.approver_id for a in rows if a.approver_id is not None)
        if not self.closed:
            requests: list[tuple[InsiderStep, UUID]] = [
                (InsiderStep.REVEAL, r.id) for r in self.reveals if r.status == "requested"
            ]
            requests += [
                (InsiderStep.COLLECTION, c.id) for c in self.collections if c.status == "requested"
            ]
            requests += [
                (InsiderStep.EXTENSION, e.id) for e in self.extensions if e.status == "requested"
            ]
            requests += [(InsiderStep.START, a.id) for a in self.starts if a.status == "requested"]
            for step, subject_id in requests:
                requirement = case_requirement(step)
                if requirement is None:
                    continue
                number = next_step(requirement, self.records(subject_id))
                if number is None:
                    continue
                current = requirement.steps[number - 1]
                if current.group is not None:
                    pending.append(PendingStep(roles=current.roles, group=current.group))
        return InsiderCaseFacts(
            named_ids=frozenset(named),
            pending_steps=tuple(pending),
            revealed_to=self.revealed_to(now),
        )

    def resource(self, now: datetime) -> Resource:
        t = self.ticket
        return Resource(
            kind=ResourceKind.TICKET,
            id=t.id,
            ticket_id=t.id,
            ticket_type=t.type,
            state=t.state,
            classification=t.classification,
            assignment_group_id=t.assignment_group_id,
            assignee_id=t.assignee_id,
            requester_id=t.requester_id,
            creator_id=self.record.opened_by,
            insider=self.facts(now),
        )


async def _pseudonym(session: AsyncSession, case_id: str) -> SubjectPseudonym | None:
    row = (await session.execute(PSEUDONYM_SQL, {"case_id": case_id})).first()
    if row is None:
        return None
    return SubjectPseudonym(id=str(row.pseudonym_id), label=str(row.pseudonym_label))


async def load(
    session: AsyncSession, case_id: str, now: datetime, *, for_update: bool = False
) -> Case | None:
    """The case and its requests, in system scope; ``None`` when no such case exists."""
    async with system_writes(session):
        stmt = (
            select(TicketRow)
            .where(TicketRow.id == case_id, TicketRow.type == TicketType.INSIDER_CASE)
            .execution_options(populate_existing=True)
        )
        if for_update:
            stmt = stmt.with_for_update(key_share=True)
        ticket = await session.scalar(stmt)
        if ticket is None:
            return None
        record = await session.scalar(
            select(InsiderCaseRecord)
            .where(InsiderCaseRecord.ticket_id == case_id)
            .execution_options(populate_existing=True)
        )
        if record is None:
            return None
        pseudonym = await _pseudonym(session, case_id)
        reveals = tuple(
            await session.scalars(
                select(InsiderReveal)
                .where(InsiderReveal.case_id == case_id)
                .order_by(InsiderReveal.requested_at, InsiderReveal.id)
                .execution_options(populate_existing=True)
            )
        )
        collections = tuple(
            await session.scalars(
                select(InsiderCollection)
                .where(InsiderCollection.case_id == case_id)
                .order_by(InsiderCollection.requested_at, InsiderCollection.id)
                .execution_options(populate_existing=True)
            )
        )
        extensions = tuple(
            await session.scalars(
                select(InsiderExtension)
                .where(InsiderExtension.case_id == case_id)
                .order_by(InsiderExtension.requested_at, InsiderExtension.id)
                .execution_options(populate_existing=True)
            )
        )
        starts = tuple(
            await session.scalars(
                select(InsiderStartApproval)
                .where(InsiderStartApproval.case_id == case_id)
                .order_by(InsiderStartApproval.requested_at, InsiderStartApproval.id)
                .execution_options(populate_existing=True)
            )
        )
        raises = tuple(
            await session.scalars(
                select(InsiderCaseRaise)
                .where(InsiderCaseRaise.case_id == case_id)
                .order_by(InsiderCaseRaise.raised_at, InsiderCaseRaise.id)
                .execution_options(populate_existing=True)
            )
        )
        ids = [str(r.id) for r in reveals] + [str(c.id) for c in collections]
        ids += [str(e.id) for e in extensions] + [str(a.id) for a in starts]
        approvals: dict[str, list[ApprovalRow]] = {}
        if ids:
            for row in await session.scalars(
                select(ApprovalRow)
                .where(
                    ApprovalRow.subject_type.in_(
                        [
                            ApprovalSubjectType.INSIDER_REVEAL,
                            ApprovalSubjectType.INSIDER_COLLECTION,
                            ApprovalSubjectType.INSIDER_EXTENSION,
                            ApprovalSubjectType.INSIDER_START,
                        ]
                    ),
                    ApprovalRow.subject_id.in_(ids),
                    ApprovalRow.decision.is_not(None),
                )
                .order_by(ApprovalRow.step)
                .execution_options(populate_existing=True)
            ):
                approvals.setdefault(row.subject_id, []).append(row)
    return Case(
        ticket=ticket,
        record=record,
        pseudonym=pseudonym or DELETED_PSEUDONYM,
        linked=pseudonym is not None,
        reveals=reveals,
        collections=collections,
        extensions=extensions,
        starts=starts,
        raises=raises,
        approvals={k: tuple(v) for k, v in approvals.items()},
        now=now,
    )
