"""The suppressions in the approvals inbox (subject ``suppression``, ADR 0025 S4, S5).

``listApprovalInbox`` (``vibesoar_api.actions_api.inbox``) calls :func:`inbox_items`. An
item is listed when the caller may fill a step of the waiting revision **now**: the same
rules as ``decideSuppression`` (``rules.decision_refusal``), so the inbox never offers what
the decision would refuse (the peer step for an L2 analyst or a SOC lead of a detection or
UEBA team, the SOC lead step for a SOC lead of the ``detection`` owner team, Q1). The item
names the scope in counts and enums, the binding hashes
and the preview's count, never the reason text (it stays on the creating ticket).
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Final

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions import rules
from vibesoar_api.suppressions.lifecycle import in_detection_team, in_owner_team, waiting_context
from vibesoar_api.suppressions.records import scope_of
from vibesoar_api.suppressions.rules import DecisionFacts
from vibesoar_api.suppressions.service import GuardrailsInForce, in_force
from vibesoar_api.tickets import service as tickets
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    ApprovalSubjectType,
    FourEyesRule,
    Role,
    TicketType,
)
from vibesoar_contracts.inbox import (
    ApprovalInboxItem,
    ApprovalInboxMaskedField,
    ApprovalInboxStep,
    ApprovalInboxSuppression,
)
from vibesoar_contracts.suppressions import SuppressionApprovalStep, SuppressionState
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db import models as db
from vibesoar_policy import Action, can
from vibesoar_policy.suppressions import Approver

APPROVING_ROLES: Final = frozenset({Role.ANALYST_L2, Role.SOC_LEAD})
LABELS: Final = {
    SuppressionApprovalStep.PEER: ApprovalStepLabel.SUPPRESSION_PEER,
    SuppressionApprovalStep.SOC_LEAD: ApprovalStepLabel.SOC_LEAD,
}
SCAN: Final = 200


async def _names(session: AsyncSession, user_ids: Sequence[str]) -> dict[str, str]:
    if not user_ids:
        return {}
    rows = await session.execute(
        select(db.User.id, db.User.display_name).where(db.User.id.in_(sorted(set(user_ids))))
    )
    return {str(i): str(n) for i, n in rows}


def _title(
    principal: Principal, ticket: tickets.LoadedTicket
) -> tuple[str | None, list[ApprovalInboxMaskedField]]:
    """The creating ticket's title as the caller reads it: CID masked without need to know
    (NFR-07), as ``getTicket`` serializes it; ``None`` when the caller does not read it.
    Never the stored title: a ticket raised to ``cid`` after the request keeps its title
    from a SOC lead who reads it without working it. The second value names the title
    when ``serialize`` masked it (its ``maskedFields``, AN-083), never from the value."""
    if not tickets.readable(principal, ticket):
        return None, []
    shown = tickets.serialize(principal, ticket)
    title = shown.get("title")
    named = shown.get("maskedFields")
    masked = isinstance(named, list) and TicketMaskedField.TITLE in named
    return (title if isinstance(title, str) else None), (
        [ApprovalInboxMaskedField.TITLE] if masked else []
    )


async def inbox_items(
    session: AsyncSession,
    principal: Principal,
    now: datetime,
    limit: int = 50,
    *,
    guardrails: GuardrailsInForce | None = None,
    config: ConfigApiSettings | None = None,
    shown: list[tickets.LoadedTicket] | None = None,
) -> list[ApprovalInboxItem]:
    """The suppression steps the caller may decide now, oldest request first. ``shown``
    collects each creating ticket whose title an item carries, so ``listApprovalInbox``
    read-audits a ``cid`` one (NFR-06). Without guardrails in force nothing can be approved,
    so the list is empty (fail visible)."""
    if not APPROVING_ROLES & principal.roles:
        return []
    detection_team = await in_detection_team(session, principal)
    owner_team = in_owner_team(principal, config)
    if not detection_team and not owner_team:
        return []
    force = guardrails if guardrails is not None else in_force()
    if force.guardrails is None:
        return []
    rows = list(
        await session.scalars(
            select(db.Suppression)
            .where(
                or_(
                    db.Suppression.state == SuppressionState.REQUESTED,
                    db.Suppression.pending_revision.is_not(None),
                )
            )
            .order_by(db.Suppression.created_at, db.Suppression.id)
            .limit(SCAN)
        )
    )
    if not rows:
        return []
    loaded = {
        t.row.id: t
        for t in await tickets.hydrate(
            session,
            list(
                await session.scalars(
                    select(db.Ticket).where(db.Ticket.id.in_(sorted({r.ticket_id for r in rows})))
                )
            ),
            now,
        )
    }
    items: list[ApprovalInboxItem] = []
    for row in rows:
        ticket = loaded.get(row.ticket_id)
        if ticket is None or not can(principal, Action.SUPPRESSION_APPROVE, ticket.resource):
            continue
        context = await waiting_context(session, row, force.guardrails, now)
        if context.waiting is None or context.rejected:
            continue
        revision = context.revision
        mine = next(
            (
                step
                for step in context.required
                if rules.decision_refusal(
                    DecisionFacts(
                        waiting=context.waiting,
                        revision=context.number,
                        step=step,
                        scope_sha256=revision.scope_sha256,
                        preview_sha256=revision.preview_sha256 or "",
                        expected_scope_sha256=revision.scope_sha256,
                        expected_preview_sha256=revision.preview_sha256 or "",
                        required=context.required,
                        done=context.done,
                        creator_id=row.created_by,
                        requester_id=revision.requested_by,
                        approver=Approver(principal.user_id, principal.roles, context.done),
                        may_approve=True,
                        in_detection_team=detection_team,
                        in_owner_team=owner_team,
                        scope=scope_of(row),
                    ),
                    force.guardrails,
                )
                is None
            ),
            None,
        )
        if mine is None or revision.preview_sha256 is None:
            continue
        decided = await _decided(session, row.id, context.number)
        names = await _names(session, [revision.requested_by, *(a for _, a, _ in decided)])
        steps = []
        for number, step in enumerate(context.required, start=1):
            found = next(((a, at) for s, a, at in decided if s is step), None)
            steps.append(
                ApprovalInboxStep(
                    step=number,
                    label=LABELS[step],
                    status=ApprovalStepStatus.APPROVED if found else ApprovalStepStatus.PENDING,
                    decided_at=None if found is None else found[1],
                    approver_id=None if found is None else found[0],
                    approver_name=None if found is None else names.get(found[0]),
                )
            )
        preview = revision.preview if isinstance(revision.preview, dict) else {}
        matched = preview.get("matched")
        title, masked_fields = _title(principal, ticket)
        if title is not None and shown is not None:
            shown.append(ticket)
        items.append(
            ApprovalInboxItem(
                subject_type=ApprovalSubjectType.SUPPRESSION,
                subject_id=rules.subject_id(row.id, context.number),
                ticket_id=row.ticket_id,
                ticket_type=TicketType(ticket.row.type),
                title=title,
                requested_by=revision.requested_by,
                requester_name=names.get(revision.requested_by),
                requested_at=revision.requested_at,
                suppression=ApprovalInboxSuppression(
                    suppression_id=row.id,
                    revision=context.number,
                    source_id=row.source_id,
                    width=row.width,
                    outcome=row.outcome,
                    entity_count=len(row.entity_ids),
                    days=min(90, rules.days_between(now, revision.expires_at)),
                    renewal=context.waiting.renewal,
                    scope_sha256=revision.scope_sha256,
                    preview_sha256=revision.preview_sha256,
                    preview_matched=matched if isinstance(matched, int) else 0,
                ),
                step=context.required.index(mine) + 1,
                steps_total=len(context.required),
                steps=steps,
                rule=FourEyesRule.SUPPRESSION,
                masked_fields=masked_fields,
            )
        )
        if len(items) >= limit:
            break
    return items


async def _decided(
    session: AsyncSession, suppression_id: str, revision: int
) -> list[tuple[SuppressionApprovalStep, str, datetime]]:
    rows = await session.scalars(
        select(db.Approval).where(
            db.Approval.subject_type == ApprovalSubjectType.SUPPRESSION,
            db.Approval.subject_id == rules.subject_id(suppression_id, revision),
            db.Approval.decision == ApprovalDecision.APPROVE,
        )
    )
    return [
        (rules.STEP_OF_NUMBER[r.step], str(r.approver_id), r.decided_at)
        for r in rows
        if r.step in rules.STEP_OF_NUMBER and r.approver_id is not None and r.decided_at
    ]
