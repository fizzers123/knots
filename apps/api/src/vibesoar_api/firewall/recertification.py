"""Recertification campaigns per business owner (FW-RCT tickets).

A campaign collects the rules whose review is due, groups them by business owner and opens
one ``rule_recertification`` ticket per owner with a record per rule. The owner is the
data owner of that ticket, so the four-eyes engine lets only them confirm it, and never
the person who opened the campaign. Once the ticket is approved, ``apply`` moves the next
review of every rule a year ahead and marks the ticket implemented.

Orphaned rules (no request ticket) get their recertification ticket from the import; they
have no business owner, so nobody can approve it until one is recorded (deny by default).

**KNOTS Simple selection** (SM-011): next to the rules whose review is due, a campaign
takes the rules the newest recertification selection (``firewall_recertification``, the
decision flow ``simple-firewall-recert`` or the KNOTS default) chose: unused for 90 days,
any to any, an owner who left, or a selection that could not judge the rule (fail
closed). The ticket lists why. A selection only adds rules; a rule whose review is due
is always in the campaign.
"""

from collections import defaultdict
from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.firewall import assessment, common, store
from vibesoar_api.firewall.importer import REVIEW_INTERVAL, open_recertification
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import mutations
from vibesoar_api.tickets.service import decided_approvals
from vibesoar_contracts.decisions import Decision
from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_contracts.firewall import (
    RecertificationCampaign,
    RecertificationCampaignCreate,
    RecertificationResult,
    RecertificationTicket,
)
from vibesoar_contracts.tickets import TicketCreate
from vibesoar_db.models import Provenance
from vibesoar_policy import Action
from vibesoar_policy.four_eyes import independently_approved, requirement_for_request

APPROVED = "approved"
IMPLEMENTED = "implemented"


def _line(rule: store.StoredRule, selection: Decision | None) -> str:
    line = f"- `{rule.rule_id}` #{rule.snapshot.policy_id} {rule.snapshot.name}"
    if assessment.selects(selection) and selection is not None:
        line += f": selected, {assessment.reasons(selection)}"
    return line


async def create_campaign(
    session: AsyncSession,
    principal: Principal,
    body: RecertificationCampaignCreate,
    now: datetime,
) -> RecertificationCampaign:
    """A campaign of the rules due for review or selected by the recertification flow.
    Orphans (no request ticket or business owner) are recertified through the import."""
    common.require_operator(principal)
    owners = set(body.owner_ids)
    rules = await store.load_rules(session)
    selections = await assessment.latest_selections(session, [r.rule_id for r in rules])
    due: list[store.StoredRule] = []
    for rule in rules:
        row = rule.provenance
        if row is None or row.request_ticket_id is None or row.business_owner_id is None:
            continue
        if owners and row.business_owner_id not in owners:
            continue
        scheduled = row.next_review_at is None or row.next_review_at < body.due_before
        if not scheduled and not assessment.selects(selections.get(rule.rule_id)):
            continue
        due.append(rule)
    covered = await open_recertification(session, [r.rule_id for r in due])
    by_owner: dict[tuple[str, str], list[store.StoredRule]] = defaultdict(list)
    for rule in due:
        if rule.rule_id in covered or rule.provenance is None:
            continue
        owner = rule.provenance.business_owner_id or ""
        group = rule.provenance.technical_owner_group_id or common.FIREWALL_GROUP
        by_owner[(owner, group)].append(rule)

    tickets: list[RecertificationTicket] = []
    for (owner, group), rules in sorted(by_owner.items()):
        count = len(rules)
        listing = "\n".join(_line(r, selections.get(r.rule_id)) for r in rules)
        ticket_id = await mutations.create(
            session,
            principal,
            TicketCreate(
                type=TicketType.RULE_RECERTIFICATION,
                title=f"Recertify {count} firewall rule{'s' if count != 1 else ''} of {owner}",
                description_md=(
                    f"Review due before {body.due_before.date().isoformat()}. Confirm that "
                    f"each rule is still needed as it is, or reject and request a change.\n\n"
                    f"{listing}"
                ),
                priority=Priority.MEDIUM,
                assignment_group_id=group,
            ),
            now,
        )
        for rule in rules:
            record = store.RecertificationRecord(
                ticket_id=ticket_id,
                rule_id=rule.rule_id,
                business_owner_id=owner,
                orphaned=False,
                created_at=now,
            )
            store.add_record(
                session,
                rule_id=rule.rule_id,
                ticket_id=ticket_id,
                display_name=f"Rule #{rule.snapshot.policy_id} recertification {ticket_id}",
                attributes=record.model_dump(mode="json", by_alias=True),
                business_owner_id=owner,
                technical_owner_group_id=group,
                reason=f"Recertification campaign due {body.due_before.date().isoformat()}",
            )
        await session.flush()
        tickets.append(
            RecertificationTicket(
                ticket_id=ticket_id,
                business_owner_id=owner,
                rule_ids=[r.rule_id for r in rules],
            )
        )
    return RecertificationCampaign(
        due_before=body.due_before,
        tickets=tickets,
        skipped_rule_ids=sorted(r.rule_id for r in due if r.rule_id in covered),
    )


async def apply(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> RecertificationResult:
    """Move the next review of every confirmed rule ahead after the owner approved."""
    ticket = await common.require_ticket(
        session, principal, ticket_id, TicketType.RULE_RECERTIFICATION, now, for_update=True
    )
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    state = ticket.model.state
    if state != APPROVED:
        raise common.conflict(
            "not_approved", "Only an approved recertification applies", state=state
        )
    approvals = (await decided_approvals(session, [ticket_id])).get(ticket_id, ())
    requirement = requirement_for_request(TicketType.RULE_RECERTIFICATION)
    if requirement is None or not independently_approved(requirement, approvals, ticket.resource):
        raise common.forbidden("not_approved", "The recertification lacks the owner's approval")
    records = await store.recertification_records(session, ticket_id)
    if not records:
        raise common.not_found("Recertification")
    next_review = now + REVIEW_INTERVAL
    rule_ids = sorted(r.rule_id for _, r in records)
    rows = await session.scalars(
        select(Provenance).where(Provenance.object_id.in_(rule_ids)).with_for_update()
    )
    for row in rows:
        row.next_review_at = next_review
    for entity, record in records:
        entity.attributes = record.model_copy(update={"applied_at": now}).model_dump(
            mode="json", by_alias=True
        )
    met = await common.move(session, ticket.row, IMPLEMENTED, now)
    payload: dict[str, JsonValue] = {
        "verb": "recertified",
        "object": f"{len(rule_ids)} firewall rule{'s' if len(rule_ids) != 1 else ''}",
        "ruleIds": list(rule_ids),
        "nextReviewAt": next_review.isoformat(),
        "fromState": state,
        "toState": IMPLEMENTED,
        "slaMet": list(met),
    }
    common.emit_ticket_event(
        session, common.RECERTIFICATION_APPLIED, ticket_id, principal.user_id, payload
    )
    await session.flush()
    return RecertificationResult(
        ticket_id=ticket_id, state=IMPLEMENTED, rule_ids=rule_ids, next_review_at=next_review
    )
