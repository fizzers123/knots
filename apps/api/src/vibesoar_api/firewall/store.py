"""Rules, change records and recertification records in the entity graph.

- A **rule** is an entity of kind ``firewall_rule`` (``firewall_rule:fw-zh-01-88``). Its
  normalized policy is ``attributes.policy``; product fields from other sources may sit
  next to it and are ignored. Its ``provenance`` row names the request ticket, owners,
  reason and next review.
- A **record** is the firewall module's part of a ticket about a rule: the proposal of a
  ``firewall_change`` or the scope of a ``rule_recertification``. It is an entity
  ``<rule id>~<ticket id>`` with a ``provenance`` row whose request ticket is that ticket
  and whose business owner is the rule's owner. That row is what makes the rule's owner
  the data owner of the ticket for the four-eyes engine (``tickets.service.data_owners``).
  Records carry the ticket's classification, so entity visibility hides them like the
  ticket.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, Field, ValidationError
from sqlalchemy import ColumnElement, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.rulebase import Rule
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.decisions import Decision
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.firewall import (
    MAX_REASON,
    FirewallChangeKind,
    PushRecord,
    RiskAssessment,
    RuleId,
    RuleProvenance,
    RuleSnapshot,
    Verification,
)
from vibesoar_contracts.ids import GroupId, TicketId, UserId
from vibesoar_db.models import Entity, Provenance

POLICY_KEY = "policy"
RECORD_SEPARATOR = "~"
CHANGE_RECORD = "firewall_change"
RECERTIFICATION_RECORD = "rule_recertification"


class ChangeRecord(ContractModel):
    record: Literal["firewall_change"] = "firewall_change"
    classification: Classification
    ticket_id: TicketId
    rule_id: RuleId
    kind: FirewallChangeKind
    reason_md: str = Field(max_length=MAX_REASON)
    source_ticket_id: TicketId
    request_ticket_id: TicketId | None
    requested_by: UserId
    business_owner_id: UserId | None
    current: RuleSnapshot
    proposed: RuleSnapshot
    risk: RiskAssessment
    """The contract view: the assessment's risk class and the findings it can name, or
    ``high`` while the assessment is pending (fail closed). The usage is KNOTS'."""
    assessment: Decision | None = None
    """The change risk assessment (``firewall_change_risk``) with the flow version that
    decided it: ``pending`` until the worker has decided it (SM-011). ``None`` on records
    proposed before KNOTS Simple decided the risk."""
    push: PushRecord | None = None
    verification: Verification | None = None
    created_at: AwareDatetime


class RecertificationRecord(ContractModel):
    record: Literal["rule_recertification"] = "rule_recertification"
    classification: Classification = Classification.INTERNAL
    ticket_id: TicketId
    rule_id: RuleId
    business_owner_id: UserId | None
    orphaned: bool
    created_at: AwareDatetime
    applied_at: AwareDatetime | None = None


@dataclass(frozen=True)
class StoredRule:
    entity: Entity
    snapshot: RuleSnapshot
    provenance: Provenance | None

    @property
    def rule_id(self) -> str:
        return self.entity.id

    @property
    def rule(self) -> Rule:
        return Rule.of(self.entity.id, self.snapshot)

    def provenance_model(self) -> RuleProvenance | None:
        row = self.provenance
        if row is None:
            return None
        return RuleProvenance(
            request_ticket_id=row.request_ticket_id,
            business_owner_id=row.business_owner_id,
            technical_owner_group_id=row.technical_owner_group_id,
            reason=row.reason,
            next_review_at=row.next_review_at,
        )


def record_id(rule_id: str, ticket_id: str) -> str:
    return f"{rule_id}{RECORD_SEPARATOR}{ticket_id.lower()}"


def _is_rule() -> ColumnElement[bool]:
    return Entity.kind == EntityKind.FIREWALL_RULE


def _not_record() -> ColumnElement[bool]:
    return Entity.id.not_like(f"%{RECORD_SEPARATOR}%")


def snapshot_of(entity: Entity) -> RuleSnapshot | None:
    raw = entity.attributes.get(POLICY_KEY)
    if not isinstance(raw, dict):
        return None
    try:
        return RuleSnapshot.model_validate(raw)
    except ValidationError:
        return None


async def load_rules(
    session: AsyncSession,
    visible: ColumnElement[bool] | None = None,
    rule_ids: Sequence[str] | None = None,
    *,
    for_update: bool = False,
) -> list[StoredRule]:
    """Imported rules (with a valid normalized policy) the filter lets through."""
    stmt = (
        select(Entity, Provenance)
        .outerjoin(Provenance, Provenance.object_id == Entity.id)
        .where(_is_rule(), _not_record(), visible if visible is not None else true())
        .order_by(Entity.id)
    )
    if rule_ids is not None:
        stmt = stmt.where(Entity.id.in_(list(rule_ids)))
    if for_update:
        stmt = stmt.with_for_update(of=Entity)
    rules: list[StoredRule] = []
    for entity, provenance in await session.execute(stmt):
        snapshot = snapshot_of(entity)
        if snapshot is not None:
            rules.append(StoredRule(entity=entity, snapshot=snapshot, provenance=provenance))
    return sorted(rules, key=lambda r: (r.snapshot.policy_id, r.rule_id))


async def load_rule(
    session: AsyncSession, rule_id: str, visible: ColumnElement[bool] | None = None
) -> StoredRule | None:
    found = await load_rules(session, visible, [rule_id.lower()])
    return found[0] if found else None


async def _records(
    session: AsyncSession,
    *,
    ticket_id: str | None = None,
    rule_ids: Sequence[str] | None = None,
    for_update: bool = False,
) -> list[Entity]:
    stmt = select(Entity).where(_is_rule(), Entity.id.like(f"%{RECORD_SEPARATOR}%"))
    if ticket_id is not None:
        stmt = stmt.where(Entity.id.like(f"%{RECORD_SEPARATOR}{ticket_id.lower()}"))
    if rule_ids is not None:
        prefixes = [f"{r}{RECORD_SEPARATOR}%" for r in rule_ids]
        if not prefixes:
            return []
        stmt = stmt.where(or_(*(Entity.id.like(p) for p in prefixes)))
    if for_update:
        stmt = stmt.with_for_update()
    return list(await session.scalars(stmt.order_by(Entity.id)))


async def change_record(
    session: AsyncSession, ticket_id: str, *, for_update: bool = False
) -> tuple[Entity, ChangeRecord] | None:
    """The change record of a FW-CHG ticket (``for_update``: locked, so the worker's
    assessment projection waits for a push or verify and never races it)."""
    for entity in await _records(session, ticket_id=ticket_id, for_update=for_update):
        try:
            record = ChangeRecord.model_validate(entity.attributes)
        except ValidationError:
            continue
        if record.ticket_id == ticket_id:
            return entity, record
    return None


async def recertification_records(
    session: AsyncSession, ticket_id: str
) -> list[tuple[Entity, RecertificationRecord]]:
    found: list[tuple[Entity, RecertificationRecord]] = []
    for entity in await _records(session, ticket_id=ticket_id):
        try:
            record = RecertificationRecord.model_validate(entity.attributes)
        except ValidationError:
            continue
        if record.ticket_id == ticket_id:
            found.append((entity, record))
    return found


async def record_tickets(session: AsyncSession, rule_ids: Sequence[str]) -> dict[str, list[str]]:
    """Ticket ids of the records per rule (changes and recertifications)."""
    result: dict[str, list[str]] = {}
    wanted = set(rule_ids)
    for entity in await _records(session, rule_ids=list(rule_ids)):
        ticket = entity.attributes.get("ticketId")
        rule = entity.attributes.get("ruleId")
        if isinstance(ticket, str) and isinstance(rule, str) and rule in wanted:
            result.setdefault(rule, []).append(ticket)
    return result


def add_record(
    session: AsyncSession,
    *,
    rule_id: str,
    ticket_id: str,
    display_name: str,
    attributes: dict[str, object],
    business_owner_id: str | None,
    technical_owner_group_id: GroupId | None,
    reason: str,
    next_review_at: datetime | None = None,
) -> str:
    """Insert a record entity and its provenance (the caller flushes)."""
    entity_id = record_id(rule_id, ticket_id)
    session.add(
        Entity(
            id=entity_id,
            kind=EntityKind.FIREWALL_RULE,
            display_name=display_name[:300],
            attributes=attributes,
            sources=[],
        )
    )
    session.add(
        Provenance(
            object_id=entity_id,
            request_ticket_id=ticket_id,
            business_owner_id=business_owner_id,
            technical_owner_group_id=technical_owner_group_id,
            reason=reason[:MAX_REASON],
            next_review_at=next_review_at,
        )
    )
    return entity_id
