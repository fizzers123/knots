"""The portal's part of a request, stored in the shared tables (no tables of its own).

Like the firewall and identity modules, a request is recorded as an entity plus a
``provenance`` row whose request ticket is the new work item. That row names the owner
(service owner, group owner or the destination's service owner), which makes them the
data owner of the ticket for the four-eyes engine (``tickets.service.data_owners``).

Access requests
    - The **request record** ``application:portal-request~<ticket id>`` holds the details
      (``AccessDetails``: entitlement, person, period, whether a live grant already
      existed, and which SoD assessment its activity note was written for). One per
      ticket. The **segregation-of-duties conflicts**: the catalog check at submission
      (:func:`catalog_conflicts`, stored) is the floor; once the request's ``identity_sod``
      assessment (KNOTS Simple Identity Governance, SM-012) is decided by its flow, the
      flow's conflicts are added (the union, applied when the record is read,
      :func:`access_details`). Pending, fallback (fail closed) or failed assessments never
      remove a conflict the catalog finds.
    - The **grant record** is what the request would grant, written only when no live
      grant exists (it never overwrites one that belongs to another live request):
      a directory group is the identity module's membership
      ``group:<groupId>:member:<userId>`` in state ``requested`` (the identity reconciler
      provisions it once the request is approved and closes it after a rejection); an
      application role is ``application:<entitlementId>~<userId>``
      (``objectType = role_assignment``).
    - Whether someone holds an entitlement is decided from the grant record alone: the
      membership state, or the role assignment's own fields and the state of the request
      it names. Work on one (entitlement, person) pair is serialised with a transaction
      advisory lock.

Firewall requests
    ``firewall_rule:portal~<ticket id>`` (``record = portal_firewall_request``). The ``~``
    keeps it out of the firewall module's rule lists.

Stored JSON is validated when read.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, ValidationError
from pydantic.alias_generators import to_camel
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity import decisions
from vibesoar_api.identity.decisions import Assessment
from vibesoar_api.identity.service import HELD
from vibesoar_api.identity.store import (
    StoredMembership,
    create_membership,
    load_group,
    load_membership,
    membership_entity_id,
    set_provenance,
)
from vibesoar_api.portal.catalog import BY_ID, CONFLICTS, ENTRIES, CatalogEntry, Resolved
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    EntityKind,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.identity import MembershipState
from vibesoar_contracts.inventory import Environment
from vibesoar_contracts.portal import EntitlementKind, PortService, SodConflict
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Entity, Provenance
from vibesoar_db.models import Ticket as TicketRow

ACCESS_REQUEST_RECORD = "portal_access_request"
ROLE_ASSIGNMENT = "role_assignment"
FIREWALL_RECORD = "portal_firewall_request"
SEPARATOR = "~"
PORTAL_SOURCE = "portal"

SOD_CONFLICT: Final = "sod_conflict"
"""The finding kind of an ``identity_sod`` assessment that is a conflict."""

PENDING_TICKET_STATES = frozenset({"open", "waiting_for_approval"})
GRANTED_TICKET_STATES = frozenset({"approved", "implemented"})


class _Stored(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="ignore",
        frozen=True,
    )


class AccessDetails(_Stored):
    object_type: Literal["portal_access_request"] = "portal_access_request"
    classification: Literal["internal"] = "internal"
    ticket_id: str
    entitlement_id: str
    for_user_id: str
    requested_by: str
    starts_at: AwareDatetime
    ends_at: AwareDatetime | None = None
    sod_conflicts: list[SodConflict] = Field(default_factory=list, max_length=50)
    """The catalog check at submission (the floor); see :func:`access_details`."""
    existing_grant: bool = False
    """A live grant existed already (another person asked): IAM dedupes."""
    assessment_noted: str | None = None
    """The ``identity_sod`` decision whose activity note was written (the identity
    reconciler, ``vibesoar_api.identity.assessments``)."""


class RoleAssignment(_Stored):
    object_type: Literal["role_assignment"] = "role_assignment"
    classification: Literal["internal"] = "internal"
    entitlement_id: str
    user_id: str
    service_id: str | None
    request_ticket_id: str
    starts_at: AwareDatetime
    ends_at: AwareDatetime | None = None


class FirewallRecord(_Stored):
    record: Literal["portal_firewall_request"] = "portal_firewall_request"
    classification: Literal["internal"] = "internal"
    ticket_id: str
    source_id: str
    destination_id: str
    service: PortService
    protocol: str
    port: int
    environment: Environment
    temporary_until: AwareDatetime | None = None


def _dump(model: _Stored) -> dict[str, object]:
    return dict(model.model_dump(mode="json", by_alias=True))


def request_record_id(ticket_id: str) -> str:
    return f"{EntityKind.APPLICATION.value}:portal-request{SEPARATOR}{ticket_id.lower()}"


def role_assignment_id(entitlement_id: str, user_id: str) -> str:
    return f"{EntityKind.APPLICATION.value}:{entitlement_id}{SEPARATOR}{user_id}"


def firewall_record_id(ticket_id: str) -> str:
    return f"{EntityKind.FIREWALL_RULE.value}:{PORTAL_SOURCE}{SEPARATOR}{ticket_id.lower()}"


async def lock_grant(session: AsyncSession, entitlement_id: str, user_id: str) -> None:
    """Serialise requests for one (entitlement, person) until the transaction ends."""
    key = f"portal-grant:{entitlement_id}:{user_id}"
    await session.execute(select(func.pg_advisory_xact_lock(func.hashtext(key))))


@dataclass(frozen=True)
class Holding:
    """``held_since`` is ``None`` while the entitlement is only requested."""

    held_since: datetime | None


async def _granted(session: AsyncSession, ticket_id: str) -> bool:
    """Whether a closed request was approved: decided approvals and no rejection."""
    decisions = list(
        await session.scalars(
            select(ApprovalRow.decision).where(
                ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
                ApprovalRow.subject_id == ticket_id,
                ApprovalRow.decision.is_not(None),
            )
        )
    )
    return bool(decisions) and ApprovalDecision.REJECT not in decisions


def _role_assignment(entity: Entity) -> RoleAssignment | None:
    try:
        return RoleAssignment.model_validate(entity.attributes)
    except ValidationError:
        return None


async def _role_holding(
    session: AsyncSession, entitlement_id: str, user_id: str, now: datetime
) -> Holding | None:
    entity = await session.scalar(
        select(Entity).where(
            Entity.id == role_assignment_id(entitlement_id, user_id),
            Entity.kind == EntityKind.APPLICATION,
        )
    )
    grant = None if entity is None else _role_assignment(entity)
    if grant is None or (grant.entitlement_id, grant.user_id) != (entitlement_id, user_id):
        return None
    if grant.ends_at is not None and grant.ends_at <= now:
        return None
    ticket = await session.scalar(select(TicketRow).where(TicketRow.id == grant.request_ticket_id))
    if ticket is None or ticket.requested_for_id != user_id:
        return None
    if ticket.state in PENDING_TICKET_STATES:
        return Holding(held_since=None)
    if ticket.state in GRANTED_TICKET_STATES or (
        ticket.state == "closed" and await _granted(session, ticket.id)
    ):
        return Holding(held_since=grant.starts_at)
    return None


async def _group_holding(session: AsyncSession, group_id: str, user_id: str) -> Holding | None:
    record = await load_membership(session, user_id, group_id)
    if record is None or record.data.state not in HELD:
        return None
    if record.data.state in {MembershipState.REQUESTED, MembershipState.PROVISIONING}:
        return Holding(held_since=None)
    return Holding(held_since=record.data.updated_at)


async def holding(
    session: AsyncSession, entitlement_id: str, user_id: str, now: datetime
) -> Holding | None:
    """Does ``user_id`` hold (or await) the entitlement? ``None`` if neither."""
    entry = BY_ID.get(entitlement_id)
    if entry is None:
        return None
    if entry.kind is EntitlementKind.DIRECTORY_GROUP:
        return await _group_holding(session, entry.group_id or "", user_id)
    return await _role_holding(session, entitlement_id, user_id, now)


async def sod_context(
    session: AsyncSession, entry: CatalogEntry, user_id: str, now: datetime
) -> dict[str, JsonValue]:
    """The ``identity_sod`` context of a request for ``entry`` by ``user_id``: the
    requested entitlement and every other catalog entitlement the person holds
    (``heldSince``) or has requested (``heldSince`` null). The flow decides with its own
    matrix; ``catalogConflicts`` is the catalog's rule, for the KNOTS default."""
    holdings: list[JsonValue] = []
    for other in ENTRIES:
        if other.id == entry.id:
            continue
        held = await holding(session, other.id, user_id, now)
        if held is not None:
            since = None if held.held_since is None else held.held_since.isoformat()
            holdings.append({"entitlementId": other.id, "heldSince": since})
    return {
        "entitlementId": entry.id,
        "entitlementKind": entry.kind.value,
        "riskClass": entry.risk_class.value,
        "holdings": holdings,
        "catalogConflicts": list(CONFLICTS.get(entry.id, ())),
    }


async def catalog_conflicts(
    session: AsyncSession,
    entitlement_id: str,
    conflicting: Sequence[str],
    user_id: str,
    now: datetime,
) -> list[SodConflict]:
    """The synchronous catalog check (``sod_conflicts_with``, both directions): every
    conflicting entitlement the person holds or has requested. The floor of the SoD
    warning, whatever the assessment says or whether it exists."""
    found: list[SodConflict] = []
    for other in conflicting:
        held = await holding(session, other, user_id, now)
        if held is not None:
            found.append(
                SodConflict(
                    entitlement_id=entitlement_id,
                    conflicts_with=other,
                    held_since=held.held_since,
                )
            )
    return found


def _held_since(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def assessed_conflicts(details: AccessDetails, assessment: Assessment) -> list[SodConflict] | None:
    """The conflicts of the request's SoD assessment, ``None`` unless its flow decided it
    (pending, fallback, failed or unreadable: the catalog floor alone applies). Only
    ``sod_conflict`` findings about the requested entitlement with a catalog entitlement
    count: a flow cannot name anything outside the catalog."""
    if not assessment.by_flow or assessment.record is None:
        return None
    found: dict[str, SodConflict] = {}
    for finding in assessment.record.findings:
        if finding.kind != SOD_CONFLICT:
            continue
        other = finding.fields.get("conflictsWith")
        if finding.fields.get("entitlementId") != details.entitlement_id:
            continue
        if not isinstance(other, str) or other not in BY_ID or other == details.entitlement_id:
            continue
        found.setdefault(
            other,
            SodConflict(
                entitlement_id=details.entitlement_id,
                conflicts_with=other,
                held_since=_held_since(finding.fields.get("heldSince")),
            ),
        )
    return [found[key] for key in sorted(found)][:50]


def union_conflicts(
    floor: Sequence[SodConflict], assessed: Sequence[SodConflict]
) -> list[SodConflict]:
    """The catalog floor plus every further conflict of the assessment (by the
    conflicting entitlement; the floor's entry wins, it is KNOTS' own data)."""
    found = {c.conflicts_with or "": c for c in floor}
    for conflict in assessed:
        found.setdefault(conflict.conflicts_with or "", conflict)
    return [found[key] for key in sorted(found)][:50]


async def _record(
    session: AsyncSession,
    *,
    entity_id: str,
    kind: EntityKind,
    display_name: str,
    attributes: dict[str, object],
    ticket_id: str,
    owner_id: str | None,
    technical_owner_group_id: str | None,
    reason: str,
    upsert: bool = False,
) -> None:
    statement = insert(Entity).values(
        id=entity_id,
        kind=kind,
        display_name=display_name[:300],
        attributes=attributes,
        sources=[PORTAL_SOURCE],
    )
    if upsert:
        statement = statement.on_conflict_do_update(
            index_elements=[Entity.id],
            set_={"attributes": attributes, "display_name": display_name[:300]},
        )
    await session.execute(statement)
    await set_provenance(
        session,
        object_id=entity_id,
        request_ticket_id=ticket_id,
        owner_id=owner_id,
        technical_owner_group_id=technical_owner_group_id,
        reason=reason,
        next_review_at=None,
    )


async def record_access(
    session: AsyncSession,
    *,
    resolved: Resolved,
    details: AccessDetails,
    technical_owner_group_id: str,
    reason: str,
    now: datetime,
) -> None:
    """Store the request record and, unless a live grant exists, the grant record.

    Call it under :func:`lock_grant` after checking :func:`holding`. The grant record's
    upsert only ever replaces a grant that is no longer live.
    """
    entry = resolved.entry
    await _record(
        session,
        entity_id=request_record_id(details.ticket_id),
        kind=EntityKind.APPLICATION,
        display_name=f"Access request {details.ticket_id}",
        attributes=_dump(details),
        ticket_id=details.ticket_id,
        owner_id=resolved.owner_id,
        technical_owner_group_id=technical_owner_group_id,
        reason=reason,
    )
    if details.existing_grant:
        await session.flush()
        return
    if entry.kind is EntitlementKind.DIRECTORY_GROUP:
        group = await load_group(session, entry.group_id or "")
        if group is None:  # pragma: no cover - resolved just before, in this transaction
            msg = "group vanished"
            raise LookupError(msg)
        record = await create_membership(
            session,
            StoredMembership(
                user_id=details.for_user_id,
                group_id=group.id,
                group_name=group.display_name,
                directory=group.directory,
                state=MembershipState.REQUESTED,
                request_ticket_id=details.ticket_id,
                updated_at=now,
            ),
        )
        await set_provenance(
            session,
            object_id=membership_entity_id(record.data.user_id, group.id),
            request_ticket_id=details.ticket_id,
            owner_id=resolved.owner_id,
            technical_owner_group_id=group.technical_owner_group_id or technical_owner_group_id,
            reason=reason,
            next_review_at=None,
        )
    else:
        grant = RoleAssignment(
            entitlement_id=entry.id,
            user_id=details.for_user_id,
            service_id=entry.service_id,
            request_ticket_id=details.ticket_id,
            starts_at=details.starts_at,
            ends_at=details.ends_at,
        )
        await _record(
            session,
            entity_id=role_assignment_id(entry.id, details.for_user_id),
            kind=EntityKind.APPLICATION,
            display_name=f"{details.for_user_id}: {resolved.entitlement.name}",
            attributes=_dump(grant),
            ticket_id=details.ticket_id,
            owner_id=resolved.owner_id,
            technical_owner_group_id=technical_owner_group_id,
            reason=reason,
            upsert=True,
        )
    await session.flush()


async def record_firewall(
    session: AsyncSession,
    record: FirewallRecord,
    *,
    display_name: str,
    owner_id: str | None,
    technical_owner_group_id: str,
    reason: str,
) -> str:
    entity_id = firewall_record_id(record.ticket_id)
    await _record(
        session,
        entity_id=entity_id,
        kind=EntityKind.FIREWALL_RULE,
        display_name=display_name,
        attributes=_dump(record),
        ticket_id=record.ticket_id,
        owner_id=owner_id,
        technical_owner_group_id=technical_owner_group_id,
        reason=reason,
    )
    await session.flush()
    return entity_id


async def access_details(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, AccessDetails]:
    """The request record of each of ``ticket_ids`` (if any), checked against its
    provenance so a record can only describe the ticket that created it."""
    if not ticket_ids:
        return {}
    ids = {request_record_id(t): t for t in ticket_ids}
    rows = await session.execute(
        select(Entity, Provenance.request_ticket_id)
        .join(Provenance, Provenance.object_id == Entity.id)
        .where(Entity.id.in_(list(ids)), Entity.kind == EntityKind.APPLICATION)
    )
    found: dict[str, AccessDetails] = {}
    for entity, request_ticket_id in rows:
        try:
            details = AccessDetails.model_validate(entity.attributes)
        except ValidationError:
            continue
        ticket_id = ids[entity.id]
        if details.ticket_id == ticket_id == request_ticket_id:
            found[ticket_id] = details
    assessed = await decisions.latest(session, DecisionPoint.IDENTITY_SOD, list(found))
    for ticket_id, assessment in assessed.items():
        details = found[ticket_id]
        conflicts = assessed_conflicts(details, assessment)
        if conflicts is not None:
            union = union_conflicts(details.sod_conflicts, conflicts)
            found[ticket_id] = details.model_copy(update={"sod_conflicts": union})
    return found


async def firewall_details(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, FirewallRecord]:
    """The portal firewall record of each of ``ticket_ids`` (if any), checked against its
    provenance like :func:`access_details`."""
    if not ticket_ids:
        return {}
    ids = {firewall_record_id(t): t for t in ticket_ids}
    rows = await session.execute(
        select(Entity, Provenance.request_ticket_id)
        .join(Provenance, Provenance.object_id == Entity.id)
        .where(Entity.id.in_(list(ids)), Entity.kind == EntityKind.FIREWALL_RULE)
    )
    found: dict[str, FirewallRecord] = {}
    for entity, request_ticket_id in rows:
        try:
            record = FirewallRecord.model_validate(entity.attributes)
        except ValidationError:
            continue
        ticket_id = ids[entity.id]
        if record.ticket_id == ticket_id == request_ticket_id:
            found[ticket_id] = record
    return found
