"""Import the rulebase, hit counts and provenance from the firewall into the entity graph.

- Zones and rules are upserted through ``vibesoar_api.entities`` (identity resolution,
  source attribution, one ``entity.*`` outbox event per changed node or edge).
- Edges: rule ``located_in`` its source zone, rule ``allowed_by`` its destination zone.
- Provenance is created on the first import from what the firewall reports. After that
  KNOTS is the source of truth and the row is not overwritten. A request ticket or
  owner that KNOTS does not know is not recorded, so the rule counts as orphaned.
- Every orphaned rule without an open recertification gets a ``rule_recertification``
  ticket (FW-RCT) for its technical owner group.
- After the import the worker selects the rules due for recertification again
  (``vibesoar.firewall.select_rules`` with ``force``, KNOTS Simple, SM-011).
- The import itself emits one ``firewall.rulebase_imported`` event (audit only; it is
  about no ticket, so it has no activity entry).
"""

import re
from collections import Counter
from datetime import datetime, timedelta

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities import EdgeObservation, EntityObservation, upsert_edge, upsert_entity
from vibesoar_api.firewall import assessment, common, store
from vibesoar_api.firewall.fortigate import AddressBook, FortiGatePolicy, snapshot
from vibesoar_api.firewall.gateway import FirewallGateway, GatewayError, InventoryPolicy
from vibesoar_api.firewall.risk import WINDOW_DAYS
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import mutations
from vibesoar_contracts.enums import EdgeKind, Priority, TicketType
from vibesoar_contracts.firewall import RulebaseImport
from vibesoar_contracts.ids import TICKET_ID_PATTERN
from vibesoar_contracts.tickets import TicketCreate
from vibesoar_db.models import AssignmentGroup, Provenance, Ticket, User

REVIEW_INTERVAL = timedelta(days=365)
"""Rules are recertified yearly."""
OPEN_STATES = frozenset({"open", "waiting_for_approval", "approved", "implemented"})

_TICKET_ID = re.compile(TICKET_ID_PATTERN)


async def _known_users(session: AsyncSession, ids: set[str]) -> set[str]:
    if not ids:
        return set()
    return set(await session.scalars(select(User.id).where(User.id.in_(ids))))


async def _known_groups(session: AsyncSession, ids: set[str]) -> set[str]:
    return set(await session.scalars(select(AssignmentGroup.id).where(AssignmentGroup.id.in_(ids))))


async def _known_tickets(session: AsyncSession, ids: set[str]) -> set[str]:
    valid = {i for i in ids if _TICKET_ID.match(i)}
    if not valid:
        return set()
    return set(await session.scalars(select(Ticket.id).where(Ticket.id.in_(valid))))


def _hits(
    policies: list[InventoryPolicy], rows: list[tuple[datetime, int]], now: datetime
) -> Counter[int]:
    start = now - timedelta(days=WINDOW_DAYS)
    wanted = {p.policy.policyid for p in policies}
    return Counter(pid for at, pid in rows if pid in wanted and start <= at <= now)


def _attributes(
    policy: FortiGatePolicy, book: AddressBook, firewall: str, hits_90d: int | None
) -> dict[str, JsonValue]:
    rule = snapshot(policy, book)
    return {
        store.POLICY_KEY: rule.model_dump(mode="json", by_alias=True),
        "firewall": firewall,
        "service": ", ".join(rule.services),
        "hitCount": policy.hit_count,
        "hits90d": hits_90d,
        "lastHit": None if policy.last_hit is None else policy.last_hit.isoformat(),
        "comments": policy.comments,
    }


async def open_recertification(session: AsyncSession, rule_ids: list[str]) -> set[str]:
    """Rules that already have an open recertification ticket."""
    per_rule = await store.record_tickets(session, rule_ids)
    ids = {t for tickets in per_rule.values() for t in tickets if t.startswith("FW-RCT-")}
    if not ids:
        return set()
    open_ids = set(
        await session.scalars(
            select(Ticket.id).where(Ticket.id.in_(ids), Ticket.state.in_(OPEN_STATES))
        )
    )
    return {rule for rule, tickets in per_rule.items() if open_ids & set(tickets)}


async def import_rulebase(
    session: AsyncSession, principal: Principal, gateway: FirewallGateway, now: datetime
) -> RulebaseImport:
    """Import the firewall's rulebase. When the traffic log cannot be read, the hit counts
    stay and the 90-day usage is unknown."""
    common.require_operator(principal)
    try:
        inventory = await gateway.inventory()
        book = AddressBook(await gateway.addresses())
    except GatewayError as error:
        raise common.gateway_failure(error) from None
    try:
        traffic = await gateway.traffic()
        rows: list[tuple[datetime, int]] | None = [(r.at, r.policyid) for r in traffic.rows]
    except GatewayError:
        rows = None
    hits = _hits(inventory.policies, rows or [], now)
    source = gateway.connector_id

    zone_ids: list[str] = []
    for zone in inventory.zones:
        attributes: dict[str, JsonValue] = {"network": zone.network}
        await upsert_entity(
            session,
            EntityObservation(
                id=zone.entity_id,
                display_name=zone.display_name,
                attributes=attributes,
                source=source,
            ),
            actor_id=principal.user_id,
        )
        zone_ids.append(zone.entity_id)

    reported = [p.policy.provenance for p in inventory.policies if p.policy.provenance is not None]
    users = await _known_users(session, {o for p in reported if (o := p.business_owner_id)})
    groups = await _known_groups(
        session,
        {g for p in reported if (g := p.technical_owner_group_id)} | {common.FIREWALL_GROUP},
    )
    tickets = await _known_tickets(session, {t for p in reported if (t := p.request_ticket_id)})

    rule_ids: list[str] = []
    orphaned: list[tuple[str, str, int, str | None]] = []
    for item in inventory.policies:
        policy = item.policy
        firewall = policy.firewall or source
        observed = await upsert_entity(
            session,
            EntityObservation(
                id=item.entity_id,
                display_name=item.display_name,
                attributes=_attributes(
                    policy, book, firewall, None if rows is None else hits[policy.policyid]
                ),
                source=source,
            ),
            actor_id=principal.user_id,
        )
        rule_id = observed.entity_id
        rule_ids.append(rule_id)
        rule = snapshot(policy, book)
        for zone_ref, kind in (
            (rule.source_zone_id, EdgeKind.LOCATED_IN),
            (rule.destination_zone_id, EdgeKind.ALLOWED_BY),
        ):
            if zone_ref is not None and zone_ref in zone_ids:
                await upsert_edge(
                    session,
                    EdgeObservation.model_validate(
                        {"from": rule_id, "to": zone_ref, "kind": kind, "source": source}
                    ),
                    actor_id=principal.user_id,
                )

        row = await session.scalar(select(Provenance).where(Provenance.object_id == rule_id))
        if row is None:
            reported_row = policy.provenance
            created = reported_row.created_at if reported_row is not None else None
            request = reported_row.request_ticket_id if reported_row is not None else None
            owner = reported_row.business_owner_id if reported_row is not None else None
            group = reported_row.technical_owner_group_id if reported_row is not None else None
            row = Provenance(
                object_id=rule_id,
                request_ticket_id=request if request in tickets else None,
                business_owner_id=owner if owner in users else None,
                technical_owner_group_id=group if group in groups else None,
                reason=(reported_row.reason if reported_row is not None else "")[:2000],
                next_review_at=(created or now) + REVIEW_INTERVAL,
            )
            session.add(row)
            await session.flush()
        if row.request_ticket_id is None:
            orphaned.append((rule_id, firewall, policy.policyid, row.technical_owner_group_id))

    covered = await open_recertification(session, [r for r, *_ in orphaned])
    opened: list[str] = []
    for rule_id, firewall, policy_id, group in orphaned:
        if rule_id in covered:
            continue
        group_id = group if group in groups else common.FIREWALL_GROUP
        if group_id not in groups:
            continue
        ticket_id = await mutations.create(
            session,
            principal,
            TicketCreate(
                type=TicketType.RULE_RECERTIFICATION,
                title=f"Recertify orphaned rule #{policy_id} on {firewall}",
                description_md=(
                    f"Rule `{rule_id}` has no request ticket. Find its business owner, "
                    "confirm the business need or remove the rule."
                ),
                priority=Priority.MEDIUM,
                assignment_group_id=group_id,
            ),
            now,
        )
        record = store.RecertificationRecord(
            ticket_id=ticket_id,
            rule_id=rule_id,
            business_owner_id=None,
            orphaned=True,
            created_at=now,
        )
        store.add_record(
            session,
            rule_id=rule_id,
            ticket_id=ticket_id,
            display_name=f"Rule #{policy_id} recertification {ticket_id}",
            attributes=record.model_dump(mode="json", by_alias=True),
            business_owner_id=None,
            technical_owner_group_id=group_id,
            reason="Orphaned rule: no request ticket recorded.",
        )
        opened.append(ticket_id)
    await session.flush()

    firewalls = sorted(
        {f for _, f, *_ in orphaned} | {p.policy.firewall or source for p in inventory.policies}
    )
    emit(
        session,
        event_type=common.RULEBASE_IMPORTED,
        aggregate_type="firewall",
        aggregate_id=source,
        actor_id=principal.user_id,
        payload={
            "connectorId": source,
            "firewalls": list(firewalls),
            "rules": len(rule_ids),
            "zones": len(zone_ids),
            "rejected": inventory.rejected,
            "orphaned": [r for r, *_ in orphaned],
            "recertificationTicketIds": list(opened),
            "usageKnown": rows is not None,
        },
    )
    await session.flush()
    await assessment.queue(session, assessment.SELECT_TASK, assessment.SELECT_LOCK, {"force": True})
    return RulebaseImport(
        firewall=firewalls[0] if len(firewalls) == 1 else source,
        imported_at=now,
        rules=rule_ids,
        zones=zone_ids,
        orphaned=[r for r, *_ in orphaned],
        recertification_ticket_ids=opened,
    )
