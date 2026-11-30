"""The risk page of a user (``getUserRisk``) and the case opened from it (``openUserRiskCase``).

Order of a read (NFR-04, NFR-06, NFR-07):

1. A caller without a business role gets 404, as for the entity graph (KN-033 KT-F2); an
   unknown, hidden or non-user entity answers 404 too.
2. Every read runs under the caller's row level security (``get_authorized_session``):
   the user entity through the graph's visibility rule, the linked work items through the
   ticket read policy (``tickets.service.readable``, CID titles masked as ``getTicket``
   masks them), the linked entities through the same visibility rule.
3. The HR envelope is masked by ``vibesoar_api.entities.restricted.redact_entities``,
   exactly as ``getEntity`` masks it; the history shows restricted points only when that
   envelope came back unmasked.
4. The audit records are written last and committed before the response leaves: one
   ``entity.read`` per unmasked envelope (from ``redact_entities``), one ``ticket.read``
   per ``cid`` work item returned.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

import structlog
from fastapi import Request
from pydantic import JsonValue, ValidationError
from sqlalchemy import ColumnElement, and_, distinct, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities import service as entities
from vibesoar_api.entities.restricted import redact_entities
from vibesoar_api.entities.visibility import VisibilityRule
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import mutations
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.tagging import tagged_none
from vibesoar_api.ueba_risk.case import case_description, case_title
from vibesoar_api.ueba_risk.providers import Sources, sources_of, ueba_provider
from vibesoar_api.ueba_risk.scores import FinishedDecision, alert_risk_score, risk_score
from vibesoar_api.ueba_risk.stored import (
    EXTERNAL_ATTRIBUTE,
    RESTRICTED_ATTRIBUTE,
    UEBA_ATTRIBUTE,
    stored_alert_risk,
    stored_restricted,
    stored_score,
)
from vibesoar_contracts.decisions import DecisionStatus, ScoreRecord
from vibesoar_contracts.entities import Entity, NeighbourhoodQuery
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    ErrorCode,
    Priority,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.tickets import TicketCreate, TicketMaskedField
from vibesoar_contracts.ueba import (
    MAX_ENTITIES,
    MAX_HISTORY,
    MAX_TICKETS,
    RiskEntity,
    RiskLink,
    RiskScore,
    RiskTicket,
    RiskTicketMaskedField,
    UserRisk,
    UserRiskCaseCreate,
)
from vibesoar_db.models import ActivityEntry, AssignmentGroup, Decision, EntityAlias
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK
from vibesoar_policy.classification import has_business_role
from vibesoar_policy.testing import excluded_tags

log = structlog.get_logger("vibesoar.ueba_risk")

MAX_LINK_CANDIDATES: Final = 200
"""Work items a read looks at before the read policy; at most ``MAX_TICKETS`` are shown."""
CASE_CLASSIFICATION: Final = Classification.CONFIDENTIAL
"""The incident names an employee's account: never ``internal``."""
CASE_TYPE: Final = TicketType.INCIDENT
"""``openUserRiskCase`` opens an incident, never an ``insider_case`` (ADR 0029 IR9, IRG1)."""
DETECTION_TEAM: Final = "soc-l2"
"""The first detection team (ADR 0029 IR9: SOC L2), as the CTI advisories route theirs
(ADR 0030 CT5). It must exist and own the detection capability, else 409
``no_detection_team``; never the team that owns UEBA or insider risk."""
PRIORITY_OF_BAND: Final = {"high": Priority.HIGH, "medium": Priority.MEDIUM, "low": Priority.LOW}


_LOGIN = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")


def _login(entity_id: str, asked: str) -> str:
    """The user's login: the canonical entity's key, or the one asked for when the key is
    no login (an entity first known by another alias)."""
    key = entity_id.split(":", 1)[1]
    return key if _LOGIN.fullmatch(key) else asked.lower()


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "User not found")


@dataclass(frozen=True)
class _User:
    entity: Entity
    aliases: tuple[str, ...]


async def _user(
    session: AsyncSession, principal: Principal, user_id: str, rule: VisibilityRule
) -> _User:
    if not has_business_role(principal):
        raise _not_found()
    entity = await entities.get_entity(
        session, f"{EntityKind.USER.value}:{user_id.lower()}", rule.entities(principal)
    )
    if entity is None or entity.kind is not EntityKind.USER:
        raise _not_found()
    found = await session.scalars(
        select(EntityAlias.alias).where(EntityAlias.entity_id == entity.id)
    )
    return _User(entity=entity, aliases=tuple(dict.fromkeys([entity.id, *found])))


async def _decisions(session: AsyncSession, subjects: Sequence[str]) -> list[FinishedDecision]:
    """The newest finished ``ueba_user_risk`` decisions of the user, oldest first."""
    rows = await session.scalars(
        select(Decision)
        .where(
            Decision.point == DecisionPoint.UEBA_USER_RISK,
            Decision.subject.in_(subjects),
            Decision.testing.is_(False),
            Decision.status.in_((DecisionStatus.DECIDED, DecisionStatus.FALLBACK)),
            Decision.record.is_not(None),
            Decision.decided_at.is_not(None),
        )
        .order_by(Decision.decided_at.desc(), Decision.id.desc())
        .limit(MAX_HISTORY)
    )
    found: list[FinishedDecision] = []
    rejected = 0
    for row in rows:
        if row.decided_at is None:
            continue
        try:
            record = ScoreRecord.model_validate(row.record)
        except ValidationError:
            rejected += 1
            continue
        found.append(
            FinishedDecision(
                decided_at=row.decided_at,
                status=row.status,
                flow_id=row.flow_id,
                flow_version=row.flow_version,
                fallback_reason=None if row.fallback_reason is None else row.fallback_reason.value,
                record=record,
            )
        )
    if rejected:
        log.warning("ueba_risk.history_records_rejected", count=rejected)
    found.reverse()
    return found


async def _linked_tickets(
    session: AsyncSession,
    principal: Principal,
    aliases: Sequence[str],
    visible: ColumnElement[bool],
    now: datetime,
) -> tuple[list[RiskTicket], list[tickets.LoadedTicket]]:
    """The person's work items, linked by a signal or an activity entry, as serialized for
    the caller: a masked priority is withheld (AN-083), never the stored one.

    Never an insider case, for any reader (ADR 0029 IR4, AN-023): no path from the person
    to a case, before or after a reveal. ``tickets.readable`` refuses one too."""
    by_signal = set(
        await session.scalars(
            select(distinct(SignalRow.ticket_id))
            .where(
                SignalRow.ticket_id.is_not(None),
                or_(*(SignalRow.entity_refs.contains([alias]) for alias in aliases)),
            )
            .limit(MAX_LINK_CANDIDATES)
        )
    )
    by_activity = set(
        await session.scalars(
            select(distinct(ActivityEntry.ticket_id))
            .where(ActivityEntry.entity_ref.in_(aliases))
            .limit(MAX_LINK_CANDIDATES)
        )
    )
    ids = {i for i in by_signal | by_activity if i is not None}
    if not ids:
        return [], []
    hidden_tags = excluded_tags((), include_testing=False)
    condition = and_(TicketRow.id.in_(ids), tickets.not_insider_case(), visible)
    if hidden_tags:
        condition = and_(condition, tagged_none(hidden_tags))
    rows = list(
        await session.scalars(
            select(TicketRow)
            .where(condition)
            .order_by(TicketRow.created_at.desc(), TicketRow.id)
            .limit(MAX_LINK_CANDIDATES)
        )
    )
    shown: list[RiskTicket] = []
    loaded: list[tickets.LoadedTicket] = []
    for ticket in await tickets.hydrate(session, rows, now):
        if len(shown) >= MAX_TICKETS or not tickets.readable(principal, ticket):
            continue
        serialized = tickets.serialize(principal, ticket)
        title = serialized.get("title")
        named = serialized.get("maskedFields")
        masked = [
            field
            for field in RiskTicketMaskedField
            if isinstance(named, list) and TicketMaskedField(field.value) in named
        ]
        via = [
            link
            for link, members in ((RiskLink.SIGNAL, by_signal), (RiskLink.ACTIVITY, by_activity))
            if ticket.model.id in members
        ]
        shown.append(
            RiskTicket(
                id=ticket.model.id,
                type=ticket.model.type,
                title=title if isinstance(title, str) and title else CID_MASK,
                state=ticket.model.state,
                priority=None
                if RiskTicketMaskedField.PRIORITY in masked
                else ticket.model.priority,
                classification=ticket.model.classification,
                created_at=ticket.model.created_at,
                via=via,
                masked_fields=masked,
            )
        )
        loaded.append(ticket)
    return shown, loaded


async def _linked_entities(
    session: AsyncSession, entity_id: str, visible: ColumnElement[bool]
) -> list[RiskEntity]:
    found = await entities.get_neighbourhood(
        session, entity_id, NeighbourhoodQuery(depth=1), visible
    )
    if found is None:
        return []
    nodes = {e.id: e for e in found.entities}
    linked: list[RiskEntity] = []
    for edge in found.edges:
        outgoing = edge.from_ == entity_id
        other = nodes.get(edge.to if outgoing else edge.from_)
        if other is None or other.id == entity_id:
            continue
        linked.append(
            RiskEntity(
                id=other.id,
                kind=other.kind,
                display_name=other.display_name,
                edge_kind=edge.kind,
                outgoing=outgoing,
            )
        )
    return linked[:MAX_ENTITIES]


def _envelope_topic(value: JsonValue) -> str | None:
    topic = value.get("needToKnow") if isinstance(value, dict) else None
    return topic if isinstance(topic, str) and topic else None


def _scores(
    attributes: dict[str, JsonValue],
    decisions: Sequence[FinishedDecision],
    sources: Sources,
) -> list[RiskScore]:
    """Each source's score, in the provider's order: KNOTS Simple UEBA's (or the overlay
    product's) is the stored ``ueba`` attribute, an alert-risk product's its entry of
    ``uebaExternal`` (FT-022), read only when the provider names the product.
    ``attributes`` are already redacted for the caller."""
    found: list[RiskScore] = []
    stored = stored_score(attributes.get(UEBA_ATTRIBUTE)) if sources.score else None
    if stored is not None:
        envelope = attributes.get(RESTRICTED_ATTRIBUTE)
        found.append(
            risk_score(
                stored,
                stored_restricted(envelope) if envelope is not None else None,
                has_envelope=envelope is not None,
                envelope_topic=_envelope_topic(envelope),
                decisions=decisions,
            )
        )
    for product in sources.alert_risk:
        external = stored_alert_risk(attributes.get(EXTERNAL_ATTRIBUTE), product)
        if external is not None:
            found.append(alert_risk_score(external))
    return found


async def user_risk(
    session: AsyncSession,
    principal: Principal,
    user_id: str,
    rule: VisibilityRule,
    now: datetime,
    request: Request,
) -> UserRisk:
    """A person's risk page. The masking and its audit records come last: they commit the
    transaction."""
    user = await _user(session, principal, user_id, rule)
    entity = user.entity
    sources = sources_of(await ueba_provider(session))
    decisions = await _decisions(session, user.aliases) if sources.score else []
    linked, loaded = await _linked_tickets(
        session, principal, user.aliases, rule.tickets(principal), now
    )
    related = await _linked_entities(session, entity.id, rule.entities(principal))
    (redacted,) = await redact_entities(session, principal, [entity], request=request)
    await tickets.audit_reads(session, principal, request, loaded)
    return UserRisk(
        user_id=_login(entity.id, user_id),
        entity_id=entity.id,
        display_name=entity.display_name,
        scores=_scores(dict(redacted.attributes), decisions, sources),
        tickets=linked,
        entities=related,
    )


def _conflict(reason: str, message: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


async def _detection_team(session: AsyncSession) -> str:
    team = await session.scalar(
        select(AssignmentGroup.id).where(
            AssignmentGroup.id == DETECTION_TEAM,
            AssignmentGroup.capability == Capability.DETECTION,
        )
    )
    if team is None:
        raise _conflict("no_detection_team", "The first detection team does not exist")
    return team


def _case_score(entity: Entity, sources: Sources) -> RiskScore | None:
    """The score a case is opened with: the first source the page shows, public parts
    only (the envelope is never read for a case)."""
    stored = stored_score(entity.attributes.get(UEBA_ATTRIBUTE)) if sources.score else None
    if stored is not None:
        return risk_score(
            stored,
            None,
            has_envelope=RESTRICTED_ATTRIBUTE in entity.attributes,
            envelope_topic=None,
        )
    for product in sources.alert_risk:
        external = stored_alert_risk(entity.attributes.get(EXTERNAL_ATTRIBUTE), product)
        if external is not None:
            return alert_risk_score(external)
    return None


async def open_case(
    session: AsyncSession,
    principal: Principal,
    user_id: str,
    body: UserRiskCaseCreate,
    rule: VisibilityRule,
    now: datetime,
) -> str:
    """Create the incident of a possible account compromise for the first detection team
    and return its id (ADR 0029 IR9). It is never an ``insider_case``. Only the public score
    goes into it: a restricted factor is named, never its value (NFR-07). The one ``ticket.created``
    event of ``tickets.mutations.create`` is the action's audit record and activity
    entry."""
    user = await _user(session, principal, user_id, rule)
    score = _case_score(user.entity, sources_of(await ueba_provider(session)))
    if score is None:
        raise _conflict("no_score", "The user has no UEBA score")
    team = await _detection_team(session)
    return await mutations.create(
        session,
        principal,
        TicketCreate(
            type=CASE_TYPE,
            title=case_title(user.entity.display_name, score),
            description_md=case_description(user.entity.id, body.reason, score),
            priority=body.priority or PRIORITY_OF_BAND[score.band.value],
            classification=CASE_CLASSIFICATION,
            assignment_group_id=team,
        ),
        now,
    )
