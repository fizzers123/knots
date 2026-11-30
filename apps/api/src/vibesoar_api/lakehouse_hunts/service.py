"""Lakehouse hunts of a work item (LY-032, ADR 0019 section 8, LAYERS L15).

Order of every route (deny by default, no oracle):

1. **The role**, before anything is read: only ``incident_responder`` and ``analyst_l2``
   (the roles the caller works in now). Every other caller gets 403 ``no_rule``, the same
   for every ticket id.
2. **The work item**, read in the full view and unmasked (a ``cid`` item needs the
   need-to-know): unknown or unreadable is 404.
3. **A hunt item**: an incident (``SEC-INC``) or a threat hunt (``SEC-HUN``). Another work
   item lists no template and no hunt, and a hunt on it is 409 ``not_a_hunt_work_item``.

A hunt (``runLakehouseHunt``) then:

4. **picks the connector**: the one named, or the one lakehouse connector that answers
   ``lakehouse.hunt`` (none or another: 409 ``template_not_offered``; several and none
   named: 409 ``connector_ambiguous``);
5. **picks the template**: a named statement of that connector's active definition
   version (409 ``template_not_offered``); its entity kind must be the entity's (409
   ``entity_kind_mismatch``). Nothing but the template id and the typed parameters is
   sent: the broker renders the statement, the API never sees or takes SQL;
6. **runs it** through the connector's runner. An outage, a timeout or a refusal of the
   product is 503 ``connector_unavailable``; an answer that fails the kind's result model
   (CG8, LY-T9) is 503 ``result_invalid``. Nothing is stored then;
7. **keeps it**: every row is validated again as entity ids, a time and a count
   (``kinds.lakehouse.hunt_row``), at most 200 (more set ``truncated``), stored in
   ``lakehouse_hunts`` (append-only) with one outbox event ``lakehouse.hunt_run``: one
   audit record and one system note. The event carries the hunt id, the template id, the
   connector and its version, the entity id, the window, the row count and
   ``truncated``, never a row value. Committed before the answer leaves.

No row value is logged.
"""

import uuid
from datetime import datetime
from typing import Final

import structlog
from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.lakehouse_hunts import runtime
from vibesoar_api.lakehouse_hunts.runtime import HuntTemplate
from vibesoar_api.tickets import events
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorRegistry,
    ConnectorRunner,
    InvalidConnectorResponseError,
    SdkError,
)
from vibesoar_connector_sdk.kinds.lakehouse import HuntRowError, hunt_row
from vibesoar_contracts.enums import ErrorCode, Role, TicketType
from vibesoar_contracts.lakehouse_hunts import (
    AUDIT_LAKEHOUSE_HUNT_RUN,
    HUNT_TICKET_PREFIXES,
    MAX_HUNT_ROWS,
    MAX_HUNT_TEMPLATES,
    MAX_HUNTS_LISTED,
    LakehouseHuntParams,
    LakehouseHuntRefusal,
    LakehouseHuntRequest,
    LakehouseHuntResult,
    LakehouseHuntRow,
    LakehouseHuntTemplate,
)
from vibesoar_db import models as db

log = structlog.get_logger("vibesoar.lakehouse_hunts")

HUNTER_ROLES: Final = frozenset({Role.INCIDENT_RESPONDER, Role.ANALYST_L2})
HUNT_TYPES: Final = frozenset({TicketType.INCIDENT, TicketType.THREAT_HUNT})
VIA_LABEL: Final = "Lakehouse"


def _forbidden() -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def _conflict(reason: LakehouseHuntRefusal, message: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason.value})


def _unavailable(reason: LakehouseHuntRefusal, connector_id: str) -> ApiError:
    return ApiError(
        503,
        ErrorCode.CONNECTOR_UNAVAILABLE,
        "The lakehouse did not answer the hunt",
        {"reason": reason.value, "connectorId": connector_id},
    )


def may_hunt(principal: Principal) -> bool:
    """``incident_responder`` or ``analyst_l2``, in the roles the caller works in now."""
    return bool(principal.roles & HUNTER_ROLES)


async def _hunt_item(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> tuple[tickets.LoadedTicket, bool]:
    """Steps 1 to 3: the work item, and whether hunts belong to it."""
    if not may_hunt(principal):
        raise _forbidden()
    ticket = await tickets.require_readable(session, principal, ticket_id, now, unmasked=True)
    hunts = ticket.model.type in HUNT_TYPES and ticket.row.id.startswith(HUNT_TICKET_PREFIXES)
    return ticket, hunts


async def list_templates(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    ticket_id: str,
    now: datetime,
) -> list[LakehouseHuntTemplate]:
    _ticket, hunts = await _hunt_item(session, principal, ticket_id, now)
    if not hunts:
        return []
    return [
        LakehouseHuntTemplate(
            template_id=t.template_id,
            connector_id=t.connector_id,
            connector_version=t.connector_version,
            entity_kind=t.entity_kind,
        )
        for _runner, templates in await runtime.offers(session, registry)
        for t in templates
        if t.entity_kind is not None
    ][:MAX_HUNT_TEMPLATES]


async def _choose(
    session: AsyncSession, registry: ConnectorRegistry, body: LakehouseHuntRequest
) -> tuple[ConnectorRunner, HuntTemplate]:
    """Steps 4 and 5: the connector and its template, checked before anything is sent."""
    candidates = await runtime.offers(session, registry)
    if body.connector_id is not None:
        candidates = [c for c in candidates if c[0].connector_id == body.connector_id]
    if not candidates:
        raise _conflict(
            LakehouseHuntRefusal.TEMPLATE_NOT_OFFERED, "No lakehouse connector offers it"
        )
    if len(candidates) > 1:
        raise _conflict(
            LakehouseHuntRefusal.CONNECTOR_AMBIGUOUS, "Several lakehouse connectors; name one"
        )
    runner, offered = candidates[0]
    template = next((t for t in offered if t.template_id == body.template_id), None)
    if template is None:
        raise _conflict(
            LakehouseHuntRefusal.TEMPLATE_NOT_OFFERED, "The connector offers no such template"
        )
    kind = body.params.entity_id.split(":", 1)[0]
    if template.entity_kind is None or template.entity_kind.value != kind:
        raise _conflict(
            LakehouseHuntRefusal.ENTITY_KIND_MISMATCH, "The template hunts another kind of entity"
        )
    return runner, template


def _query_params(body: LakehouseHuntRequest) -> dict[str, JsonValue]:
    params = body.params
    return {
        "templateId": body.template_id,
        "entityId": params.entity_id,
        "since": params.since.isoformat(),
        "until": params.until.isoformat(),
    }


async def _run(
    runner: ConnectorRunner, body: LakehouseHuntRequest
) -> tuple[list[LakehouseHuntRow], bool]:
    try:
        answer = await runner.query(runtime.HUNT_QUERY, _query_params(body))
    except InvalidConnectorResponseError:
        raise _unavailable(LakehouseHuntRefusal.RESULT_INVALID, runner.connector_id) from None
    except (ConnectorError, SdkError) as error:
        log.warning(
            "lakehouse_hunt.unavailable",
            connector_id=runner.connector_id,
            template_id=body.template_id,
            error_type=type(error).__name__,
        )
        raise _unavailable(
            LakehouseHuntRefusal.CONNECTOR_UNAVAILABLE, runner.connector_id
        ) from None
    try:
        rows = [hunt_row(item) for item in answer.items[:MAX_HUNT_ROWS]]
    except (HuntRowError, ValidationError):
        raise _unavailable(LakehouseHuntRefusal.RESULT_INVALID, runner.connector_id) from None
    return rows, answer.truncated or len(answer.items) > MAX_HUNT_ROWS


def _to_contract(row: db.LakehouseHunt) -> LakehouseHuntResult:
    return LakehouseHuntResult(
        id=str(row.id),
        ticket_id=row.ticket_id,
        connector_id=row.connector_id,
        connector_version=row.connector_version,
        template_id=row.template_id,
        params=LakehouseHuntParams(entity_id=row.entity_id, since=row.since, until=row.until),
        rows=[LakehouseHuntRow.model_validate(r) for r in row.rows],
        truncated=row.truncated,
        requested_by=row.requested_by,
        ran_at=row.ran_at,
    )


def _event_payload(row: db.LakehouseHunt, rows: int) -> dict[str, JsonValue]:
    """Ids, the template id, the window, the row count and ``truncated``: never a row."""
    suffix = ", truncated" if row.truncated else ""
    return {
        "verb": "ran the lakehouse hunt",
        "object": f"{row.template_id} ({rows} {'row' if rows == 1 else 'rows'}{suffix})",
        "via": row.connector_id,
        "viaLabel": VIA_LABEL,
        "entityRef": row.entity_id,
        "huntId": str(row.id),
        "templateId": row.template_id,
        "connectorId": row.connector_id,
        "connectorVersion": row.connector_version,
        "since": row.since.isoformat(),
        "until": row.until.isoformat(),
        "rowCount": rows,
        "truncated": row.truncated,
    }


async def run_hunt(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    ticket_id: str,
    body: LakehouseHuntRequest,
    now: datetime,
) -> LakehouseHuntResult:
    ticket, hunts = await _hunt_item(session, principal, ticket_id, now)
    if not hunts:
        raise _conflict(
            LakehouseHuntRefusal.NOT_A_HUNT_WORK_ITEM,
            "Hunts run on incidents and threat hunts only",
        )
    runner, template = await _choose(session, registry, body)
    rows, truncated = await _run(runner, body)
    await ensure_caller(session, principal)
    row = db.LakehouseHunt(
        id=uuid.uuid4(),
        ticket_id=ticket.row.id,
        connector_id=runner.connector_id,
        connector_version=template.connector_version,
        template_id=body.template_id,
        entity_id=body.params.entity_id,
        since=body.params.since,
        until=body.params.until,
        rows=[r.model_dump(mode="json", by_alias=True) for r in rows],
        truncated=truncated,
        requested_by=principal.user_id,
        ran_at=now,
    )
    session.add(row)
    events.emit_ticket_event(
        session,
        AUDIT_LAKEHOUSE_HUNT_RUN,
        ticket.row.id,
        principal.user_id,
        _event_payload(row, len(rows)),
    )
    await session.flush()
    result = _to_contract(row)
    await session.commit()
    log.info(
        "lakehouse_hunt.run",
        ticket_id=ticket.row.id,
        connector_id=runner.connector_id,
        template_id=body.template_id,
        rows=len(rows),
        truncated=truncated,
    )
    return result


async def list_hunts(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> list[LakehouseHuntResult]:
    ticket, hunts = await _hunt_item(session, principal, ticket_id, now)
    if not hunts:
        return []
    found = await session.scalars(
        select(db.LakehouseHunt)
        .where(db.LakehouseHunt.ticket_id == ticket.row.id)
        .order_by(db.LakehouseHunt.ran_at.desc(), db.LakehouseHunt.id.desc())
        .limit(MAX_HUNTS_LISTED)
    )
    return [_to_contract(row) for row in found]


__all__ = ["HUNTER_ROLES", "list_hunts", "list_templates", "may_hunt", "run_hunt"]
