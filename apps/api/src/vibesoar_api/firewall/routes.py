"""HTTP routes of the firewall policy module, all under ``/api/v1/firewall``.

Paths, operation ids, summaries and models come from ``vibesoar_contracts.routes`` and
``vibesoar_contracts.firewall``.
"""

import ipaddress
from collections.abc import Callable
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities import VisibilityRule, get_visibility_rule
from vibesoar_api.firewall import changes, common, importer, preview, recertification, store
from vibesoar_api.firewall.gateway import FirewallGateway, get_firewall_gateway
from vibesoar_api.firewall.rulebase import analyse_path
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.routes import Endpoint, contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_api.tickets.service import open_work, scan
from vibesoar_contracts.decisions import Decision
from vibesoar_contracts.firewall import (
    FirewallChange,
    FirewallChangeCreate,
    FirewallChangePreview,
    FirewallRule,
    PathQuery,
    PathResult,
    PushRequest,
    PushResult,
    RecertificationCampaign,
    RecertificationCampaignCreate,
    RecertificationResult,
    RulebaseImport,
    RuleId,
)
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import Ticket as TicketRow

router = APIRouter(prefix=API_PREFIX)


def route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    return contract_route(router, operation_id)


GatewayDep = Annotated[FirewallGateway, Depends(get_firewall_gateway)]
VisibilityDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]
RuleIdPath = Annotated[RuleId, Path(alias="ruleId")]


def _selection(value: object) -> Decision | None:
    """The rule's newest recertification selection, as the worker stores it on the rule
    (``recertificationSelection``); anything malformed is no selection."""
    if not isinstance(value, dict):
        return None
    try:
        return Decision.model_validate(value)
    except ValidationError:
        return None


def _datetime(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


async def _rules(
    session: AsyncSession,
    principal: Principal,
    rule: VisibilityRule,
    now: datetime,
    rule_ids: list[str] | None = None,
) -> list[FirewallRule]:
    common.require_reader(principal)
    stored = await store.load_rules(session, rule.entities(principal), rule_ids)
    per_rule = await store.record_tickets(session, [r.rule_id for r in stored])
    ids = sorted({t for tickets in per_rule.values() for t in tickets})
    readable: set[str] = set()
    if ids:
        found, _ = await scan(session, principal, [TicketRow.id.in_(ids), open_work()], now)
        readable = {t.model.id for t in found}
    provenances = await preview.rule_provenances(session, principal, stored, now)
    result: list[FirewallRule] = []
    for item in stored:
        attributes = item.entity.attributes
        hit_count = attributes.get("hitCount")
        hits_90d = attributes.get("hits90d")
        firewall = attributes.get("firewall")
        provenance = provenances[item.rule_id]
        result.append(
            FirewallRule(
                id=item.rule_id,
                firewall=firewall if isinstance(firewall, str) and firewall else "unknown",
                display_name=item.entity.display_name,
                rule=item.snapshot,
                hit_count=hit_count if isinstance(hit_count, int) else 0,
                hits_90d=hits_90d if isinstance(hits_90d, int) else None,
                last_hit_at=_datetime(attributes.get("lastHit")),
                orphaned=provenance is None or provenance.request_ticket_id is None,
                provenance=provenance,
                open_ticket_ids=sorted(t for t in per_rule.get(item.rule_id, []) if t in readable),
                recertification=_selection(attributes.get("recertificationSelection")),
            )
        )
    return result


@route("listFirewallRules")
async def list_rules(
    session: SessionDep, principal: PrincipalDep, rule: VisibilityDep, now: NowDep
) -> list[FirewallRule]:
    return await _rules(session, principal, rule, now)


@route("getFirewallRule")
async def get_rule(
    rule_id: RuleIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    rule: VisibilityDep,
    now: NowDep,
) -> FirewallRule:
    found = await _rules(session, principal, rule, now, [rule_id])
    if not found:
        raise common.not_found("Firewall rule")
    return found[0]


@route("importFirewallRulebase")
async def import_rulebase(
    session: SessionDep, principal: PrincipalDep, gateway: GatewayDep, now: NowDep
) -> RulebaseImport:
    return await importer.import_rulebase(session, principal, gateway, now)


@route("analyseFirewallPath")
async def analyse(
    query: Annotated[PathQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    rule: VisibilityDep,
) -> PathResult:
    common.require_reader(principal)
    stored = await store.load_rules(session, rule.entities(principal))
    analysis = analyse_path(
        [r.rule for r in stored],
        query.source_zone_id,
        query.destination_zone_id,
        query.port,
        None if query.source_ip is None else ipaddress.ip_address(query.source_ip),
        None if query.destination_ip is None else ipaddress.ip_address(query.destination_ip),
    )
    return preview.path_result(analysis)


@route("previewFirewallChange")
async def preview_change(
    body: FirewallChangeCreate,
    session: SessionDep,
    principal: PrincipalDep,
    gateway: GatewayDep,
    rule: VisibilityDep,
    now: NowDep,
) -> FirewallChangePreview:
    return await preview.preview(session, principal, gateway, body, now, rule.entities(principal))


@route("createFirewallChange")
async def create_change(
    body: FirewallChangeCreate,
    session: SessionDep,
    principal: PrincipalDep,
    gateway: GatewayDep,
    rule: VisibilityDep,
    now: NowDep,
) -> FirewallChange:
    ticket_id = await changes.propose(
        session, principal, gateway, body, now, rule.entities(principal)
    )
    return await changes.reload(session, principal, ticket_id, now)


@route("getFirewallChange")
async def get_change(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> FirewallChange:
    return await changes.read(session, principal, ticket_id, now, request)


@route("pushFirewallChange")
async def push_change(
    ticket_id: TicketIdPath,
    body: PushRequest,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    gateway: GatewayDep,
    now: NowDep,
) -> PushResult:
    return await changes.push(session, principal, gateway, ticket_id, body, now, request)


@route("verifyFirewallChange")
async def verify_change(
    ticket_id: TicketIdPath,
    session: SessionDep,
    principal: PrincipalDep,
    gateway: GatewayDep,
    now: NowDep,
) -> FirewallChange:
    return await changes.verify(session, principal, gateway, ticket_id, now)


@route("createRecertificationCampaign")
async def create_campaign(
    body: RecertificationCampaignCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> RecertificationCampaign:
    return await recertification.create_campaign(session, principal, body, now)


@route("applyRecertification")
async def apply_recertification(
    ticket_id: TicketIdPath, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> RecertificationResult:
    return await recertification.apply(session, principal, ticket_id, now)
