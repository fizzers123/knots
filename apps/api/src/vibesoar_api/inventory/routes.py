"""HTTP routes of the inventory: listServices, getService, getHostContext, getTicketServices.

Paths, operation ids and models come from ``vibesoar_contracts.routes``. All four are
reads of the synced CMDB copy and never call the CMDB, so a CMDB outage degrades only
these answers (NFR-12).

**Who may read.** ``inventory.read`` (``vibesoar_policy.Action.INVENTORY_READ``): every
business role, deny by default. ``employee`` (staff portal only; it names firewall objects
through the portal's own catalog) and a pure ``platform_admin`` (no business data) are
refused; ``getService`` and
``getHostContext`` answer 404 like an unknown id, the list 403. ``getTicketServices``
follows its ticket: 404 unless the caller sees the full view of the ticket, and also 404
for a masked-only read of a ``cid`` ticket (ticket-bound data that cannot be masked field
by field, like action runs). Hosts are filtered by the entity visibility rule.
"""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.entities import VisibilityRule, get_visibility_rule
from vibesoar_api.inventory import service
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import EntityId, ServiceId
from vibesoar_contracts.inventory import (
    HostContext,
    Service,
    ServiceDetail,
    ServiceQuery,
    TicketServices,
)
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_policy import Action, Reason, Resource, ResourceKind, can
from vibesoar_policy.requester_view import TicketView, ticket_view

router = APIRouter(prefix=API_PREFIX)


class InventorySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    inventory_stale_after_seconds: int = Field(default=3600, ge=60, le=7 * 86400)
    """After this long without a successful CMDB sync, answers are ``degraded``. The sync
    runs every 15 minutes, so the default tolerates three missed runs."""


def get_inventory_settings() -> InventorySettings:
    """FastAPI dependency. Tests override it."""
    return InventorySettings()


SettingsDep = Annotated[InventorySettings, Depends(get_inventory_settings)]
RuleDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]


def _not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


def require_reader(principal: Principal, *, hide: bool) -> None:
    """Deny by default: ``inventory.read`` (see the module docstring)."""
    if can(principal, Action.INVENTORY_READ, Resource(kind=ResourceKind.INVENTORY)):
        return
    if hide:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Not found")
    raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": Reason.NO_RULE.value})


def _stale_after(settings: InventorySettings) -> timedelta:
    return timedelta(seconds=settings.inventory_stale_after_seconds)


@contract_route(router, "listServices")
async def list_services(
    query: Annotated[ServiceQuery, Query()], session: SessionDep, principal: PrincipalDep
) -> Page[Service]:
    require_reader(principal, hide=False)
    return await service.list_services(session, query)


@contract_route(router, "getService")
async def get_service(
    service_id: Annotated[ServiceId, Path(alias="serviceId")],
    session: SessionDep,
    principal: PrincipalDep,
) -> ServiceDetail:
    require_reader(principal, hide=True)
    detail = await service.get_service(session, service_id)
    if detail is None:
        raise _not_found("Service")
    return detail


@contract_route(router, "getHostContext")
async def get_host_context(
    entity_id: Annotated[EntityId, Path(alias="entityId")],
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
    settings: SettingsDep,
    now: NowDep,
) -> HostContext:
    require_reader(principal, hide=True)
    host = await service.resolve_host(session, entity_id, rule.entities(principal))
    if host is None:
        raise _not_found("Host")
    fresh = await service.freshness(session, now, _stale_after(settings))
    (context,) = await service.host_contexts(session, [host], fresh)
    return context


@contract_route(router, "getTicketServices")
async def get_ticket_services(
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    rule: RuleDep,
    settings: SettingsDep,
    now: NowDep,
) -> TicketServices:
    ticket = await tickets_service.require_readable(
        session, principal, ticket_id, now, unmasked=True
    )
    if ticket_view(principal, ticket.resource) is not TicketView.FULL:
        raise tickets_service.not_found()
    require_reader(principal, hide=True)
    candidates = await service.ticket_host_ids(session, ticket.row)
    hosts = await service.visible_hosts(session, candidates, rule.entities(principal))
    fresh = await service.freshness(session, now, _stale_after(settings))
    contexts = await service.host_contexts(session, hosts, fresh)
    recorded = await service.ticket_service_rows(session, ticket_id)
    result = TicketServices(
        ticket_id=ticket_id,
        status=service.overall_status(fresh, contexts),
        hosts=contexts,
        services=service.merge_services(contexts, recorded),
    )
    await tickets_service.audit_reads(session, principal, request, [ticket])
    return result
