"""The contract routes of sightings (``previewSighting``, ``requestSighting``) and of the
connector page (``getCtiInstances``, AN-036).

``requestSighting`` commits before its 202, as ``createActionRun`` does (NB-026): the
approver's inbox must find the run and its step."""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from vibesoar_api.actions_api.targets import with_target_details
from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.cti import instances, service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.cti import (
    CtiInstanceStatus,
    SightingPreview,
    SightingPreviewRequest,
    SightingRequest,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

PREVIEW: Final = "cti_sighting_preview"
REQUEST: Final = "cti_sighting_request"
PREVIEWS_PER_MINUTE: Final = 30
REQUESTS_PER_MINUTE: Final = 10
"""Per user and minute (NFR-11): a sighting is a disclosure, a person asks for each one."""
STATE_KEY: Final = "cti_sightings_rate_limiter"


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits={PREVIEW: PREVIEWS_PER_MINUTE, REQUEST: REQUESTS_PER_MINUTE})
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@contract_route(router, "previewSighting")
async def preview_sighting(
    ticket_id: TicketIdPath,
    body: SightingPreviewRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SightingPreview:
    """The exact STIX objects; nothing is stored or sent."""
    limiter.check(principal.user_id, PREVIEW)
    return await service.preview(session, principal, ticket_id, body, now)


@contract_route(router, "requestSighting")
async def request_sighting(
    ticket_id: TicketIdPath,
    body: SightingRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, REQUEST)
    run = await service.request(session, principal, ticket_id, body, now)
    [labelled] = await with_target_details(session, principal, [run])
    await session.commit()
    return JSONResponse(labelled.model_dump(mode="json"), status_code=202)


@contract_route(router, "getCtiInstances")
async def get_cti_instances(
    session: SessionDep, principal: PrincipalDep
) -> list[CtiInstanceStatus]:
    """Read only; ``connector.read`` (AN-036)."""
    return await instances.list_instances(session, principal)
