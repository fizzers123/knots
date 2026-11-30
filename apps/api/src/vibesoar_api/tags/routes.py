"""HTTP routes of tags. Paths, operation ids and models come from the contract."""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tags import service
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.tags import Tag, TagCreate, TagQuery, TagUpdate, TicketTagAdd
from vibesoar_policy import TicketView

router = APIRouter(prefix=API_PREFIX)

MUTATE: Final = "tag_mutate"
MUTATIONS_PER_MINUTE: Final = 60
"""Tag changes per user and minute (NFR-11)."""
STATE_KEY: Final = "tags_rate_limiter"

TagIdPath = Annotated[Slug, Path(alias="tagId")]


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits={MUTATE: MUTATIONS_PER_MINUTE})
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


@contract_route(router, "listTags")
async def list_tags(
    query: Annotated[TagQuery, Query()], session: SessionDep, principal: PrincipalDep
) -> list[Tag]:
    return await service.list_tags(session, principal, query)


@contract_route(router, "createTag")
async def create_tag(
    body: TagCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Tag:
    limiter.check(principal.user_id, MUTATE)
    return await service.create_tag(session, principal, body, now)


@contract_route(router, "updateTag")
async def update_tag(
    tag_id: TagIdPath,
    body: TagUpdate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Tag:
    limiter.check(principal.user_id, MUTATE)
    return await service.update_tag(session, principal, tag_id, body, now)


async def _ticket(
    session: SessionDep, principal: PrincipalDep, ticket_id: str, now: NowDep, view: TicketView
) -> JSONResponse:
    """The ticket after the change, as the caller sees it (CID masked)."""
    ticket = await tickets_service.load(session, ticket_id, now)
    if ticket is None:
        raise tickets_service.not_found()
    shown = ticket.view(principal) or view
    return JSONResponse(tickets_service.serialize(principal, ticket, shown))


@contract_route(router, "addTicketTag")
async def add_ticket_tag(
    ticket_id: TicketIdPath,
    body: TicketTagAdd,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, MUTATE)
    view = await service.add_ticket_tag(session, principal, ticket_id, body.tag_id, now, request)
    return await _ticket(session, principal, ticket_id, now, view)


@contract_route(router, "removeTicketTag")
async def remove_ticket_tag(
    ticket_id: TicketIdPath,
    tag_id: TagIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> JSONResponse:
    limiter.check(principal.user_id, MUTATE)
    view = await service.remove_ticket_tag(session, principal, ticket_id, tag_id, now, request)
    return await _ticket(session, principal, ticket_id, now, view)
