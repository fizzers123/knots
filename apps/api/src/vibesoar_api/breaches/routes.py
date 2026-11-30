"""HTTP routes for personal-data breaches. Paths, operation ids and models from the contract.

Every route first reads the ``privacy`` version in force (``PrivacyDep``: 401 for an
anonymous caller, then 503 ``privacy_config_unavailable`` when the domain cannot load;
nothing else is touched). Per breach, the ticket is loaded under row level security and
the read policy (404 when hidden or no breach); each mutation then checks its own action.
Every read of an assessment or of the awareness (AN-060) and every page and export of the
register is a sensitive-read audit record (NFR-06), committed before the answer leaves.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse, Response

from vibesoar_api.audit import SensitiveResource, record_read
from vibesoar_api.breaches import delay_reasons, register, service, vocabularies
from vibesoar_api.breaches.records import Breach, draft_row, load_breach, notice_row
from vibesoar_api.compliance.catalog import CatalogDep
from vibesoar_api.config.privacy import PrivacyDep
from vibesoar_api.entities.visibility import VisibilityRule, get_visibility_rule
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.breaches import (
    BreachAssessment,
    BreachAssessmentUpdate,
    BreachCreate,
    BreachDecision,
    BreachDelayReasonCreate,
    BreachDiscoveredCorrection,
    BreachDiscovery,
    BreachDraft,
    BreachDraftCreate,
    BreachNotice,
    BreachNoticeCreate,
    BreachNoticeSent,
    BreachRegisterEntry,
    BreachRegisterExportQuery,
    BreachRegisterQuery,
    BreachSignOffRequest,
    BreachVocabularies,
)
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

type Endpoint[**P, T] = Callable[P, Awaitable[T]]

DraftIdPath = Annotated[Uuid, Path(alias="draftId")]
NoticeIdPath = Annotated[Uuid, Path(alias="noticeId")]
VisibilityDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]
ASSESSMENT_READ = "breach_assessment_read"
"""The verb of a sensitive read of an assessment: ``ticket.breach_assessment_read``."""
DRAFTS_READ = "breach_drafts_read"
NOTICES_READ = "breach_notices_read"
DISCOVERY_READ = "breach_discovery_read"
"""A read of the awareness, its rationale and the corrections (AN-060)."""


def contract_route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    route = CONTRACT[operation_id]
    responses: dict[int | str, dict[str, object]] | None = None
    if route.media_types:
        responses = {200: {"content": {m: {} for m in route.media_types}}}
    return router.api_route(
        route.path,
        methods=[route.method],
        operation_id=operation_id,
        summary=route.summary,
        tags=[route.tag],
        status_code=route.status_code,
        response_model=None if route.media_types else route.response,
        responses=responses,
    )


async def _ticket(
    session: SessionDep, principal: Principal, ticket_id: str, now: NowDep, status_code: int = 200
) -> JSONResponse:
    loaded = await tickets.require_readable(session, principal, ticket_id, now)
    return JSONResponse(tickets.serialize(principal, loaded), status_code=status_code)


async def _breach(session: SessionDep, principal: Principal, ticket_id: str, now: NowDep) -> Breach:
    return await load_breach(session, principal, ticket_id, now, for_update=True)


async def _assessment(
    session: SessionDep,
    principal: Principal,
    ticket_id: str,
    now: NowDep,
    privacy: PrivacyDep,
    visibility: VisibilityRule,
) -> BreachAssessment:
    breach = await load_breach(session, principal, ticket_id, now)
    return await service.assessment_view(
        session, principal, breach, privacy, visibility.entities(principal), now
    )


@contract_route("getBreachVocabularies")
async def get_breach_vocabularies(
    privacy: PrivacyDep, principal: PrincipalDep
) -> BreachVocabularies:
    return vocabularies.vocabularies(principal, privacy)


@contract_route("createBreach")
async def create_breach(
    privacy: PrivacyDep,
    body: BreachCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> JSONResponse:
    ticket_id = await service.create_breach(session, principal, body, now, privacy)
    return await _ticket(session, principal, ticket_id, now, status_code=201)


@contract_route("getBreachDiscovery")
async def get_breach_discovery(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    request: Request,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachDiscovery:
    del privacy
    breach = await load_breach(session, principal, ticket_id, now)
    result = await service.discovery_view(session, principal, breach, catalog)
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket_id,
        request=request,
        verb=DISCOVERY_READ,
        details={
            "requestIds": [str(r.id) for r in result.requests],
            "corrections": len(result.corrections),
            "delayReasonIds": [str(r.id) for s in result.late_submissions for r in s.reasons],
            "cidRevealed": service.cid_revealed(principal, breach),
        },
    )
    return result


@contract_route("correctBreachDiscoveredAt")
async def correct_breach_discovered_at(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachDiscoveredCorrection,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachDiscovery:
    breach = await _breach(session, principal, ticket_id, now)
    await service.request_discovery_correction(session, principal, breach, body, now, privacy)
    return await service.discovery_view(session, principal, breach, catalog)


@contract_route("decideBreachDiscoveredAt")
async def decide_breach_discovered_at(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachDecision,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachDiscovery:
    breach = await _breach(session, principal, ticket_id, now)
    await service.decide_discovery_correction(session, principal, breach, body, now, privacy)
    return await service.discovery_view(session, principal, breach, catalog)


@contract_route("giveBreachDelayReason")
async def give_breach_delay_reason(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachDelayReasonCreate,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachDiscovery:
    """AN-081: the reasons for the delay of a submission made late after it was sent; the
    answer is the awareness view, with the late submissions."""
    del privacy
    breach = await _breach(session, principal, ticket_id, now)
    await delay_reasons.give_reason(session, principal, breach, body, catalog)
    return await service.discovery_view(session, principal, breach, catalog)


@contract_route("getBreachAssessment")
async def get_breach_assessment(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachAssessment:
    breach = await load_breach(session, principal, ticket_id, now)
    result = await service.assessment_view(
        session, principal, breach, privacy, visibility.entities(principal), now
    )
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket_id,
        request=request,
        verb=ASSESSMENT_READ,
        details={
            "revision": result.revision,
            "cidRevealed": service.cid_revealed(principal, breach),
        },
    )
    return result


@contract_route("updateBreachAssessment")
async def update_breach_assessment(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachAssessmentUpdate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachAssessment:
    breach = await _breach(session, principal, ticket_id, now)
    await service.update_assessment(session, principal, breach, body, now, privacy)
    return await _assessment(session, principal, ticket_id, now, privacy, visibility)


@contract_route("requestBreachSignOff")
async def request_breach_sign_off(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachSignOffRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachAssessment:
    breach = await _breach(session, principal, ticket_id, now)
    await service.request_sign_off(session, principal, breach, body, privacy)
    return await _assessment(session, principal, ticket_id, now, privacy, visibility)


@contract_route("decideBreachSignOff")
async def decide_breach_sign_off(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachAssessment:
    breach = await _breach(session, principal, ticket_id, now)
    await service.decide_sign_off(session, principal, breach, body, now, privacy)
    return await _assessment(session, principal, ticket_id, now, privacy, visibility)


@contract_route("createBreachDraft")
async def create_breach_draft(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachDraftCreate,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachDraft:
    breach = await _breach(session, principal, ticket_id, now)
    row = await service.create_draft(
        session, principal, breach, body, now, catalog, visibility.entities(principal), privacy
    )
    return await service.draft_view(session, principal, breach, row)


@contract_route("listBreachDrafts")
async def list_breach_drafts(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> list[BreachDraft]:
    del privacy
    breach = await load_breach(session, principal, ticket_id, now)
    found = await service.list_drafts(session, principal, breach)
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket_id,
        request=request,
        verb=DRAFTS_READ,
        details={
            "count": len(found),
            "draftIds": [d.id for d in found],
            "cidRevealed": service.cid_revealed(principal, breach),
        },
    )
    return found


@contract_route("decideBreachDraft")
async def decide_breach_draft(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    draft_id: DraftIdPath,
    body: BreachDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachDraft:
    breach = await _breach(session, principal, ticket_id, now)
    row = await draft_row(session, breach.id, UUID(draft_id))
    await service.decide_draft(session, principal, breach, row, body, now, privacy)
    return await service.draft_view(session, principal, breach, row)


@contract_route("createBreachNotice")
async def create_breach_notice(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    body: BreachNoticeCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> BreachNotice:
    breach = await _breach(session, principal, ticket_id, now)
    row = await service.create_notice(
        session, principal, breach, body, now, visibility.entities(principal), privacy
    )
    return await service.notice_view(session, principal, breach, row)


@contract_route("listBreachNotices")
async def list_breach_notices(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> list[BreachNotice]:
    del privacy
    breach = await load_breach(session, principal, ticket_id, now)
    found = await service.list_notices(session, principal, breach)
    await record_read(
        session,
        principal,
        SensitiveResource.TICKET,
        ticket_id,
        request=request,
        verb=NOTICES_READ,
        details={
            "count": len(found),
            "noticeIds": [n.id for n in found],
            "cidRevealed": service.cid_revealed(principal, breach),
        },
    )
    return found


@contract_route("decideBreachNotice")
async def decide_breach_notice(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    notice_id: NoticeIdPath,
    body: BreachDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachNotice:
    breach = await _breach(session, principal, ticket_id, now)
    row = await notice_row(session, breach.id, UUID(notice_id))
    await service.decide_notice(session, principal, breach, row, body, now, privacy)
    return await service.notice_view(session, principal, breach, row)


@contract_route("recordBreachNoticeSent")
async def record_breach_notice_sent(
    privacy: PrivacyDep,
    ticket_id: TicketIdPath,
    notice_id: NoticeIdPath,
    body: BreachNoticeSent,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> BreachNotice:
    del privacy
    breach = await _breach(session, principal, ticket_id, now)
    row = await notice_row(session, breach.id, UUID(notice_id))
    await service.record_sent(session, principal, breach, row, body, now)
    return await service.notice_view(session, principal, breach, row)


@contract_route("listBreachRegister")
async def list_breach_register(
    privacy: PrivacyDep,
    query: Annotated[BreachRegisterQuery, Query()],
    request: Request,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Page[BreachRegisterEntry]:
    del privacy
    return await register.register_page(session, principal, query, catalog, now, request)


@contract_route("exportBreachRegister")
async def export_breach_register(
    privacy: PrivacyDep,
    query: Annotated[BreachRegisterExportQuery, Query()],
    request: Request,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> Response:
    del privacy
    body, media_type = await register.export(session, principal, query, catalog, now, request)
    return Response(body, media_type=media_type)
