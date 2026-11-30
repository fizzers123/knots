"""HTTP routes for compliance and reporting. Paths, operation ids and models from the contract.

Frameworks and regimes are reference data for any authenticated caller. Everything per
ticket first loads the ticket under row level security and ``ticket.read`` (404 when
hidden); recording a decision, drafting and recording a submission need ``ticket.update``.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request

from vibesoar_api.authz import authorize
from vibesoar_api.compliance import service
from vibesoar_api.compliance.catalog import CatalogDep
from vibesoar_api.entities.visibility import VisibilityRule, get_visibility_rule
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.deps import CONTRACT, NowDep, PrincipalDep, SessionDep, TicketIdPath
from vibesoar_contracts.compliance import (
    AssessmentDecision,
    ControlFramework,
    DeadlineOverviewItem,
    ReportDraft,
    ReportDraftRequest,
    ReportingObligation,
    ReportingRegime,
    SubmissionCreate,
)
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_policy import Action

router = APIRouter(prefix=API_PREFIX)

type Endpoint[**P, T] = Callable[P, Awaitable[T]]

RegimeIdPath = Annotated[Slug, Path(alias="regimeId")]
FrameworkIdPath = Annotated[Slug, Path(alias="frameworkId")]
VisibilityDep = Annotated[VisibilityRule, Depends(get_visibility_rule)]


def contract_route[**P, T](operation_id: str) -> Callable[[Endpoint[P, T]], Endpoint[P, T]]:
    route = CONTRACT[operation_id]
    return router.api_route(
        route.path,
        methods=[route.method],
        operation_id=operation_id,
        summary=route.summary,
        tags=[route.tag],
        status_code=route.status_code,
        response_model=route.response,
    )


@contract_route("listControlFrameworks")
async def list_control_frameworks(
    catalog: CatalogDep, _principal: PrincipalDep
) -> list[ControlFramework]:
    return [doc.framework for _, doc in sorted(catalog.frameworks.items())]


@contract_route("getControlFramework")
async def get_control_framework(
    framework_id: FrameworkIdPath, catalog: CatalogDep, _principal: PrincipalDep
) -> ControlFramework:
    doc = catalog.framework(framework_id)
    if doc is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Control framework not found")
    return doc.framework


@contract_route("listReportingRegimes")
async def list_reporting_regimes(
    catalog: CatalogDep, _principal: PrincipalDep
) -> list[ReportingRegime]:
    return [doc.regime for _, doc in sorted(catalog.regimes.items())]


@contract_route("listReportingDeadlines")
async def list_reporting_deadlines(
    catalog: CatalogDep, session: SessionDep, principal: PrincipalDep, now: NowDep
) -> list[DeadlineOverviewItem]:
    return await service.deadline_overview(session, principal, catalog, now)


@contract_route("listReportingObligations")
async def list_reporting_obligations(
    ticket_id: TicketIdPath,
    request: Request,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> list[ReportingObligation]:
    ticket = await tickets.require_readable(session, principal, ticket_id, now)
    result = await service.obligations(
        session, principal, ticket, catalog, visibility.entities(principal)
    )
    await tickets.audit_reads(session, principal, request, [ticket])
    return result


@contract_route("decideReportingAssessment")
async def decide_reporting_assessment(
    ticket_id: TicketIdPath,
    regime_id: RegimeIdPath,
    body: AssessmentDecision,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> ReportingObligation:
    ticket = await tickets.require_readable(session, principal, ticket_id, now, for_update=True)
    doc = await service.regime_for_reporting(session, catalog, regime_id, ticket)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    visible = visibility.entities(principal)
    await service.decide_assessment(session, principal, ticket, doc, body, now, visible)
    return await service.one_obligation(session, principal, ticket, doc, visible)


@contract_route("createReportDraft")
async def create_report_draft(
    ticket_id: TicketIdPath,
    regime_id: RegimeIdPath,
    body: ReportDraftRequest,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> ReportDraft:
    ticket = await tickets.require_readable(session, principal, ticket_id, now)
    doc = await service.regime_for_reporting(session, catalog, regime_id, ticket)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    return await service.draft_report(
        session, principal, ticket, doc, body.rule_id, visibility.entities(principal)
    )


@contract_route("createReportSubmission")
async def create_report_submission(
    ticket_id: TicketIdPath,
    regime_id: RegimeIdPath,
    body: SubmissionCreate,
    catalog: CatalogDep,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    visibility: VisibilityDep,
) -> ReportingObligation:
    ticket = await tickets.require_readable(session, principal, ticket_id, now, for_update=True)
    doc = await service.regime_for_reporting(session, catalog, regime_id, ticket)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    await service.record_submission(session, principal, ticket, doc, body, now)
    return await service.one_obligation(
        session, principal, ticket, doc, visibility.entities(principal)
    )
