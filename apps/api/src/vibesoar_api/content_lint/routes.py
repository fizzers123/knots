"""HTTP routes of the content lint. Paths, operation ids and models come from the contract
(``vibesoar_contracts.routes``, tag ``lint``).

Every changing route commits before it answers, as ``stopSource`` does (BD-011, BD-012):
the session's own commit runs after the response, and the caller's next request must find
what this one wrote."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request
from knots.repository import FlowRepository, LocalGitRepository

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
    get_content_repository,
)
from vibesoar_api.content_lint import steps, subjects
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.notebooks.settings import NotebookSettings, get_notebook_settings
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId, NotebookStem, Slug, Uuid
from vibesoar_contracts.lint import LintReport, LintWaiver, LintWaiverDecision, LintWaiverRequest
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

MUTATE = "lint_waiver"
MUTATIONS_PER_MINUTE = 30
STATE_KEY = "content_lint_rate_limiter"


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = RateLimiter(limits={MUTATE: MUTATIONS_PER_MINUTE})
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def get_flow_repository(
    settings: Annotated[FlowApiSettings, Depends(get_flow_settings)],
) -> FlowRepository:
    return settings.open()


SettingsDep = Annotated[NotebookSettings, Depends(get_notebook_settings)]
ContentDep = Annotated[ConnectorContentSettings, Depends(get_connector_settings)]
FlowSettingsDep = Annotated[FlowApiSettings, Depends(get_flow_settings)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
FlowRepositoryDep = Annotated[FlowRepository, Depends(get_flow_repository)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
CapabilityPath = Annotated[Capability, Path(alias="capabilityId")]
StemPath = Annotated[NotebookStem, Path(alias="notebookStem")]
FlowIdPath = Annotated[Slug, Path(alias="flowId")]
ConnectorPath = Annotated[ConnectorId, Path(alias="connectorId")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]
WaiverPath = Annotated[Uuid, Path(alias="waiverId")]


@contract_route(router, "getNotebookLint")
async def get_notebook_lint(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> LintReport:
    target = await subjects.notebook_target(
        session, principal, flows, content, settings, capability, stem, version, repository
    )
    return await steps.report(session, principal, target, now)


@contract_route(router, "requestNotebookLintWaiver")
async def request_notebook_lint_waiver(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: LintWaiverRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.notebook_target(
        session,
        principal,
        flows,
        content,
        settings,
        capability,
        stem,
        version,
        repository,
        lock=True,
    )
    waiver = await steps.request_waiver(session, principal, target, body, now)
    await session.commit()
    return waiver


@contract_route(router, "decideNotebookLintWaiver")
async def decide_notebook_lint_waiver(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    waiver_id: WaiverPath,
    body: LintWaiverDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.notebook_target(
        session,
        principal,
        flows,
        content,
        settings,
        capability,
        stem,
        version,
        repository,
        lock=True,
    )
    waiver = await steps.decide_waiver(session, principal, target, waiver_id, body, now)
    await session.commit()
    return waiver


@contract_route(router, "getFlowLint")
async def get_flow_lint(
    flow_id: FlowIdPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: FlowSettingsDep,
    repository: FlowRepositoryDep,
) -> LintReport:
    target = await subjects.flow_target(session, principal, settings, flow_id, version, repository)
    return await steps.report(session, principal, target, now)


@contract_route(router, "requestFlowLintWaiver")
async def request_flow_lint_waiver(
    flow_id: FlowIdPath,
    version: VersionPath,
    body: LintWaiverRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: FlowSettingsDep,
    repository: FlowRepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.flow_target(
        session, principal, settings, flow_id, version, repository, mutating=True
    )
    waiver = await steps.request_waiver(session, principal, target, body, now)
    await session.commit()
    return waiver


@contract_route(router, "decideFlowLintWaiver")
async def decide_flow_lint_waiver(
    flow_id: FlowIdPath,
    version: VersionPath,
    waiver_id: WaiverPath,
    body: LintWaiverDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: FlowSettingsDep,
    repository: FlowRepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.flow_target(
        session, principal, settings, flow_id, version, repository, mutating=True
    )
    waiver = await steps.decide_waiver(session, principal, target, waiver_id, body, now)
    await session.commit()
    return waiver


@contract_route(router, "getConnectorLint")
async def get_connector_lint(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    content: ContentDep,
    repository: RepositoryDep,
) -> LintReport:
    target = await subjects.connector_target(
        session, principal, content, connector_id, version, repository
    )
    return await steps.report(session, principal, target, now)


@contract_route(router, "requestConnectorLintWaiver")
async def request_connector_lint_waiver(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: LintWaiverRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    content: ContentDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.connector_target(
        session, principal, content, connector_id, version, repository, mutating=True
    )
    waiver = await steps.request_waiver(session, principal, target, body, now)
    await session.commit()
    return waiver


@contract_route(router, "decideConnectorLintWaiver")
async def decide_connector_lint_waiver(
    connector_id: ConnectorPath,
    version: VersionPath,
    waiver_id: WaiverPath,
    body: LintWaiverDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    content: ContentDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> LintWaiver:
    limiter.check(principal.user_id, MUTATE)
    target = await subjects.connector_target(
        session, principal, content, connector_id, version, repository, mutating=True
    )
    waiver = await steps.decide_waiver(session, principal, target, waiver_id, body, now)
    await session.commit()
    return waiver
