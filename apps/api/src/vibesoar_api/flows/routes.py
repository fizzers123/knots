"""HTTP routes of flows. Paths, operation ids and models come from the contract.

Every mutating route commits before it answers, as ``stopSource`` does (BD-011, BD-015): a
client that reads right after the answer sees the change."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from knots.repository import FlowRepository

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.flows import reprocess, service
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    FlowScenario,
    PromotionGate,
    ScenarioRun,
    ScenarioRunCreate,
    ScenarioRunQuery,
    ShadowRun,
    ShadowRunCreate,
    ShadowRunQuery,
)
from vibesoar_contracts.decisions import DecisionPointStatus
from vibesoar_contracts.flows import (
    Flow,
    FlowDeploy,
    FlowPromote,
    FlowRun,
    FlowRunQuery,
    FlowSyncResult,
    FlowTestReport,
    FlowToggle,
    FlowVersion,
    FlowVersionContent,
)
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.layers import (
    ReprocessDecision,
    ReprocessRequest,
    ReprocessRun,
    ReprocessRunQuery,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SYNC = "flow_sync"
MUTATE = "flow_mutate"
TEST_RUN = "flow_test_run"
STATE_KEY = "flows_rate_limiter"


def _limiter(settings: FlowApiSettings) -> RateLimiter:
    return RateLimiter(
        limits={SYNC: settings.sync_per_minute, MUTATE: 60, TEST_RUN: settings.test_runs_per_minute}
    )


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(FlowApiSettings()))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(FlowApiSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def get_repository(
    settings: Annotated[FlowApiSettings, Depends(get_flow_settings)],
) -> FlowRepository:
    return settings.open()


SettingsDep = Annotated[FlowApiSettings, Depends(get_flow_settings)]
RepositoryDep = Annotated[FlowRepository, Depends(get_repository)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
FlowIdPath = Annotated[Slug, Path(alias="flowId")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]
RunIdPath = Annotated[str, Path(alias="runId", max_length=64)]


@contract_route(router, "listFlows")
async def list_flows(session: SessionDep, principal: PrincipalDep) -> list[Flow]:
    return await service.list_flows(session, principal)


@contract_route(router, "listDecisionPoints")
async def list_decision_points(
    session: SessionDep, principal: PrincipalDep
) -> list[DecisionPointStatus]:
    """Registered before ``/flows/{flowId}``: ``decision-points`` is also a valid slug."""
    return await service.list_decision_points(session, principal)


@contract_route(router, "syncFlowVersions")
async def sync_flow_versions(
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> FlowSyncResult:
    limiter.check(principal.user_id, SYNC)
    result = await service.sync(session, principal, repository, settings, now)
    await session.commit()
    return result


@contract_route(router, "getFlow")
async def get_flow(flow_id: FlowIdPath, session: SessionDep, principal: PrincipalDep) -> Flow:
    return await service.get_flow(session, principal, flow_id)


@contract_route(router, "getFlowVersionContent")
async def get_flow_version_content(
    flow_id: FlowIdPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    repository: RepositoryDep,
) -> FlowVersionContent:
    return await service.version_content(session, principal, flow_id, version, repository)


@contract_route(router, "getFlowTestReport")
async def get_flow_test_report(
    flow_id: FlowIdPath, version: VersionPath, session: SessionDep, principal: PrincipalDep
) -> FlowTestReport:
    return await service.test_report(session, principal, flow_id, version)


@contract_route(router, "deployFlowVersionToTest")
async def deploy_flow_version_to_test(
    flow_id: FlowIdPath,
    version: VersionPath,
    body: FlowDeploy,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> FlowVersion:
    limiter.check(principal.user_id, MUTATE)
    deployed = await service.deploy(session, principal, flow_id, version, body, repository, now)
    await session.commit()
    return deployed


@contract_route(router, "promoteFlowVersionToProd")
async def promote_flow_version_to_prod(
    flow_id: FlowIdPath,
    version: VersionPath,
    body: FlowPromote,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> FlowVersion:
    limiter.check(principal.user_id, MUTATE)
    promoted = await service.promote(
        session, principal, flow_id, version, body, repository, now, settings
    )
    await session.commit()
    return promoted


@contract_route(router, "enableFlow")
async def enable_flow(
    flow_id: FlowIdPath,
    body: FlowToggle,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> Flow:
    limiter.check(principal.user_id, MUTATE)
    flow = await service.toggle(
        session, principal, flow_id, body, enabled=True, now=now, settings=settings
    )
    await session.commit()
    return flow


@contract_route(router, "disableFlow")
async def disable_flow(
    flow_id: FlowIdPath,
    body: FlowToggle,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Flow:
    limiter.check(principal.user_id, MUTATE)
    flow = await service.toggle(session, principal, flow_id, body, enabled=False, now=now)
    await session.commit()
    return flow


@contract_route(router, "listFlowRuns")
async def list_flow_runs(
    flow_id: FlowIdPath,
    query: Annotated[FlowRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[FlowRun]:
    return await service.list_runs(session, principal, flow_id, query)


@contract_route(router, "listFlowScenarios")
async def list_flow_scenarios(
    flow_id: FlowIdPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    repository: RepositoryDep,
    settings: SettingsDep,
) -> list[FlowScenario]:
    return await service.list_scenarios(session, principal, flow_id, version, repository, settings)


@contract_route(router, "startFlowScenarioRuns")
async def start_flow_scenario_runs(
    flow_id: FlowIdPath,
    version: VersionPath,
    body: ScenarioRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> list[ScenarioRun]:
    limiter.check(principal.user_id, TEST_RUN)
    runs = await service.start_scenario_runs(
        session, principal, flow_id, version, body, repository, settings, now
    )
    await session.commit()
    return runs


@contract_route(router, "listFlowScenarioRuns")
async def list_flow_scenario_runs(
    flow_id: FlowIdPath,
    version: VersionPath,
    query: Annotated[ScenarioRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[ScenarioRun]:
    return await service.list_scenario_runs(session, principal, flow_id, version, query)


@contract_route(router, "startFlowShadowRun")
async def start_flow_shadow_run(
    flow_id: FlowIdPath,
    version: VersionPath,
    body: ShadowRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ShadowRun:
    limiter.check(principal.user_id, TEST_RUN)
    run = await service.start_shadow_run(session, principal, flow_id, version, body, now)
    await session.commit()
    return run


@contract_route(router, "listFlowShadowRuns")
async def list_flow_shadow_runs(
    flow_id: FlowIdPath,
    version: VersionPath,
    query: Annotated[ShadowRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[ShadowRun]:
    return await service.list_shadow_runs(session, principal, flow_id, version, query)


@contract_route(router, "getFlowPromotionGate")
async def get_flow_promotion_gate(
    flow_id: FlowIdPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    settings: SettingsDep,
) -> PromotionGate:
    return await service.promotion_gate(
        session, principal, flow_id, version, repository, settings, now
    )


@contract_route(router, "requestFlowReprocess")
async def request_flow_reprocess(
    flow_id: FlowIdPath,
    body: ReprocessRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ReprocessRun:
    limiter.check(principal.user_id, MUTATE)
    run = await reprocess.request(session, principal, flow_id, body, now)
    await session.commit()
    return run


@contract_route(router, "listFlowReprocessRuns")
async def list_flow_reprocess_runs(
    flow_id: FlowIdPath,
    query: Annotated[ReprocessRunQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[ReprocessRun]:
    return await reprocess.page(session, principal, flow_id, query)


@contract_route(router, "approveReprocessRun")
async def approve_reprocess_run(
    run_id: RunIdPath,
    body: ReprocessDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ReprocessRun:
    limiter.check(principal.user_id, MUTATE)
    run = await reprocess.decide(session, principal, run_id, body, now, approve=True)
    await session.commit()
    return run


@contract_route(router, "rejectReprocessRun")
async def reject_reprocess_run(
    run_id: RunIdPath,
    body: ReprocessDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ReprocessRun:
    limiter.check(principal.user_id, MUTATE)
    run = await reprocess.decide(session, principal, run_id, body, now, approve=False)
    await session.commit()
    return run
