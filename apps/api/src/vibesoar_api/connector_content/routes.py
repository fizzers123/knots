"""HTTP routes of the connector life cycle. Paths, operation ids and models come from the
contract (``vibesoar_contracts.routes``, tag ``connectors``, ADR 0018 section 8).

Every mutating route commits before it answers (BD-011, BD-012), as ``stopSource`` and
``resumeSource`` do."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.connector_content import activation, lifecycle, reading
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
    get_content_repository,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.connector_content import (
    ConnectorActionDetail,
    ConnectorAsOf,
    ConnectorAsOfQuery,
    ConnectorDefinitionSummary,
    ConnectorDeploy,
    ConnectorDiff,
    ConnectorDiffQuery,
    ConnectorEvidence,
    ConnectorMarkDegraded,
    ConnectorOwnerApprove,
    ConnectorPromote,
    ConnectorPromotionGate,
    ConnectorResume,
    ConnectorRollback,
    ConnectorScenarioRun,
    ConnectorScenarioRunCreate,
    ConnectorShadowRun,
    ConnectorStop,
    ConnectorSyncResult,
    ConnectorTestRun,
    ConnectorTestRunCreate,
    ConnectorVersion,
    ConnectorVersionDetail,
    ConnectorVersionQuery,
)
from vibesoar_contracts.ids import ActionId, ConnectorId
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SYNC = "connector_sync"
MUTATE = "connector_mutate"
TEST_RUN = "connector_test_run"
STOP = "connector_stop"
STATE_KEY = "connector_content_rate_limiter"


def _limiter(settings: ConnectorContentSettings) -> RateLimiter:
    return RateLimiter(
        limits={
            SYNC: settings.sync_per_minute,
            MUTATE: settings.mutations_per_minute,
            TEST_RUN: settings.test_runs_per_minute,
            STOP: settings.stops_per_minute,
        }
    )


def install(app: FastAPI) -> None:
    settings = ConnectorContentSettings()
    setattr(app.state, STATE_KEY, _limiter(settings))
    if settings.baseline_on_start:
        activation.install_baseline(
            app, lambda: AsyncSession(get_engine(), expire_on_commit=False), settings
        )


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(ConnectorContentSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


SettingsDep = Annotated[ConnectorContentSettings, Depends(get_connector_settings)]
FlowSettingsDep = Annotated[FlowApiSettings, Depends(get_flow_settings)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
ConnectorPath = Annotated[ConnectorId, Path(alias="connectorId")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]
ActionPath = Annotated[ActionId, Path(alias="actionId")]


@contract_route(router, "listConnectorDefinitions")
async def list_connector_definitions(
    session: SessionDep, principal: PrincipalDep, now: NowDep
) -> list[ConnectorDefinitionSummary]:
    return await reading.list_definitions(session, principal, now)


@contract_route(router, "syncConnectorDefinitions")
async def sync_connector_definitions(
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    flows: FlowSettingsDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> ConnectorSyncResult:
    limiter.check(principal.user_id, SYNC)
    result = await lifecycle.sync(session, principal, repository, flows, settings, now)
    await session.commit()
    return result


@contract_route(router, "listConnectorVersions")
async def list_connector_versions(
    connector_id: ConnectorPath,
    query: Annotated[ConnectorVersionQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> Page[ConnectorVersion]:
    return await reading.list_versions(session, principal, connector_id, query)


@contract_route(router, "getConnectorVersion")
async def get_connector_version(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConnectorVersionDetail:
    return await reading.get_version(
        session, principal, settings, connector_id, version, repository
    )


@contract_route(router, "getConnectorVersionDiff")
async def get_connector_version_diff(
    connector_id: ConnectorPath,
    version: VersionPath,
    query: Annotated[ConnectorDiffQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConnectorDiff:
    return await reading.get_diff(
        session, principal, settings, connector_id, version, query, repository
    )


@contract_route(router, "startConnectorTestRun")
async def start_connector_test_run(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorTestRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ConnectorTestRun:
    limiter.check(principal.user_id, TEST_RUN)
    run = await lifecycle.start_test_run(session, principal, connector_id, version, body, now)
    await session.commit()
    return run


@contract_route(router, "listConnectorTestRuns")
async def list_connector_test_runs(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> list[ConnectorTestRun]:
    return await reading.list_test_runs(session, principal, settings, connector_id, version)


@contract_route(router, "deployConnectorVersionToTest")
async def deploy_connector_version_to_test(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorDeploy,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ConnectorVersion:
    limiter.check(principal.user_id, MUTATE)
    deployed = await lifecycle.deploy(
        session, principal, settings, connector_id, version, body, repository, now
    )
    await session.commit()
    return deployed


@contract_route(router, "startConnectorScenarioRuns")
async def start_connector_scenario_runs(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorScenarioRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> list[ConnectorScenarioRun]:
    limiter.check(principal.user_id, TEST_RUN)
    runs = await lifecycle.start_scenarios(
        session, principal, settings, connector_id, version, body, repository, now
    )
    await session.commit()
    return runs


@contract_route(router, "listConnectorScenarioRuns")
async def list_connector_scenario_runs(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> list[ConnectorScenarioRun]:
    return await reading.list_scenario_runs(session, principal, settings, connector_id, version)


@contract_route(router, "listConnectorShadowRuns")
async def list_connector_shadow_runs(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> list[ConnectorShadowRun]:
    return await reading.list_shadow_runs(session, principal, settings, connector_id, version)


@contract_route(router, "approveConnectorVersionOwner")
async def approve_connector_version_owner(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorOwnerApprove,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> Approval:
    limiter.check(principal.user_id, MUTATE)
    approval = await lifecycle.approve_owner(
        session, principal, settings, connector_id, version, body, now
    )
    await session.commit()
    return approval


@contract_route(router, "getConnectorPromotionGate")
async def get_connector_promotion_gate(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConnectorPromotionGate:
    return await lifecycle.promotion_gate(
        session, principal, settings, connector_id, version, repository, now
    )


@contract_route(router, "promoteConnectorVersionToProd")
async def promote_connector_version_to_prod(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorPromote,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ConnectorVersion:
    limiter.check(principal.user_id, MUTATE)
    promoted = await lifecycle.promote(
        session, principal, settings, connector_id, version, body, repository, now
    )
    await session.commit()
    return promoted


@contract_route(router, "markConnectorVersionDegraded")
async def mark_connector_version_degraded(
    connector_id: ConnectorPath,
    version: VersionPath,
    body: ConnectorMarkDegraded,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ConnectorVersion:
    limiter.check(principal.user_id, MUTATE)
    degraded = await lifecycle.mark_degraded(session, principal, connector_id, version, body, now)
    await session.commit()
    return degraded


@contract_route(router, "rollbackConnector")
async def rollback_connector(
    connector_id: ConnectorPath,
    body: ConnectorRollback,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ConnectorDefinitionSummary:
    limiter.check(principal.user_id, MUTATE)
    summary = await lifecycle.rollback(session, principal, connector_id, body, now)
    await session.commit()
    return summary


@contract_route(router, "emergencyStopConnector")
async def emergency_stop_connector(
    connector_id: ConnectorPath,
    body: ConnectorStop,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ConnectorDefinitionSummary:
    limiter.check(principal.user_id, STOP)
    summary = await lifecycle.emergency_stop(session, principal, connector_id, body, now)
    await session.commit()
    return summary


@contract_route(router, "resumeConnector")
async def resume_connector(
    connector_id: ConnectorPath,
    body: ConnectorResume,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> ConnectorDefinitionSummary:
    limiter.check(principal.user_id, STOP)
    summary = await lifecycle.resume(session, principal, connector_id, body, now)
    await session.commit()
    return summary


@contract_route(router, "getConnectorActionDetail")
async def get_connector_action_detail(
    connector_id: ConnectorPath,
    action_id: ActionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
) -> ConnectorActionDetail:
    return await reading.get_action_detail(
        session, principal, settings, connector_id, action_id, now
    )


@contract_route(router, "getConnectorEvidence")
async def get_connector_evidence(
    connector_id: ConnectorPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConnectorEvidence:
    return await reading.get_evidence(
        session, principal, settings, connector_id, version, repository, now
    )


@contract_route(router, "getConnectorAsOf")
async def get_connector_as_of(
    connector_id: ConnectorPath,
    query: Annotated[ConnectorAsOfQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
) -> ConnectorAsOf:
    return await reading.get_as_of(session, principal, connector_id, query)
