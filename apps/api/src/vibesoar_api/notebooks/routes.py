"""HTTP routes of the notebook life cycle. Paths, operation ids and models come from the
contract (``vibesoar_contracts.routes``, tag ``notebooks``, ND16)."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Request
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
    get_content_repository,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.notebooks import (
    baseline,
    lifecycle,
    reading,
    sources,
    switch,
    sync,
    waiver_steps,
)
from vibesoar_api.notebooks.settings import (
    KernelSettings,
    NotebookSettings,
    get_kernel_settings,
    get_notebook_settings,
)
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId, NotebookStem, Uuid
from vibesoar_contracts.notebooks import (
    CapabilitySwitch,
    CapabilitySwitchState,
    GoldEquivalenceRun,
    GoldEquivalenceRunCreate,
    KernelStatus,
    Notebook,
    NotebookDeploy,
    NotebookEvidence,
    NotebookMarkDegraded,
    NotebookOwnerApprove,
    NotebookPromote,
    NotebookPromotionGate,
    NotebookRollback,
    NotebookSyncResult,
    NotebookVersion,
    NotebookVersionDetail,
    ShadowWaiver,
    ShadowWaiverDecision,
    ShadowWaiverRequest,
    ShadowWaivers,
    SourceResume,
    SourceStop,
    SourceStopStatus,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SYNC = "notebook_sync"
MUTATE = "notebook_mutate"
STOP = "notebook_stop"
EVIDENCE = "notebook_evidence"
STATE_KEY = "notebook_rate_limiter"


def _limiter(settings: NotebookSettings) -> RateLimiter:
    return RateLimiter(
        limits={
            SYNC: settings.sync_per_minute,
            MUTATE: settings.mutations_per_minute,
            STOP: settings.stops_per_minute,
            EVIDENCE: settings.evidence_per_minute,
        }
    )


def install(app: FastAPI) -> None:
    settings = NotebookSettings()
    setattr(app.state, STATE_KEY, _limiter(settings))
    if settings.baseline_on_start:
        baseline.install_baseline(
            app, lambda: AsyncSession(get_engine(), expire_on_commit=False), settings.baseline_dir
        )


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(NotebookSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


SettingsDep = Annotated[NotebookSettings, Depends(get_notebook_settings)]
ContentDep = Annotated[ConnectorContentSettings, Depends(get_connector_settings)]
FlowSettingsDep = Annotated[FlowApiSettings, Depends(get_flow_settings)]
KernelDep = Annotated[KernelSettings, Depends(get_kernel_settings)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
CapabilityPath = Annotated[Capability, Path(alias="capabilityId")]
StemPath = Annotated[NotebookStem, Path(alias="notebookStem")]
SourcePath = Annotated[ConnectorId, Path(alias="sourceId")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]
WaiverPath = Annotated[Uuid, Path(alias="waiverId")]


async def _commit_before_answer(session: AsyncSession) -> None:
    """Commit before the answer: the session's own commit runs after the response, and the
    page's next read, the notebook and the connector definitions, must find the change
    (BD-011, BD-012, FT-002)."""
    await session.commit()


@contract_route(router, "syncNotebooks")
async def sync_notebooks(
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    limiter: LimiterDep,
) -> NotebookSyncResult:
    limiter.check(principal.user_id, SYNC)
    result = await sync.sync(session, principal, repository, flows, content, now)
    await _commit_before_answer(session)
    return result


@contract_route(router, "getNotebook")
async def get_notebook(
    capability: CapabilityPath,
    stem: StemPath,
    session: SessionDep,
    principal: PrincipalDep,
    repository: RepositoryDep,
) -> Notebook:
    return await reading.get_notebook(session, principal, capability, stem, repository)


@contract_route(router, "getNotebookVersion")
async def get_notebook_version(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> NotebookVersionDetail:
    return await reading.get_version(
        session, principal, content, settings, capability, stem, version, repository
    )


@contract_route(router, "deployNotebookVersionToTest")
async def deploy_notebook_version_to_test(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: NotebookDeploy,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> NotebookVersion:
    limiter.check(principal.user_id, MUTATE)
    deployed = await lifecycle.deploy(
        session, principal, flows, content, capability, stem, version, body, repository, now
    )
    await _commit_before_answer(session)
    return deployed


@contract_route(router, "approveNotebookVersionOwner")
async def approve_notebook_version_owner(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: NotebookOwnerApprove,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> Approval:
    limiter.check(principal.user_id, MUTATE)
    approval = await lifecycle.approve_owner(
        session, principal, content, settings, capability, stem, version, body, repository, now
    )
    await _commit_before_answer(session)
    return approval


@contract_route(router, "getNotebookPromotionGate")
async def get_notebook_promotion_gate(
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
) -> NotebookPromotionGate:
    return await lifecycle.promotion_gate(
        session, principal, flows, content, settings, capability, stem, version, repository, now
    )


@contract_route(router, "promoteNotebookVersionToProd")
async def promote_notebook_version_to_prod(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: NotebookPromote,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> NotebookVersion:
    limiter.check(principal.user_id, MUTATE)
    promoted = await lifecycle.promote(
        session,
        principal,
        flows,
        content,
        settings,
        capability,
        stem,
        version,
        body,
        repository,
        now,
    )
    await _commit_before_answer(session)
    return promoted


@contract_route(router, "listNotebookShadowWaivers")
async def list_notebook_shadow_waivers(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ShadowWaivers:
    return await waiver_steps.list_waivers(
        session, principal, flows, content, settings, capability, stem, version, repository
    )


@contract_route(router, "requestNotebookShadowWaiver")
async def request_notebook_shadow_waiver(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: ShadowWaiverRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ShadowWaiver:
    limiter.check(principal.user_id, MUTATE)
    waiver = await waiver_steps.request_waiver(
        session,
        principal,
        flows,
        content,
        settings,
        capability,
        stem,
        version,
        body,
        repository,
        now,
    )
    await _commit_before_answer(session)
    return waiver


@contract_route(router, "decideNotebookShadowWaiver")
async def decide_notebook_shadow_waiver(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    waiver_id: WaiverPath,
    body: ShadowWaiverDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: FlowSettingsDep,
    content: ContentDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ShadowWaiver:
    limiter.check(principal.user_id, MUTATE)
    waiver = await waiver_steps.decide_waiver(
        session,
        principal,
        flows,
        content,
        settings,
        capability,
        stem,
        version,
        waiver_id,
        body,
        repository,
        now,
    )
    await _commit_before_answer(session)
    return waiver


@contract_route(router, "markNotebookVersionDegraded")
async def mark_notebook_version_degraded(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    body: NotebookMarkDegraded,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> NotebookVersion:
    limiter.check(principal.user_id, MUTATE)
    degraded = await lifecycle.mark_degraded(
        session, principal, capability, stem, version, body, repository, now
    )
    await _commit_before_answer(session)
    return degraded


@contract_route(router, "rollbackNotebook")
async def rollback_notebook(
    capability: CapabilityPath,
    stem: StemPath,
    body: NotebookRollback,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> Notebook:
    limiter.check(principal.user_id, MUTATE)
    notebook = await lifecycle.rollback(session, principal, capability, stem, body, repository, now)
    await _commit_before_answer(session)
    return notebook


@contract_route(router, "getNotebookEvidence")
async def get_notebook_evidence(
    capability: CapabilityPath,
    stem: StemPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> NotebookEvidence:
    limiter.check(principal.user_id, EVIDENCE)
    return await reading.get_evidence(
        session, principal, capability, stem, version, repository, now
    )


@contract_route(router, "getNotebookKernel")
async def get_notebook_kernel(
    capability: CapabilityPath,
    stem: StemPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    kernels: KernelDep,
) -> KernelStatus:
    return await reading.get_kernel(session, principal, capability, stem, kernels, now)


@contract_route(router, "stopSource")
async def stop_source(
    capability: CapabilityPath,
    source_id: SourcePath,
    body: SourceStop,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SourceStopStatus:
    limiter.check(principal.user_id, STOP)
    status = await sources.stop(session, principal, capability, source_id, body, now)
    await _commit_before_answer(session)
    return status


@contract_route(router, "resumeSource")
async def resume_source(
    capability: CapabilityPath,
    source_id: SourcePath,
    body: SourceResume,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SourceStopStatus:
    limiter.check(principal.user_id, STOP)
    status = await sources.resume(session, principal, capability, source_id, body, now)
    await _commit_before_answer(session)
    return status


@contract_route(router, "startGoldEquivalenceRun")
async def start_gold_equivalence_run(
    capability: CapabilityPath,
    body: GoldEquivalenceRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> GoldEquivalenceRun:
    limiter.check(principal.user_id, MUTATE)
    run = await switch.start_equivalence(session, principal, capability, body, now)
    await _commit_before_answer(session)
    return run


@contract_route(router, "listGoldEquivalenceRuns")
async def list_gold_equivalence_runs(
    capability: CapabilityPath, session: SessionDep, principal: PrincipalDep
) -> list[GoldEquivalenceRun]:
    return await switch.list_equivalence(session, principal, capability)


@contract_route(router, "switchCapability")
async def switch_capability(
    capability: CapabilityPath,
    body: CapabilitySwitch,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> CapabilitySwitchState:
    limiter.check(principal.user_id, MUTATE)
    state = await switch.switch(session, principal, capability, body, now)
    await _commit_before_answer(session)
    return state
