"""Scenario runs, shadow runs and the promotion gate of flows (LIVE L7, L8, ADR 0015).

- **Scenarios** are read from the version's commit (``flows/<flow>/scenarios/*.yaml``,
  ``knots.scenario``); automation rules' from the repository head, at
  ``capabilities/orchestration/automations/<rule>/scenarios/`` (NB-030, NB-060b) and, only
  where the commit has no such folder for the rule, at the legacy
  ``flows/automations/<rule>/scenarios/`` (a content repository from before NB-060); a
  scenario's ``path`` keeps the legacy form either way (the contract's ``ScenarioPath``).
  A broken scenario file is a 409 (``scenario_invalid``): a scenario that cannot be read
  never counts as absent, and a broken file in ``capabilities/`` never falls back to
  ``flows/``.
- **Starting scenario runs** (``flow.test_run``, any platform admin; ``automation.test_run``,
  ``soc_lead``) names the commit again, inserts one ``running`` row per scenario
  (environment ``TEST``) and queues ``vibesoar.flows.run_scenarios``; the worker runs each
  in a child process with a scratch database and the in-process mock world. One set of
  runs per subject at a time (409 ``scenario_runs_running``).
- **Starting a shadow run** needs the version ``in_test``, an enabled flow with a version
  in PROD, no other running shadow run of the version, and a **second platform admin**
  (LR-2): the caller is neither the author, a contributor since the PROD version, nor
  the deployer (the promotion's four-eyes facts, 403 ``own_commit`` /
  ``own_deployment``). The worker's tap compares the next ``batches`` PROD batches
  (``vibesoar_worker.flows.shadow``), without lookups and at the PROD version's cap.
- **A recorded shadow run** (LAYERS L8, LY-020): with ``recorded: {from, to}`` the run takes
  its batches from Bronze instead of live polls. The window lies within the 7 days before
  the run starts (409 ``recorded_window``), the flow is a source's Silver flow whose
  source Bronze records (409 ``not_recorded``); the flow need not be enabled, because the
  worker runs the PROD version itself as the reference. The row is ``recorded`` with its
  window, ``flow.replay_started`` is audited (instead of ``flow.shadow_run_started``) and
  ``vibesoar.flows.replay`` is queued (``vibesoar_worker.flows.replay``). Recorded runs
  count toward the gate within their window and are listed as recorded.
- **Shadow counts are published once** (LR-2): while a run is ``running`` (and after it
  ``failed``) the API shows no counts; a ``completed`` run shows the coarse totals the
  worker published (orders of magnitude).
- **The promotion gate** is ``vibesoar_policy.promotion_allowed`` with
  ``ContentTestFacts`` (every scenario at the commit, its runs, the shadow runs, the
  version in PROD). The preview (``getFlowPromotionGate``) counts every completed shadow
  run; the promotion only those in ``reviewedShadowRunIds``.

Events (audit only, no work item): ``flow.scenario_runs_started`` (aggregate
``flow_version`` or ``automation_rule``) and ``flow.shadow_run_started`` (``flow.replay_started``
for a recorded run). Payloads hold
ids, counts and the commit, never scenario content.
"""

import asyncio
import base64
import binascii
import json
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta

from knots.repository import FlowRepository, LocalGitRepository, RepositoryError
from knots.scenario import (
    SCENARIOS,
    GitSource,
    LoadedScenario,
    ScenarioError,
    ScenarioSource,
    load_scenarios,
    subject_folder,
)
from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.common import Page
from vibesoar_contracts.content_tests import (
    AUDIT_SCENARIO_RUNS_STARTED,
    AUDIT_SHADOW_RUN_STARTED,
    MAX_RECORDED_DAYS,
    PromotionCheckName,
    PromotionGate,
    ScenarioEnvironment,
    ScenarioFailure,
    ScenarioRun,
    ScenarioRunCreate,
    ScenarioRunQuery,
    ScenarioRunStatus,
    ShadowFieldChange,
    ShadowRun,
    ShadowRunCreate,
    ShadowRunQuery,
    ShadowRunStatus,
)
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.flows import IN_PROD_STATUSES, FlowStage, FlowVersionStatus
from vibesoar_contracts.layers import AUDIT_REPLAY_STARTED
from vibesoar_contracts.notebooks import CAPABILITIES_FOLDER
from vibesoar_db import models as db
from vibesoar_layers.ceilings import recorded
from vibesoar_policy import (
    ContentTestFacts,
    Context,
    FlowVersionFacts,
    Resource,
    ResourceKind,
    ScenarioFacts,
    ScenarioRunFacts,
    ShadowRunFacts,
)
from vibesoar_policy.content_tests import PromotionGateResult, promotion_allowed

SCENARIO_TASK = "vibesoar.flows.run_scenarios"
REPLAY_TASK = "vibesoar.flows.replay"
SOURCE_STAGES = frozenset({FlowStage.INGEST, FlowStage.NORMALISE})
"""The stages whose batches are Bronze items: a source's Silver flow."""
QUEUE = "flows"
AUTOMATION_AGGREGATE = "automation_rule"
VERSION_AGGREGATE = "flow_version"


def conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


AUTOMATIONS_HOME = f"{CAPABILITIES_FOLDER}/{Capability.ORCHESTRATION.value}"
"""The folder whose ``automations/<rule>/scenarios/`` holds the automation rules'
scenarios since NB-030 (the orchestration capability folder, ADR 0021 section 2)."""


class _MovedRule:
    """A rule's folder of ``capabilities/`` read as ``knots.scenario`` reads the legacy
    one, as the moved notebooks' scenarios are (``vibesoar_api.notebooks.facts``): the
    contract's ``ScenarioPath`` names ``flows/``, so ``flows/automations/<rule>/<rest>`` is
    ``capabilities/orchestration/automations/<rule>/<rest>``. A scenario's ``path`` keeps
    the legacy form (it is the file's place below the rule's folder); its ``sha256`` is the
    moved file's. Nothing outside the rule's folder is readable through it."""

    def __init__(self, source: ScenarioSource, legacy: str, moved: str) -> None:
        self._source = source
        self._legacy = legacy
        self._moved = moved

    def _map(self, path: str) -> str | None:
        if path == self._legacy:
            return self._moved
        if path.startswith(f"{self._legacy}/"):
            return self._moved + path.removeprefix(self._legacy)
        return None

    def list(self, folder: str) -> list[str]:
        moved = self._map(folder.rstrip("/"))
        return [] if moved is None else self._source.list(moved)

    def read(self, path: str) -> bytes:
        moved = self._map(path)
        if moved is None:
            msg = f"{path}: missing"
            raise ScenarioError(msg)
        return self._source.read(moved)


def automation_source(source: ScenarioSource, subdir: str, automation_id: str) -> ScenarioSource:
    """Where a rule's scenarios are read (``knots.scenario.load_scenarios`` with ``subdir``):
    ``capabilities/orchestration/automations/<rule>/`` when the commit has any entry there,
    else ``subdir/automations/<rule>/`` (``flows``, a repository from before NB-060). Raises
    ``ScenarioError`` for an invalid rule id. The choice is by folder, never by whether its
    files parse, so a broken or empty folder in ``capabilities/`` fails and never falls
    back to ``flows/``."""
    legacy = subject_folder(subdir, automation_id=automation_id)
    moved = subject_folder(AUTOMATIONS_HOME, automation_id=automation_id)
    if source.list(moved) or source.list(f"{moved}/{SCENARIOS}"):
        return _MovedRule(source, legacy, moved)
    return source


def _load(
    repository: FlowRepository,
    commit: str,
    subdir: str,
    flow_id: str | None,
    automation_id: str | None,
) -> list[LoadedScenario]:
    if not isinstance(repository, LocalGitRepository):
        msg = "scenarios need the local git repository"
        raise RepositoryError(msg)
    source: ScenarioSource = GitSource(repository, commit)
    if automation_id is not None:
        source = automation_source(source, subdir, automation_id)
    return load_scenarios(source, subdir, flow_id=flow_id, automation_id=automation_id)


async def scenarios_at(
    repository: FlowRepository,
    commit: str,
    subdir: str,
    *,
    flow_id: str | None = None,
    automation_id: str | None = None,
) -> list[LoadedScenario]:
    """Every scenario of the subject at ``commit``; 409 if one cannot be used."""
    try:
        return await asyncio.to_thread(_load, repository, commit, subdir, flow_id, automation_id)
    except ScenarioError as error:
        raise conflict(str(error)[:300], "scenario_invalid") from None
    except RepositoryError:
        raise conflict("The repository cannot be read", "repository_unavailable") from None


async def scenario_facts(
    repository: FlowRepository, commit: str, subdir: str, flow_id: str
) -> tuple[ScenarioFacts, ...]:
    """The gate's view: an unreadable scenario set counts as no scenarios (deny)."""
    try:
        loaded = await scenarios_at(repository, commit, subdir, flow_id=flow_id)
    except ApiError:
        return ()
    return tuple(ScenarioFacts(item.scenario.id, item.scenario.sha256) for item in loaded)


def scenario_run_of(row: db.ScenarioRun) -> ScenarioRun:
    return ScenarioRun(
        id=str(row.id),
        flow_id=row.flow_id,
        automation_id=row.automation_id,
        version=row.version,
        commit_sha=row.commit_sha,
        scenario_id=row.scenario_id,
        scenario_sha256=row.scenario_sha256,
        environment=row.environment,
        status=row.status,
        started_at=row.started_at,
        ended_at=row.ended_at,
        started_by=row.started_by,
        failures=[ScenarioFailure.model_validate(f) for f in row.failures],
        error_summary=row.error_summary,
    )


def shadow_run_of(row: db.ShadowRun) -> ShadowRun:
    """The contract view. Counts only for a completed run (LR-2): while it runs, the
    candidate could otherwise signal through them batch by batch."""
    if row.status is not ShadowRunStatus.COMPLETED:
        return ShadowRun(
            id=str(row.id),
            flow_id=row.flow_id,
            candidate_version=row.candidate_version,
            candidate_commit_sha=row.candidate_commit_sha,
            prod_version=row.prod_version,
            status=row.status,
            started_at=row.started_at,
            ended_at=row.ended_at,
            started_by=row.started_by,
            batches_planned=row.batches_planned,
            batches=row.batches,
            error_summary=row.error_summary,
            recorded=row.recorded,
            window_from=row.window_from,
            window_to=row.window_to,
        )
    return ShadowRun(
        id=str(row.id),
        flow_id=row.flow_id,
        candidate_version=row.candidate_version,
        candidate_commit_sha=row.candidate_commit_sha,
        prod_version=row.prod_version,
        status=row.status,
        started_at=row.started_at,
        ended_at=row.ended_at,
        started_by=row.started_by,
        batches_planned=row.batches_planned,
        batches=row.batches,
        same=row.same,
        changed=row.changed,
        new=row.new,
        missing=row.missing,
        changed_fields=[ShadowFieldChange.model_validate(c) for c in row.changed_fields],
        error_summary=row.error_summary,
        recorded=row.recorded,
        window_from=row.window_from,
        window_to=row.window_to,
    )


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    s: AwareDatetime
    i: str


def _encode(started_at: datetime, row_id: uuid.UUID) -> str:
    raw = json.dumps({"s": started_at.isoformat(), "i": str(row_id)})
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode(cursor: str | None) -> _Cursor | None:
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        parsed = _Cursor.model_validate_json(base64.urlsafe_b64decode(padded.encode()))
        uuid.UUID(parsed.i)
    except (ValueError, binascii.Error, ValidationError):
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from None
    return parsed


async def scenario_run_page(
    session: AsyncSession,
    query: ScenarioRunQuery,
    *,
    flow_id: str | None = None,
    version: int | None = None,
    automation_id: str | None = None,
) -> Page[ScenarioRun]:
    t = db.ScenarioRun
    statement = select(t)
    if flow_id is not None:
        statement = statement.where(t.flow_id == flow_id, t.version == version)
    else:
        statement = statement.where(t.automation_id == automation_id)
    if query.environment is not None:
        statement = statement.where(t.environment == query.environment)
    if query.status is not None:
        statement = statement.where(t.status == query.status)
    if query.commit_sha is not None:
        statement = statement.where(t.commit_sha == query.commit_sha)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(t.started_at, t.id) < tuple_(after.s, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(t.started_at.desc(), t.id.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    cursor = _encode(rows[-1].started_at, rows[-1].id) if more and rows else None
    return Page[ScenarioRun](items=[scenario_run_of(r) for r in rows], next_cursor=cursor)


async def shadow_run_page(
    session: AsyncSession, flow_id: str, version: int, query: ShadowRunQuery
) -> Page[ShadowRun]:
    t = db.ShadowRun
    statement = select(t).where(t.flow_id == flow_id, t.candidate_version == version)
    if query.status is not None:
        statement = statement.where(t.status == query.status)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(t.started_at, t.id) < tuple_(after.s, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(t.started_at.desc(), t.id.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    cursor = _encode(rows[-1].started_at, rows[-1].id) if more and rows else None
    return Page[ShadowRun](items=[shadow_run_of(r) for r in rows], next_cursor=cursor)


def selected(loaded: Sequence[LoadedScenario], body: ScenarioRunCreate) -> list[LoadedScenario]:
    """The scenarios the body names (all if none); 422 for an unknown id, 409 for none."""
    if not loaded:
        raise conflict("There are no scenarios at this commit", "no_scenarios")
    known = {item.scenario.id: item for item in loaded}
    unknown = [i for i in body.scenario_ids if i not in known]
    if unknown:
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Unknown scenario", {"field": "scenarioIds"}
        )
    return [known[i] for i in body.scenario_ids] if body.scenario_ids else list(loaded)


async def ensure_none_running(
    session: AsyncSession,
    *,
    flow_id: str | None = None,
    version: int | None = None,
    automation_id: str | None = None,
) -> None:
    t = db.ScenarioRun
    statement = select(t.id).where(t.status == ScenarioRunStatus.RUNNING).limit(1)
    if flow_id is not None:
        statement = statement.where(t.flow_id == flow_id, t.version == version)
    else:
        statement = statement.where(t.automation_id == automation_id)
    if await session.scalar(statement) is not None:
        raise conflict("Scenario runs of this subject are still running", "scenario_runs_running")


async def defer(session: AsyncSession, task: str, lock: str, args: dict[str, JsonValue]) -> None:
    """``service.defer``, imported when called: ``service`` imports this module, so an import
    at the top would be circular."""
    from vibesoar_api.flows.service import defer as defer_in_service

    await defer_in_service(session, task, lock, args)


async def start_runs(
    session: AsyncSession,
    principal: Principal,
    loaded: Sequence[LoadedScenario],
    *,
    commit_sha: str,
    now: datetime,
    flow_id: str | None = None,
    version: int | None = None,
    automation_id: str | None = None,
) -> list[ScenarioRun]:
    """Insert one ``running`` row per scenario, audit it once and queue the worker."""
    rows = [
        db.ScenarioRun(
            id=uuid.uuid4(),
            flow_id=flow_id,
            version=version,
            automation_id=automation_id,
            commit_sha=commit_sha,
            scenario_id=item.scenario.id,
            scenario_sha256=item.scenario.sha256,
            environment=ScenarioEnvironment.TEST,
            status=ScenarioRunStatus.RUNNING,
            started_at=now,
            started_by=principal.user_id,
            failures=[],
        )
        for item in loaded
    ]
    session.add_all(rows)
    await session.flush()
    subject = f"{flow_id}:{version}" if flow_id is not None else str(automation_id)
    emit(
        session,
        event_type=AUDIT_SCENARIO_RUNS_STARTED,
        aggregate_type=VERSION_AGGREGATE if flow_id is not None else AUTOMATION_AGGREGATE,
        aggregate_id=subject,
        actor_id=principal.user_id,
        payload={
            "flowId": flow_id,
            "version": version,
            "automationId": automation_id,
            "commitSha": commit_sha,
            "environment": ScenarioEnvironment.TEST.value,
            "scenarioIds": [r.scenario_id for r in rows],
            "runIds": [str(r.id) for r in rows],
        },
    )
    ids: list[JsonValue] = [str(r.id) for r in rows]
    await defer(session, SCENARIO_TASK, f"flow-scenarios:{subject}", {"run_ids": ids})
    await session.flush()
    return [scenario_run_of(r) for r in rows]


async def prod_version_of(session: AsyncSession, flow_id: str) -> int | None:
    found = await session.scalar(
        select(db.FlowVersion.version).where(
            db.FlowVersion.flow_id == flow_id,
            db.FlowVersion.status.in_(list(IN_PROD_STATUSES)),
        )
    )
    return None if found is None else int(found)


async def start_shadow(
    session: AsyncSession,
    principal: Principal,
    flow: db.Flow,
    row: db.FlowVersion,
    body: ShadowRunCreate,
    now: datetime,
) -> ShadowRun:
    if body.commit_sha != row.commit_sha:
        raise conflict("The version has another commit", "stale_commit")
    if row.status is not FlowVersionStatus.IN_TEST:
        raise conflict("Only a version in TEST runs in shadow", "not_in_test")
    window = body.recorded
    if window is not None:
        _check_recorded(flow, window.from_, window.to, now)
    prod = await prod_version_of(session, flow.id)
    if prod is None:
        raise conflict("The flow has no version in PROD to compare with", "no_prod_version")
    if window is None and not flow.enabled:
        raise conflict("PROD does not run the flow while it is disabled", "flow_disabled")
    running = await session.scalar(
        select(db.ShadowRun.id).where(
            db.ShadowRun.flow_id == flow.id,
            db.ShadowRun.candidate_version == row.version,
            db.ShadowRun.status == ShadowRunStatus.RUNNING,
        )
    )
    if running is not None:
        raise conflict("A shadow run of this version is running", "shadow_run_running")
    shadow = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=flow.id,
        candidate_version=row.version,
        candidate_commit_sha=row.commit_sha,
        prod_version=prod,
        status=ShadowRunStatus.RUNNING,
        started_at=now,
        started_by=principal.user_id,
        batches_planned=body.batches,
        batches=0,
        same=0,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
        recorded=window is not None,
        window_from=None if window is None else window.from_,
        window_to=None if window is None else window.to,
    )
    session.add(shadow)
    await session.flush()
    payload: dict[str, JsonValue] = {
        "flowId": flow.id,
        "candidateVersion": row.version,
        "candidateCommitSha": row.commit_sha,
        "prodVersion": prod,
        "batchesPlanned": body.batches,
        "shadowRunId": str(shadow.id),
    }
    if window is not None:
        payload |= {
            "recorded": True,
            "sourceId": flow.source_id,
            "windowFrom": window.from_.isoformat(),
            "windowTo": window.to.isoformat(),
        }
    emit(
        session,
        event_type=AUDIT_SHADOW_RUN_STARTED if window is None else AUDIT_REPLAY_STARTED,
        aggregate_type=VERSION_AGGREGATE,
        aggregate_id=f"{flow.id}:{row.version}",
        actor_id=principal.user_id,
        payload=payload,
    )
    if window is not None:
        await defer(
            session,
            REPLAY_TASK,
            f"flow-replay:{shadow.id}",
            {"shadow_run_id": str(shadow.id)},
        )
    await session.flush()
    return shadow_run_of(shadow)


def _check_recorded(flow: db.Flow, start: datetime, end: datetime, now: datetime) -> None:
    """A recorded window (LAYERS L8): within the 7 days before now, of a flow whose batches
    are Bronze items of a source Bronze records."""
    if start < now - timedelta(days=MAX_RECORDED_DAYS) or end > now:
        raise conflict(
            "A recorded window lies within the last 7 days, not in the future", "recorded_window"
        )
    if flow.stage not in SOURCE_STAGES or flow.source_id is None or not recorded(flow.source_id):
        raise conflict("Bronze holds no batches of this flow", "not_recorded")


async def scenario_diff(
    session: AsyncSession, row: db.FlowVersion, repository: FlowRepository, subdir: str
) -> dict[str, list[str]] | None:
    """The version's scenarios against the PROD version's: ids ``added``, ``removed``
    and ``changed`` (other content). ``None`` when the flow has no PROD version yet."""
    prod = await session.scalar(
        select(db.FlowVersion).where(
            db.FlowVersion.flow_id == row.flow_id,
            db.FlowVersion.status.in_(list(IN_PROD_STATUSES)),
        )
    )
    if prod is None or prod.version == row.version:
        return None
    mine = {
        item.scenario.id: item.scenario.sha256
        for item in await scenarios_at(repository, row.commit_sha, subdir, flow_id=row.flow_id)
    }
    theirs = {
        item.scenario.id: item.scenario.sha256
        for item in await scenarios_at(repository, prod.commit_sha, subdir, flow_id=row.flow_id)
    }
    return {
        "added": sorted(set(mine) - set(theirs)),
        "removed": sorted(set(theirs) - set(mine)),
        "changed": sorted(i for i in set(mine) & set(theirs) if mine[i] != theirs[i]),
    }


async def content_test_facts(
    session: AsyncSession,
    row: db.FlowVersion,
    repository: FlowRepository,
    subdir: str,
    required_shadow_batches: int,
) -> ContentTestFacts:
    scenarios = await scenario_facts(repository, row.commit_sha, subdir, row.flow_id)
    runs = await session.scalars(
        select(db.ScenarioRun).where(
            db.ScenarioRun.flow_id == row.flow_id,
            db.ScenarioRun.version == row.version,
            db.ScenarioRun.commit_sha == row.commit_sha,
        )
    )
    shadows = await session.scalars(
        select(db.ShadowRun).where(
            db.ShadowRun.flow_id == row.flow_id, db.ShadowRun.candidate_version == row.version
        )
    )
    prod = await prod_version_of(session, row.flow_id)
    return ContentTestFacts(
        version=row.version,
        scenarios=scenarios,
        scenario_runs=tuple(
            ScenarioRunFacts(
                scenario_id=r.scenario_id,
                scenario_sha256=r.scenario_sha256,
                commit_sha=r.commit_sha,
                environment=r.environment,
                status=r.status,
                started_at=r.started_at,
            )
            for r in runs
        ),
        shadow_runs=tuple(
            ShadowRunFacts(
                run_id=str(s.id),
                candidate_version=s.candidate_version,
                prod_version=s.prod_version,
                status=s.status,
                batches=s.batches,
                recorded=s.recorded,
                started_at=s.started_at,
                window_from=s.window_from,
                window_to=s.window_to,
            )
            for s in shadows
        ),
        prod_version=None if prod == row.version else prod,
        required_shadow_batches=required_shadow_batches,
    )


async def decision_outcomes(
    session: AsyncSession, row: db.FlowVersion, repository: FlowRepository, subdir: str
) -> frozenset[str] | None:
    """For a decision flow, the outcomes its scenarios at the version's commit expect
    (SIMPLE S3; an unreadable set expects none, so the gate refuses); ``None`` for a
    data flow."""
    flow = await session.get(db.Flow, row.flow_id)
    if flow is None or flow.decision_point is None:
        return None
    try:
        loaded = await scenarios_at(repository, row.commit_sha, subdir, flow_id=row.flow_id)
    except ApiError:
        return frozenset()
    return frozenset(o for item in loaded for o in item.scenario.outcomes)


def gate_of(
    principal: Principal,
    row: db.FlowVersion,
    facts: FlowVersionFacts,
    context: Context,
    *,
    outcomes: frozenset[str] | None = None,
) -> PromotionGateResult:
    resource = Resource(
        kind=ResourceKind.FLOW_VERSION, id=f"{row.flow_id}:{row.version}", flow_version=facts
    )
    return promotion_allowed(principal, resource, context, decision_outcomes=outcomes)


def gate_contract(result: PromotionGateResult, row: db.FlowVersion, now: datetime) -> PromotionGate:
    return result.to_contract(
        flow_id=row.flow_id, version=row.version, commit_sha=row.commit_sha, now=now
    )


def refusal(result: PromotionGateResult, row: db.FlowVersion, now: datetime) -> ApiError:
    """409 ``conflict``: the first failing check's reason, the gate in ``details``, and the
    failed or missing scenarios named in the message."""
    gate = gate_contract(result, row, now)
    check = next(c for c in gate.checks if not c.passed)
    message = f"Promotion refused: {check.name.value}"
    if check.name is PromotionCheckName.SCENARIOS:
        named = [*check.scenario_ids_failed, *check.scenario_ids_missing]
        if named:
            message += f" ({', '.join(named[:10])})"
    reason = check.refusal.value if check.refusal is not None else "refused"
    return conflict(message, reason, gate=gate.model_dump(mode="json", by_alias=True))
