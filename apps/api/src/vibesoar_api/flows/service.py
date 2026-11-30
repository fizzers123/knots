"""Flows: versions from git, TEST and PROD, the four-eyes promotion (ADR 0011).

Rules (``vibesoar_policy``, ``flow.*``): ``platform_admin`` syncs, deploys, promotes,
enables and disables; ``soc_lead`` and ``auditor`` read. The policy decides promotion
with the facts of the version (author, author's roles, status, the 100 % report) and the
hashes the promoter confirms; the database enforces the same rules again (migration 0011).

- **Sync** registers every new commit of the repository that changes a flow's notebook
  or test as a ``draft`` version (with both SHA-256), and queues its test in the worker
  sandbox (``vibesoar.flows.test_version``). The author is the commit's author, mapped to
  a KNOTS user (``author_login``); commits of unknown authors are not registered. A
  flow's stage and source are fixed when it is first registered: a later commit that
  changes them is not registered (it would change what a promoted version runs on).
- **Deploy** puts a tested version into TEST (the version there before goes back to
  ``tested``) and queues a TEST pipeline run on synthetic batches.
- **Promote** moves the version in TEST to PROD; the version in PROD before is retired.
  Nobody who committed to the flow since the version in PROD (``contributor_ids``,
  stored at sync; ``?`` for an author who maps to no user) promotes it, nor who
  deployed it to TEST; every contributor must be a platform admin; the version's last
  TEST pipeline run must have succeeded without a rejected record (review H1, M3).
- Before deploy and promote the files are read again from the commit and their hashes
  compared with the registered ones; a mismatch refuses (409).

- **The promotion gate** (LIVE L8, LV-012): after the checks above, promotion also needs
  ``vibesoar_policy.promotion_allowed``: every scenario of the version passed on TEST for
  its commit, and (unless it is the flow's first promotion) reviewed shadow runs of at
  least N batches against the version in PROD. A refusal is 409 ``conflict`` with the
  failing check's reason and the gate in ``details.gate`` (``content_tests.py``).
- The version PROD runs is the one ``in_prod`` or ``degraded`` (``IN_PROD_STATUSES``).
- **One flow per source and stage** (LR-3; ``ingest`` and ``normalise`` are one slot,
  both normalise the source): sync refuses a new flow for a source another flow already
  has (409 ``source_flow_exists``, nothing of the sync is registered); enable refuses
  while another flow of the slot is enabled (``source_flow_enabled``); promote refuses
  while another flow of the slot has a version in PROD (``source_has_prod_flow``). So
  the shadow baseline is always the source's PROD version, and the first-promotion
  waiver applies only when the source has no PROD flow at all.
- **Retired stages** (LAYERS L2, ADR 0019): sync refuses a new flow whose stage is retired
  (``ingest``; 409 ``stage_retired``, nothing of the sync is registered). A flow registered
  before keeps its stage.
- **Canaries** (LR-3): a flow without a canary definition (``canaries.py``) is neither
  promoted nor enabled (409 ``no_canary``).
- **Scenarios against PROD** (LR-15): a promotion that removes a scenario the PROD
  version has is refused (409 ``scenario_removed``, the ids in ``details``); the
  promotion event records the scenario diff (``scenarioDiff``: added, removed, changed).

Events (no work item, so one audit record each and no activity entry): aggregate
``flow_repository`` (``flow.versions_synced``), ``flow_version``
(``flow.deployed_to_test``, ``flow.promoted_to_prod``), ``flow`` (``flow.enabled``,
``flow.disabled``).
"""

import asyncio
import base64
import binascii
import contextlib
import json
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from knots.notebook import Notebook, NotebookError, sha256
from knots.repository import NOTEBOOK, TEST, FlowRepository, RepositoryError, author_login
from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import func, select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.content_lint import store as lint_store
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.rules import display_rules
from vibesoar_api.flows import content_tests
from vibesoar_api.flows import lint as flow_lint
from vibesoar_api.flows.canaries import has_canary
from vibesoar_api.flows.render import rendered
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_api.tickets.mutations import ensure_caller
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
from vibesoar_contracts.decisions import DecisionPointStatus, DecisionRef, decision_point_status
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    IN_PROD_STATUSES,
    RETIRED_STAGES,
    DecisionPoint,
    Flow,
    FlowDeploy,
    FlowEnvironment,
    FlowPromote,
    FlowRun,
    FlowRunQuery,
    FlowRunStatus,
    FlowStage,
    FlowSyncResult,
    FlowTestReport,
    FlowToggle,
    FlowVersion,
    FlowVersionContent,
    FlowVersionRef,
    FlowVersionStatus,
    RunEnvironment,
    previous_prod_version,
)
from vibesoar_contracts.notebooks import NotebookRefusal, notebook_id
from vibesoar_db import models as db
from vibesoar_db.queueing import defer_unless_queued
from vibesoar_policy import Action, Context, FlowVersionFacts, Reason, Resource, ResourceKind, can
from vibesoar_policy.engine import promotion_four_eyes
from vibesoar_policy.roles import standing_roles

TEST_TASK = "vibesoar.flows.test_version"
PIPELINE_TASK = "vibesoar.flows.run_test_pipeline"
QUEUE = "flows"
SYNC_LOCK = 0x4B4E4F54
"""The advisory lock of a sync, ``KNOT`` in ASCII: one sync at a time."""
UNKNOWN_CONTRIBUTOR = "?"
"""A contributor whose commit address maps to no KNOTS user: blocks promotion."""
CONFLICT_REASONS = frozenset(
    {
        Reason.TEST_INSUFFICIENT,
        Reason.NOT_DEPLOYABLE,
        Reason.NOT_IN_TEST,
        Reason.HASH_MISMATCH,
        Reason.TEST_RUN_MISSING,
    }
)


def _conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Flow not found")


def moved_to_notebooks(flow: db.Flow) -> None:
    """ND16: a flow that a capability notebook continues (``notebook_stem``) changes only
    through the notebook life cycle (``vibesoar_api.notebooks``), with its rules: the
    ``restorePrevious`` of every promotion, the immediately previous version, the moved
    flow's history never restored (NB-080). Its read routes stay for history."""
    if flow.notebook_stem is not None:
        raise _conflict(
            "This flow is a capability notebook now: use its notebook page",
            NotebookRefusal.MOVED_TO_NOTEBOOKS.value,
        )


def _decide(decision_reason: Reason) -> ApiError:
    if decision_reason in CONFLICT_REASONS:
        return _conflict("The version cannot do that now", decision_reason.value)
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision_reason.value})


def flow_resource(flow_id: str = "") -> Resource:
    return Resource(kind=ResourceKind.FLOW, id=flow_id)


def require_reader(principal: Principal) -> None:
    authorize(principal, Action.FLOW_READ, flow_resource(), hide_existence=False)


def report_of(row: db.FlowVersion) -> FlowTestReport | None:
    if row.test_ran_at is None or row.test_passed is None or row.tests_run is None:
        return None
    return FlowTestReport(
        passed=row.test_passed,
        tests_run=row.tests_run,
        tests_failed=row.tests_failed or 0,
        coverage_percent=float(row.coverage_percent or 0),
        uncovered_lines=list(row.uncovered_lines),
        summary=row.test_summary,
        ran_at=row.test_ran_at,
    )


def version_of(row: db.FlowVersion) -> FlowVersion:
    return FlowVersion(
        version=row.version,
        commit_sha=row.commit_sha,
        branch=row.branch,
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        test_report=report_of(row),
        author=row.author_id,
        committed_at=row.committed_at,
        environment=row.environment,
        deployed_by=row.deployed_by,
        deployed_at=row.deployed_at,
        promoted_by=row.promoted_by,
        promoted_at=row.promoted_at,
        status=row.status,
        degraded_at=row.degraded_at,
        degraded_canary_run_id=(
            None if row.degraded_canary_run_id is None else str(row.degraded_canary_run_id)
        ),
        restored_by=row.restored_by,
        restored_at=row.restored_at,
    )


def _rollback_version(row: db.Flow, views: list[FlowVersion]) -> int | None:
    """The version a degraded flow rolls back to. A flow that a capability notebook continues
    has its rollback on its notebook page (ND16, NB-080): ``rollbackFlow`` answers it 409
    ``moved_to_notebooks``, so it names none here."""
    if row.notebook_stem is not None:
        return None
    if not any(v.status is FlowVersionStatus.DEGRADED for v in views):
        return None
    target = previous_prod_version(views)
    return target.version if target is not None else None


def _notebook_of(row: db.Flow) -> str | None:
    """ND13: a flow kind's notebook (a moved flow or a notebook's own row) is named, so a
    page can open the notebook that holds the flow's versions."""
    if row.capability_id is None or row.notebook_stem is None:
        return None
    return notebook_id(row.capability_id, row.notebook_stem)


def flow_of(row: db.Flow, versions: list[db.FlowVersion]) -> Flow:
    ordered = sorted(versions, key=lambda v: v.version)
    pointer = {v.status: v.version for v in ordered}
    in_prod = next((v.version for v in ordered if v.status in IN_PROD_STATUSES), None)
    views = [version_of(v) for v in ordered]
    rollback = _rollback_version(row, views)
    notebook = _notebook_of(row)
    return Flow(
        id=row.id,
        name=row.name,
        stage=row.stage,
        notebook_id=notebook,
        capability_id=None if notebook is None else row.capability_id,
        source_id=row.source_id,
        decision_point=row.decision_point,
        description=row.description,
        repository_path=row.repository_path,
        enabled=row.enabled,
        test_version=pointer.get(FlowVersionStatus.IN_TEST),
        prod_version=in_prod,
        rollback_version=rollback,
        versions=views[-500:],
    )


async def _versions(session: AsyncSession, flow_ids: list[str]) -> dict[str, list[db.FlowVersion]]:
    found: dict[str, list[db.FlowVersion]] = {f: [] for f in flow_ids}
    if not flow_ids:
        return found
    rows = await session.scalars(select(db.FlowVersion).where(db.FlowVersion.flow_id.in_(flow_ids)))
    for row in rows:
        found[row.flow_id].append(row)
    return found


async def list_flows(session: AsyncSession, principal: Principal) -> list[Flow]:
    require_reader(principal)
    flows = list(await session.scalars(select(db.Flow).order_by(db.Flow.stage, db.Flow.id)))
    versions = await _versions(session, [f.id for f in flows])
    return [flow_of(f, versions[f.id]) for f in flows]


async def list_decision_points(
    session: AsyncSession, principal: Principal
) -> list[DecisionPointStatus]:
    """Every decision point (SIMPLE S2) with the decision flow PROD runs for it, if any,
    and what happens without one (the capability page, SM-021). Readers of flows only."""
    require_reader(principal)
    flows = list(
        await session.scalars(
            select(db.Flow).where(db.Flow.decision_point.is_not(None)).order_by(db.Flow.id)
        )
    )
    versions = await _versions(session, [f.id for f in flows])
    found: list[DecisionPointStatus] = []
    for point in DecisionPoint:
        status = decision_point_status(point)
        mine = [f for f in flows if f.decision_point is point]
        running = [
            (f, v)
            for f in mine
            for v in versions[f.id]
            if f.enabled and v.status in IN_PROD_STATUSES
        ]
        if len(running) > 1:
            status = status.model_copy(update={"ambiguous": True})
        elif running or mine:
            flow, version = running[0] if running else (mine[0], None)
            prod = None
            if version is not None:
                prod = DecisionRef(
                    flow_id=flow.id, version=version.version, commit_sha=version.commit_sha
                )
            status = DecisionPointStatus.model_validate(
                {
                    **status.model_dump(by_alias=True),
                    "flowId": flow.id,
                    "flowName": flow.name,
                    "enabled": flow.enabled,
                    "prod": prod,
                    "degraded": version is not None
                    and version.status is FlowVersionStatus.DEGRADED,
                }
            )
        found.append(status)
    return found


async def _flow(session: AsyncSession, flow_id: str, *, lock: bool = False) -> db.Flow:
    statement = select(db.Flow).where(db.Flow.id == flow_id)
    if lock:
        statement = statement.with_for_update()
    row = await session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise _not_found()
    return row


async def get_flow(session: AsyncSession, principal: Principal, flow_id: str) -> Flow:
    require_reader(principal)
    row = await _flow(session, flow_id)
    return flow_of(row, (await _versions(session, [row.id]))[row.id])


async def _version(
    session: AsyncSession, flow_id: str, number: int, *, lock: bool = False
) -> db.FlowVersion:
    statement = select(db.FlowVersion).where(
        db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == number
    )
    if lock:
        statement = statement.with_for_update()
    row = await session.scalar(statement.execution_options(populate_existing=True))
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Flow version not found")
    return row


async def test_report(
    session: AsyncSession, principal: Principal, flow_id: str, number: int
) -> FlowTestReport:
    require_reader(principal)
    report = report_of(await _version(session, flow_id, number))
    if report is None:
        raise _conflict("The test of this version has not run yet", "not_tested")
    return report


async def _files(repository: FlowRepository, flow_id: str, commit: str) -> tuple[bytes, bytes]:
    try:
        return await asyncio.gather(
            asyncio.to_thread(repository.read, commit, flow_id, NOTEBOOK),
            asyncio.to_thread(repository.read, commit, flow_id, TEST),
        )
    except RepositoryError:
        raise _conflict("The repository cannot be read", "repository_unavailable") from None


async def _verified(repository: FlowRepository, row: db.FlowVersion) -> tuple[bytes, bytes]:
    notebook, test = await _files(repository, row.flow_id, row.commit_sha)
    if sha256(notebook) != row.notebook_sha256 or sha256(test) != row.test_sha256:
        raise _conflict("The files at the commit do not match the version", "hash_mismatch")
    return notebook, test


async def version_content(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    repository: FlowRepository,
) -> FlowVersionContent:
    require_reader(principal)
    row = await _version(session, flow_id, number)
    try:
        notebook, test = await _verified(repository, row)
        view = rendered(notebook)
        source = test.decode("utf-8")
    except (ApiError, NotebookError, UnicodeDecodeError, ValidationError):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Version content not available") from None
    return FlowVersionContent(
        flow_id=flow_id,
        version=number,
        notebook=view,
        commit_sha=row.commit_sha,
        test_sha256=row.test_sha256,
        test_source=source[:200_000],
    )


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    s: AwareDatetime
    i: str


def _encode(row: db.FlowRun) -> str:
    raw = json.dumps({"s": row.started_at.isoformat(), "i": str(row.id)})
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


def run_of(row: db.FlowRun) -> FlowRun:
    return FlowRun(
        id=str(row.id),
        flow_id=row.flow_id,
        version=row.version,
        environment=row.environment,
        started_at=row.started_at,
        ended_at=row.ended_at,
        status=row.status,
        input_count=row.input_count,
        output_count=row.output_count,
        rejected_count=row.rejected_count,
        error_summary=row.error_summary,
    )


async def list_runs(
    session: AsyncSession, principal: Principal, flow_id: str, query: FlowRunQuery
) -> Page[FlowRun]:
    require_reader(principal)
    await _flow(session, flow_id)
    statement = select(db.FlowRun).where(db.FlowRun.flow_id == flow_id)
    if query.environment is not None:
        statement = statement.where(db.FlowRun.environment == query.environment)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(
            tuple_(db.FlowRun.started_at, db.FlowRun.id) < tuple_(after.s, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            statement.order_by(db.FlowRun.started_at.desc(), db.FlowRun.id.desc()).limit(
                query.limit + 1
            )
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    return Page[FlowRun](
        items=[run_of(r) for r in rows], next_cursor=_encode(rows[-1]) if more and rows else None
    )


async def defer(session: AsyncSession, task: str, lock: str, args: dict[str, JsonValue]) -> None:
    """Queue a worker job in this transaction (like ``kernel.queue``); one per lock: when a
    job for the lock already waits, the insert's conflict leaves that one."""
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=task,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=lock,
        args=args,
    )


async def _known_authors(session: AsyncSession, logins: set[str]) -> set[str]:
    if not logins:
        return set()
    rows = await session.scalars(select(db.User.id).where(db.User.id.in_(logins)))
    return set(rows)


@dataclass(frozen=True)
class _Meta:
    """``metadata.knots`` of a notebook as the sync needs it."""

    name: str
    stage: FlowStage
    source_id: str | None
    decision_point: DecisionPoint | None
    description: str

    @property
    def slot(self) -> tuple[FlowStage, str | None, DecisionPoint | None]:
        return self.stage, self.source_id, self.decision_point


def _meta(notebook: bytes) -> _Meta | None:
    try:
        meta = Notebook.parse(notebook).flow_meta()
        point = DecisionPoint(meta.decision_point) if meta.decision_point is not None else None
        stage = FlowStage(meta.stage)
    except (NotebookError, ValueError):
        return None
    if point is not None and DECISION_POINT_STAGES[point][1] is not stage:
        return None
    return _Meta(meta.name, stage, meta.source_id, point, meta.description)


SOURCE_SLOT = frozenset({FlowStage.INGEST, FlowStage.NORMALISE})
"""Stages that normalise a source: one slot, the intake runs one flow per source."""


def _slot(stage: FlowStage) -> str:
    return "source" if stage in SOURCE_SLOT else stage.value


async def _slot_flows(
    session: AsyncSession,
    stage: FlowStage,
    source_id: str | None,
    *,
    besides: str,
    decision_point: DecisionPoint | None = None,
) -> list[db.Flow]:
    """Other flows for the same source and stage slot, or the same decision point
    (LR-3: one flow per source and stage, one per decision point)."""
    if decision_point is not None:
        rows = await session.scalars(
            select(db.Flow).where(db.Flow.decision_point == decision_point, db.Flow.id != besides)
        )
        return list(rows)
    if source_id is None:
        return []
    rows = await session.scalars(
        select(db.Flow).where(db.Flow.source_id == source_id, db.Flow.id != besides)
    )
    return [f for f in rows if _slot(f.stage) == _slot(stage)]


def _slot_words(flow: db.Flow) -> tuple[str, str, JsonValue]:
    """How a slot conflict names the slot: ``(noun, reason prefix, detail)``."""
    if flow.decision_point is not None:
        return f"decision point {flow.decision_point.value}", "decision", flow.decision_point.value
    return f"source {flow.source_id}", "source", flow.source_id


async def _ensure_sole_flow(
    session: AsyncSession, flow: db.Flow, *, enabling: bool = False, promoting: bool = False
) -> None:
    others = await _slot_flows(
        session, flow.stage, flow.source_id, besides=flow.id, decision_point=flow.decision_point
    )
    noun, prefix, detail = _slot_words(flow)
    key = "decisionPoint" if prefix == "decision" else "sourceId"
    if enabling and any(f.enabled for f in others):
        other = next(f for f in others if f.enabled)
        raise _conflict(
            f"Flow {other.id} already runs for {noun}",
            f"{prefix}_flow_enabled",
            flowId=flow.id,
            otherFlowId=other.id,
            **{key: detail},
        )
    if promoting and others:
        in_prod = await session.scalar(
            select(db.FlowVersion.flow_id)
            .where(
                db.FlowVersion.flow_id.in_([f.id for f in others]),
                db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)),
            )
            .limit(1)
        )
        if in_prod is not None:
            raise _conflict(
                f"Flow {in_prod} has a version in PROD for {noun}",
                f"{prefix}_has_prod_flow",
                flowId=flow.id,
                otherFlowId=in_prod,
                **{key: detail},
            )


def _ensure_canary(flow_id: str, settings: FlowApiSettings) -> None:
    if not has_canary(flow_id, settings.canary_definitions):
        raise _conflict(f"Flow {flow_id} has no canary definition", "no_canary", flowId=flow_id)


async def _sync_flow(
    session: AsyncSession,
    repository: FlowRepository,
    flow_id: str,
    head: str,
    settings: FlowApiSettings,
    now: datetime,
) -> tuple[list[db.FlowVersion], int]:
    """Register the flow (if new) and its new commits; returns new versions, skipped.

    A flow moved to ``capabilities/`` (ND13) is left alone: its versions come from
    ``syncNotebooks``. A retired stage (LAYERS L2) refuses only a new flow; a registered flow
    keeps it. A new flow that would be a second one for its source or decision point (LR-3)
    is refused, since it would take over or split it.

    The content lint of every new version is stored per content hash (AN-071). A version
    whose inputs cannot be read here is linted at the gate, which fails closed when it cannot
    read them either."""
    head_notebook = await asyncio.to_thread(repository.read, head, flow_id, NOTEBOOK)
    meta = _meta(head_notebook)
    if meta is None:
        return [], 1
    name, stage, source_id, description = meta.name, meta.stage, meta.source_id, meta.description
    point = meta.decision_point
    flow = await session.scalar(select(db.Flow).where(db.Flow.id == flow_id).with_for_update())
    if flow is not None and flow.notebook_stem is not None:
        return [], 0
    if flow is None and stage in RETIRED_STAGES:
        raise _conflict(
            f"Flow {flow_id} has the retired stage {stage.value}; use normalise",
            "stage_retired",
            flowId=flow_id,
            stage=stage.value,
        )
    if flow is None:
        others = await _slot_flows(session, stage, source_id, besides=flow_id, decision_point=point)
        if others:
            if point is not None:
                raise _conflict(
                    f"Flow {flow_id} would be a second flow for decision point {point.value}"
                    f" (flow {others[0].id} has it)",
                    "decision_flow_exists",
                    flowId=flow_id,
                    decisionPoint=point.value,
                    otherFlowId=others[0].id,
                )
            raise _conflict(
                f"Flow {flow_id} would be a second flow for source {source_id}"
                f" (flow {others[0].id} has it)",
                "source_flow_exists",
                flowId=flow_id,
                sourceId=source_id,
                otherFlowId=others[0].id,
            )
        flow = db.Flow(
            id=flow_id,
            name=name,
            stage=stage,
            source_id=source_id,
            decision_point=point,
            description=description,
            repository_path=f"{settings.folder}/{flow_id}/",
            enabled=False,
            created_at=now,
            updated_at=now,
        )
        session.add(flow)
        await session.flush()
    elif (flow.stage, flow.source_id, flow.decision_point) == meta.slot:
        flow.name, flow.description, flow.updated_at = name, description, now
    known = set(
        await session.scalars(
            select(db.FlowVersion.commit_sha).where(db.FlowVersion.flow_id == flow_id)
        )
    )
    last = await session.scalar(
        select(func.max(db.FlowVersion.version)).where(db.FlowVersion.flow_id == flow_id)
    )
    number = int(last or 0)
    history = await asyncio.to_thread(repository.commits, flow_id)
    commits = [c for c in history if c.sha not in known]
    logins = {author_login(c.author_email, settings.author_domains) for c in history}
    users = await _known_authors(session, {lo for lo in logins if lo is not None})
    in_prod = await session.scalar(
        select(db.FlowVersion.commit_sha).where(
            db.FlowVersion.flow_id == flow_id,
            db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)),
        )
    )
    shas = [c.sha for c in history]
    since = shas.index(in_prod) + 1 if in_prod in shas else 0

    def contributors(sha: str) -> list[str]:
        """Authors of every commit since the version in PROD up to ``sha`` (review H1);
        ``?`` for an author who maps to no KNOTS user."""
        end = shas.index(sha) + 1
        found: set[str] = set()
        for commit in history[min(since, end - 1) : end]:
            login = author_login(commit.author_email, settings.author_domains)
            found.add(login if login is not None and login in users else UNKNOWN_CONTRIBUTOR)
        return sorted(found)

    added: list[db.FlowVersion] = []
    linted: list[LintInput] = []
    skipped = 0
    for commit in commits:
        login = author_login(commit.author_email, settings.author_domains)
        try:
            notebook, test = await _files(repository, flow_id, commit.sha)
        except ApiError:
            skipped += 1
            continue
        version_meta = _meta(notebook)
        if (
            login not in users
            or version_meta is None
            or version_meta.slot != (flow.stage, flow.source_id, flow.decision_point)
        ):
            skipped += 1
            continue
        number += 1
        row = db.FlowVersion(
            flow_id=flow_id,
            version=number,
            commit_sha=commit.sha,
            branch=repository.branch,
            notebook_sha256=sha256(notebook),
            test_sha256=sha256(test),
            author_id=login,
            committed_at=commit.committed_at,
            contributor_ids=contributors(commit.sha),
            status=FlowVersionStatus.DRAFT,
            environment=FlowEnvironment.NONE,
            created_at=now,
        )
        session.add(row)
        added.append(row)
        with contextlib.suppress(RepositoryError):
            linted.extend(
                await asyncio.to_thread(
                    flow_lint.read_inputs,
                    repository,
                    settings.folder,
                    flow_id,
                    commit.sha,
                    notebook,
                )
            )
    await session.flush()
    await lint_store.record_sync(session, linted, display_rules(), now)
    return added, skipped


async def sync(
    session: AsyncSession,
    principal: Principal,
    repository: FlowRepository,
    settings: FlowApiSettings,
    now: datetime,
) -> FlowSyncResult:
    authorize(principal, Action.FLOW_SYNC, flow_resource())
    locked = await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": SYNC_LOCK})
    if not locked:
        raise _conflict("A sync is running", "sync_running")
    try:
        head = await asyncio.to_thread(repository.head)
        flow_ids = await asyncio.to_thread(repository.flow_ids, head)
    except RepositoryError:
        raise ApiError(503, ErrorCode.INTERNAL, "The flow repository is not available") from None
    await ensure_caller(session, principal)
    registered: list[db.FlowVersion] = []
    skipped = 0
    for flow_id in flow_ids:
        try:
            added, missed = await _sync_flow(session, repository, flow_id, head, settings, now)
        except RepositoryError:
            raise ApiError(
                503, ErrorCode.INTERNAL, "The flow repository is not available"
            ) from None
        registered.extend(added)
        skipped += missed
    for row in registered:
        await defer(
            session,
            TEST_TASK,
            f"flow-test:{row.flow_id}:{row.version}",
            {"flow_id": row.flow_id, "version": row.version},
        )
    refs = [
        FlowVersionRef(flow_id=r.flow_id, version=r.version, commit_sha=r.commit_sha)
        for r in registered
    ]
    emit(
        session,
        event_type="flow.versions_synced",
        aggregate_type="flow_repository",
        aggregate_id=settings.folder,
        actor_id=principal.user_id,
        payload={
            "headCommitSha": head,
            "branch": repository.branch,
            "registered": [r.model_dump(mode="json", by_alias=True) for r in refs],
            "skippedCommits": skipped,
        },
    )
    await session.flush()
    return FlowSyncResult(synced_at=now, head_commit_sha=head, registered=refs)


async def _admins(session: AsyncSession, logins: set[str]) -> set[str]:
    """The platform admins among ``logins``, by standing roles (LV-040 RR-3): a role the IdP
    has not confirmed for 30 days no longer counts, so a former admin's commits are never
    treated as an admin's."""
    if not logins:
        return set()
    rows = await session.execute(
        select(db.User.id, db.User.roles, db.User.roles_synced_at, db.User.active).where(
            db.User.id.in_(logins)
        )
    )
    now = datetime.now(UTC)
    return {
        i
        for i, roles, synced_at, active in rows
        if active and Role.PLATFORM_ADMIN.value in standing_roles(roles, synced_at, now)
    }


async def _clean_test_run(session: AsyncSession, row: db.FlowVersion) -> bool:
    """The version's last TEST pipeline run succeeded without rejections (review M3)."""
    last = await session.scalar(
        select(db.FlowRun)
        .where(
            db.FlowRun.flow_id == row.flow_id,
            db.FlowRun.version == row.version,
            db.FlowRun.environment == RunEnvironment.TEST,
        )
        .order_by(db.FlowRun.started_at.desc(), db.FlowRun.id.desc())
        .limit(1)
    )
    return last is not None and last.status is FlowRunStatus.SUCCEEDED and last.rejected_count == 0


async def _facts(session: AsyncSession, row: db.FlowVersion) -> FlowVersionFacts:
    author = await session.get(db.User, row.author_id)
    roles = (
        set(standing_roles(author.roles, author.roles_synced_at, datetime.now(UTC)))
        if author is not None and author.active
        else set()
    )
    contributors = set(row.contributor_ids) | {row.author_id}
    admins = await _admins(session, contributors - {UNKNOWN_CONTRIBUTOR})
    return FlowVersionFacts(
        author_id=row.author_id,
        author_is_platform_admin=Role.PLATFORM_ADMIN.value in roles,
        status=row.status,
        commit_sha=row.commit_sha,
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        test_passed=row.test_passed,
        tests_run=row.tests_run or 0,
        tests_failed=row.tests_failed or 0,
        coverage_percent=None if row.coverage_percent is None else float(row.coverage_percent),
        contributor_ids=frozenset(contributors),
        contributors_are_admins=contributors <= admins,
        deployed_by=row.deployed_by,
        clean_test_run=await _clean_test_run(session, row),
    )


def _version_resource(row: db.FlowVersion, facts: FlowVersionFacts) -> Resource:
    return Resource(
        kind=ResourceKind.FLOW_VERSION, id=f"{row.flow_id}:{row.version}", flow_version=facts
    )


def _event_payload(row: db.FlowVersion, **extra: JsonValue) -> dict[str, JsonValue]:
    return {
        "flowId": row.flow_id,
        "version": row.version,
        "commitSha": row.commit_sha,
        "notebookSha256": row.notebook_sha256,
        "testSha256": row.test_sha256,
        "author": row.author_id,
        **extra,
    }


async def deploy(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    body: FlowDeploy,
    repository: FlowRepository,
    now: datetime,
) -> FlowVersion:
    flow = await _flow(session, flow_id, lock=True)
    row = await _version(session, flow_id, number, lock=True)
    decision = can(
        principal, Action.FLOW_DEPLOY, _version_resource(row, await _facts(session, row))
    )
    if not decision:
        raise _decide(decision.reason)
    moved_to_notebooks(flow)
    if body.commit_sha != row.commit_sha:
        raise _conflict("The version has another commit", "stale_commit")
    await _verified(repository, row)
    await ensure_caller(session, principal)
    previous = await session.scalar(
        select(db.FlowVersion)
        .where(
            db.FlowVersion.flow_id == flow_id, db.FlowVersion.status == FlowVersionStatus.IN_TEST
        )
        .with_for_update()
    )
    if previous is not None:
        previous.status, previous.environment = FlowVersionStatus.TESTED, FlowEnvironment.NONE
        previous.deployed_by, previous.deployed_at = None, None
        await session.flush()
    row.status, row.environment = FlowVersionStatus.IN_TEST, FlowEnvironment.TEST
    row.deployed_by, row.deployed_at = principal.user_id, now
    row.promoted_by, row.promoted_at = None, None
    await session.flush()
    emit(
        session,
        event_type="flow.deployed_to_test",
        aggregate_type="flow_version",
        aggregate_id=f"{flow_id}:{number}",
        actor_id=principal.user_id,
        payload=_event_payload(
            row,
            note=body.note,
            replacedVersion=previous.version if previous is not None else None,
        ),
    )
    await defer(
        session,
        PIPELINE_TASK,
        f"flow-pipeline:{flow_id}:{number}",
        {"flow_id": flow_id, "version": number},
    )
    await session.flush()
    return version_of(row)


async def promote(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    body: FlowPromote,
    repository: FlowRepository,
    now: datetime,
    settings: FlowApiSettings | None = None,
) -> FlowVersion:
    """Promote the version to PROD. After the four-eyes decision comes the whole gate (LIVE
    L8): also the scenarios and the reviewed shadow runs."""
    config = settings if settings is not None else FlowApiSettings()
    flow = await _flow(session, flow_id, lock=True)
    row = await _version(session, flow_id, number, lock=True)
    context = Context(
        confirmed_commit_sha=body.commit_sha,
        confirmed_notebook_sha256=body.notebook_sha256,
        confirmed_test_sha256=body.test_sha256,
    )
    facts = replace(
        await _facts(session, row),
        lint=await flow_lint.facts_of(session, repository, config.folder, row),
    )
    decision = can(principal, Action.FLOW_PROMOTE, _version_resource(row, facts), context)
    if not decision:
        raise _decide(decision.reason)
    moved_to_notebooks(flow)
    await _verified(repository, row)
    _ensure_canary(flow_id, config)
    await _ensure_sole_flow(session, flow, promoting=True)
    content = await content_tests.content_test_facts(
        session, row, repository, config.folder, config.shadow_batches
    )
    reviewed = frozenset(body.reviewed_shadow_run_ids)
    reviewed_ids: list[JsonValue] = [i for i in sorted(reviewed)]
    gate = content_tests.gate_of(
        principal,
        row,
        replace(facts, content_tests=content),
        replace(context, reviewed_shadow_run_ids=reviewed),
        outcomes=await content_tests.decision_outcomes(session, row, repository, config.folder),
    )
    if not gate.allowed:
        raise content_tests.refusal(gate, row, now)
    diff = await content_tests.scenario_diff(session, row, repository, config.folder)
    if diff is not None and diff["removed"]:
        removed: list[JsonValue] = list(diff["removed"])
        raise _conflict(
            "Promotion refused: scenarios of the PROD version removed"
            f" ({', '.join(diff['removed'][:10])})",
            "scenario_removed",
            removedScenarioIds=removed,
        )
    scenario_diff: dict[str, JsonValue] | None = None
    if diff is not None:
        scenario_diff = {k: list(v) for k, v in diff.items()}
    await ensure_caller(session, principal)
    previous = await session.scalar(
        select(db.FlowVersion)
        .where(
            db.FlowVersion.flow_id == flow_id,
            db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)),
        )
        .with_for_update()
    )
    if previous is not None:
        previous.status, previous.environment = FlowVersionStatus.RETIRED, FlowEnvironment.NONE
        await session.flush()
    row.status, row.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
    row.promoted_by, row.promoted_at = principal.user_id, now
    await session.flush()
    emit(
        session,
        event_type="flow.promoted_to_prod",
        aggregate_type="flow_version",
        aggregate_id=f"{flow_id}:{number}",
        actor_id=principal.user_id,
        payload=_event_payload(
            row,
            note=body.note,
            retiredVersion=previous.version if previous is not None else None,
            reviewedShadowRunIds=reviewed_ids,
            scenarioDiff=scenario_diff,
        ),
    )
    await session.flush()
    return version_of(row)


async def toggle(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    body: FlowToggle,
    *,
    enabled: bool,
    now: datetime,
    settings: FlowApiSettings | None = None,
) -> Flow:
    config = settings if settings is not None else FlowApiSettings()
    authorize(principal, Action.FLOW_TOGGLE, flow_resource(flow_id))
    flow = await _flow(session, flow_id, lock=True)
    if flow.enabled == enabled:
        state = "enabled" if enabled else "disabled"
        raise _conflict(f"The flow is {state} already", f"already_{state}")
    versions = (await _versions(session, [flow_id]))[flow_id]
    in_prod = next((v for v in versions if v.status in IN_PROD_STATUSES), None)
    if enabled and in_prod is None:
        raise _conflict("The flow has no version in PROD", "no_prod_version")
    if enabled:
        _ensure_canary(flow_id, config)
        await _ensure_sole_flow(session, flow, enabling=True)
    await ensure_caller(session, principal)
    flow.enabled, flow.updated_at = enabled, now
    await session.flush()
    emit(
        session,
        event_type="flow.enabled" if enabled else "flow.disabled",
        aggregate_type="flow",
        aggregate_id=flow_id,
        actor_id=principal.user_id,
        payload={
            "flowId": flow_id,
            "prodVersion": in_prod.version if in_prod is not None else None,
            "reason": body.reason,
        },
    )
    await session.flush()
    return flow_of(flow, versions)


def _test_run_resource(row: db.FlowVersion) -> Resource:
    return Resource(kind=ResourceKind.FLOW_VERSION, id=f"{row.flow_id}:{row.version}")


async def list_scenarios(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    repository: FlowRepository,
    settings: FlowApiSettings,
) -> list[FlowScenario]:
    require_reader(principal)
    row = await _version(session, flow_id, number)
    loaded = await content_tests.scenarios_at(
        repository, row.commit_sha, settings.folder, flow_id=flow_id
    )
    return [item.scenario for item in loaded]


async def start_scenario_runs(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    body: ScenarioRunCreate,
    repository: FlowRepository,
    settings: FlowApiSettings,
    now: datetime,
) -> list[ScenarioRun]:
    await _flow(session, flow_id, lock=True)
    row = await _version(session, flow_id, number, lock=True)
    authorize(principal, Action.FLOW_TEST_RUN, _test_run_resource(row))
    if body.commit_sha != row.commit_sha:
        raise _conflict("The version has another commit", "stale_commit")
    if row.status is FlowVersionStatus.RETIRED:
        raise _conflict("A retired version is not tested again", "retired")
    await content_tests.ensure_none_running(session, flow_id=flow_id, version=number)
    loaded = await content_tests.scenarios_at(
        repository, row.commit_sha, settings.folder, flow_id=flow_id
    )
    chosen = content_tests.selected(loaded, body)
    await ensure_caller(session, principal)
    return await content_tests.start_runs(
        session,
        principal,
        chosen,
        commit_sha=row.commit_sha,
        now=now,
        flow_id=flow_id,
        version=number,
    )


async def list_scenario_runs(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    query: ScenarioRunQuery,
) -> Page[ScenarioRun]:
    require_reader(principal)
    await _version(session, flow_id, number)
    return await content_tests.scenario_run_page(session, query, flow_id=flow_id, version=number)


async def start_shadow_run(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    body: ShadowRunCreate,
    now: datetime,
) -> ShadowRun:
    """Start a shadow run of the version on PROD batches. Unreviewed code on PROD batches
    needs a second platform admin, like the promotion (LR-2): not the author, a contributor
    since PROD, or the deployer."""
    flow = await _flow(session, flow_id, lock=True)
    row = await _version(session, flow_id, number, lock=True)
    authorize(principal, Action.FLOW_TEST_RUN, _test_run_resource(row))
    refused = promotion_four_eyes(principal, await _facts(session, row))
    if refused is not None:
        raise _decide(refused)
    await ensure_caller(session, principal)
    return await content_tests.start_shadow(session, principal, flow, row, body, now)


async def list_shadow_runs(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    query: ShadowRunQuery,
) -> Page[ShadowRun]:
    require_reader(principal)
    await _version(session, flow_id, number)
    return await content_tests.shadow_run_page(session, flow_id, number, query)


async def promotion_gate(
    session: AsyncSession,
    principal: Principal,
    flow_id: str,
    number: int,
    repository: FlowRepository,
    settings: FlowApiSettings,
    now: datetime,
) -> PromotionGate:
    """The checklist for the caller, before they confirm anything: the version's own
    hashes count as confirmed and every completed shadow run as reviewed."""
    require_reader(principal)
    row = await _version(session, flow_id, number)
    content = await content_tests.content_test_facts(
        session, row, repository, settings.folder, settings.shadow_batches
    )
    facts = replace(
        await _facts(session, row),
        content_tests=content,
        lint=await flow_lint.facts_of(session, repository, settings.folder, row),
    )
    context = Context(
        confirmed_commit_sha=row.commit_sha,
        confirmed_notebook_sha256=row.notebook_sha256,
        confirmed_test_sha256=row.test_sha256,
        reviewed_shadow_run_ids=None,
    )
    outcomes = await content_tests.decision_outcomes(session, row, repository, settings.folder)
    gate = content_tests.gate_of(principal, row, facts, context, outcomes=outcomes)
    return content_tests.gate_contract(gate, row, now)


async def flow_row(session: AsyncSession, flow_id: str, *, lock: bool = False) -> db.Flow:
    """The flow, or 404 (``content_lint``, AN-071)."""
    return await _flow(session, flow_id, lock=lock)


async def version_row(
    session: AsyncSession, flow_id: str, number: int, *, lock: bool = False
) -> db.FlowVersion:
    """The flow version, or 404 (``content_lint``, AN-071)."""
    return await _version(session, flow_id, number, lock=lock)


async def gate_facts(session: AsyncSession, row: db.FlowVersion) -> FlowVersionFacts:
    """The version's people and tests as the gate reads them (``content_lint``, AN-071)."""
    return await _facts(session, row)
