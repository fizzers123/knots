"""Flow versions, test reports and runs in the database (tables of migration 0011).

The database enforces the rules a second time: a version is tested, in TEST or in PROD
only with a passing test at 100 % coverage, never promoted by its author, one version
per flow in TEST and in PROD; ``app_rw`` cannot delete versions or runs and may update
only their mutable columns.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.flows import (
    IN_PROD_STATUSES,
    DecisionPoint,
    FlowRunStatus,
    FlowStage,
    FlowTestReport,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import legacy_notebook_path, notebook_path, notebook_test_path
from vibesoar_db import models as db

TESTED_EVENT = "flow.version_tested"
AGGREGATE = "flow_version"


@dataclass(frozen=True)
class VersionRef:
    """What a run needs to know about a version: which commit, which hashes."""

    flow_id: str
    version: int
    commit_sha: str
    notebook_sha256: str
    test_sha256: str
    stage: FlowStage
    source_id: str | None
    status: FlowVersionStatus
    decision_point: DecisionPoint | None = None
    """Decision flows only: the decision it makes (SIMPLE S2)."""
    notebook_path: str | None = None
    """A notebook version of a flow kind (ND13): its notebook in the capability folder,
    ``capabilities/<capability>/<folder>/<stem>.ipynb`` (FT-012). ``None`` for a flow's
    version of ``flows/<id>/`` (a moved flow's history too), read as ``flow.ipynb`` of its
    id."""
    legacy_notebook_path: str | None = None
    """With ``notebook_path``: the flat path of before FT-012's move, where a version
    committed before the move holds its notebook (read when the first is not there)."""
    test_path: str | None = None
    """With ``notebook_path``: its ``tests/test_<stem>.py``."""


def version_ref(flow: db.Flow, version: db.FlowVersion) -> VersionRef:
    """The run's view of ``version``. A notebook version (a ``flows`` row with a capability
    and stem, a version with a manifest hash, NB-015) names its files in the capability
    folder; the versions of ``flows/<id>/`` (no manifest hash) keep being read there."""
    notebook = legacy = test = None
    if (
        flow.capability_id is not None
        and flow.notebook_stem is not None
        and version.manifest_sha256 is not None
    ):
        notebook = notebook_path(flow.capability_id, flow.notebook_stem)
        legacy = legacy_notebook_path(flow.capability_id, flow.notebook_stem)
        test = notebook_test_path(flow.capability_id, flow.notebook_stem)
    return VersionRef(
        flow_id=flow.id,
        version=version.version,
        commit_sha=version.commit_sha,
        notebook_sha256=version.notebook_sha256,
        test_sha256=version.test_sha256,
        stage=flow.stage,
        source_id=flow.source_id,
        status=version.status,
        decision_point=flow.decision_point,
        notebook_path=notebook,
        legacy_notebook_path=legacy,
        test_path=test,
    )


async def prod_versions(session: AsyncSession) -> list[VersionRef]:
    """The promoted version of every enabled flow: all PROD ever runs. A ``degraded``
    version (a canary failed after its promotion, LIVE L10) keeps running until it is
    rolled back, so there is never a gap (``IN_PROD_STATUSES``)."""
    rows = await session.execute(
        select(db.Flow, db.FlowVersion)
        .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
        .where(
            db.Flow.enabled.is_(True),
            db.FlowVersion.status.in_(sorted(IN_PROD_STATUSES)),
        )
        .order_by(db.Flow.id)
    )
    return [version_ref(flow, version) for flow, version in rows]


async def test_versions(session: AsyncSession) -> list[VersionRef]:
    """The version each flow has in TEST (enabled or not), notebooks left out.

    A notebook's TEST run is ``vibesoar.notebooks.run_test_pipeline``.
    """
    rows = await session.execute(
        select(db.Flow, db.FlowVersion)
        .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
        .where(
            db.FlowVersion.status == FlowVersionStatus.IN_TEST,
            db.Flow.notebook_stem.is_(None),
        )
        .order_by(db.Flow.id)
    )
    return [version_ref(flow, version) for flow, version in rows]


async def version(session: AsyncSession, flow_id: str, number: int) -> VersionRef | None:
    row = (
        await session.execute(
            select(db.Flow, db.FlowVersion)
            .join(db.FlowVersion, db.FlowVersion.flow_id == db.Flow.id)
            .where(db.Flow.id == flow_id, db.FlowVersion.version == number)
        )
    ).first()
    return None if row is None else version_ref(row[0], row[1])


async def untested_versions(session: AsyncSession, limit: int = 50) -> list[tuple[str, int]]:
    rows = await session.execute(
        select(db.FlowVersion.flow_id, db.FlowVersion.version)
        .join(db.Flow, db.Flow.id == db.FlowVersion.flow_id)
        .where(db.FlowVersion.test_ran_at.is_(None), db.Flow.notebook_stem.is_(None))
        .order_by(db.FlowVersion.created_at)
        .limit(limit)
    )
    return [(f, v) for f, v in rows]


async def store_report(
    session: AsyncSession, flow_id: str, number: int, report: FlowTestReport
) -> FlowVersionStatus | None:
    """Store the report of a draft version and mark it ``tested`` when it is sufficient.
    Versions past ``draft`` keep the report that let them through."""
    row = await session.scalar(
        select(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == number)
        .with_for_update()
    )
    if row is None or row.status is not FlowVersionStatus.DRAFT:
        return None
    row.test_passed = report.passed
    row.tests_run = report.tests_run
    row.tests_failed = report.tests_failed
    row.coverage_percent = Decimal(str(round(report.coverage_percent, 2)))
    row.uncovered_lines = list(report.uncovered_lines)
    row.test_summary = report.summary
    row.test_ran_at = report.ran_at
    if report.sufficient:
        row.status = FlowVersionStatus.TESTED
    payload: dict[str, JsonValue] = {
        "flowId": flow_id,
        "version": number,
        "commitSha": row.commit_sha,
        "notebookSha256": row.notebook_sha256,
        "testSha256": row.test_sha256,
        "passed": report.passed,
        "testsRun": report.tests_run,
        "coveragePercent": report.coverage_percent,
        "status": row.status.value,
    }
    session.add(
        db.OutboxEvent(
            event_type=TESTED_EVENT,
            aggregate_type=AGGREGATE,
            aggregate_id=f"{flow_id}:{number}",
            actor_id=None,
            payload=payload,
        )
    )
    await session.flush()
    return row.status


@dataclass(frozen=True)
class RunRecord:
    flow_id: str
    version: int
    environment: RunEnvironment
    started_at: datetime
    ended_at: datetime
    status: FlowRunStatus
    input_count: int
    output_count: int
    rejected_count: int
    error_summary: str | None


async def record_origins(
    session: AsyncSession, signal_ids: list[uuid.UUID], ref: VersionRef, run_id: uuid.UUID
) -> None:
    """Which flow version produced these signals (review M4); a re-read changes nothing."""
    if not signal_ids:
        return
    await session.execute(
        insert(db.SignalFlowOrigin)
        .values(
            [
                {"signal_id": s, "flow_id": ref.flow_id, "version": ref.version, "run_id": run_id}
                for s in signal_ids
            ]
        )
        .on_conflict_do_nothing()
    )


async def insert_run(session: AsyncSession, run: RunRecord) -> uuid.UUID:
    row = db.FlowRun(
        id=uuid.uuid4(),
        flow_id=run.flow_id,
        version=run.version,
        environment=run.environment,
        started_at=run.started_at,
        ended_at=run.ended_at,
        status=run.status,
        input_count=run.input_count,
        output_count=run.output_count,
        rejected_count=run.rejected_count,
        error_summary=run.error_summary,
    )
    session.add(row)
    await session.flush()
    return row.id
