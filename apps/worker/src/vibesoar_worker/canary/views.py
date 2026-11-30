"""Contract views of flow versions, for ``previous_prod_version`` (the contract's rule of
where a rollback returns to). The API has its own copy (``vibesoar_api.canary``): the
apps do not import each other."""

from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.flows import FlowTestReport, FlowVersion
from vibesoar_db import models as db


def report_of(row: db.FlowVersion) -> FlowTestReport | None:
    if row.test_ran_at is None or row.test_passed is None or row.tests_run is None:
        return None
    return FlowTestReport(
        passed=row.test_passed,
        tests_run=row.tests_run,
        tests_failed=row.tests_failed or 0,
        coverage_percent=float(row.coverage_percent or Decimal(0)),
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


async def flow_versions(session: AsyncSession, flow_id: str) -> list[FlowVersion]:
    rows = await session.scalars(
        select(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id)
        .order_by(db.FlowVersion.version)
        .execution_options(populate_existing=True)
    )
    return [version_of(r) for r in rows]
