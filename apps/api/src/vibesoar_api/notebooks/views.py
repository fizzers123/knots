"""Contract views of notebooks and their versions, from the rows they are kept in.

Ids, hashes, counts, people and times only: a version's documents are read from git by
the detail route, never kept here. Two kinds of rows are not shown as versions, because
``NotebookVersion`` cannot hold them truthfully (see the README's contract change):

- a flow version of a moved flow's history (``flows/<id>/``) while it is in TEST or PROD:
  it was deployed before BD-001 asked for a justification; once retired it shows, with its
  ``movedFromPath``;
- a flow-kind version in TEST or PROD whose deploy event cannot be read (no justification).

The shipped baseline of a request notebook has no commit: it shows git's null object id.

``assistedBy`` (ADR 0022 E5, NB-075) is read from git: the ``Assisted-by:`` trailers of the
version's commit, in one ``git log --no-walk`` for every version of the notebook. A commit
the repository does not hold (or a repository that is not local git) shows none.
"""

import asyncio
from collections.abc import Iterable, Mapping, Sequence
from typing import Final

from knots.repository import COMMIT, ContentRepository, LocalGitRepository, RepositoryError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.notebooks import events
from vibesoar_api.notebooks.storage import (
    FlowNotebook,
    Found,
    RequestNotebook,
    legacy_last_number,
    notebook_source,
)
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.connector_content import (
    CONNECTOR_IN_PROD_STATUSES,
    ConnectorRunStatus,
    ConnectorTestEnvironment,
    ConnectorVersionStatus,
)
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowTestReport,
    FlowVersionStatus,
)
from vibesoar_contracts.notebooks import (
    MAX_ASSISTANTS,
    AssistantId,
    Notebook,
    NotebookKind,
    NotebookVersion,
    NotebookVersionOrigin,
    NotebookVersionStatus,
    notebook_path,
)
from vibesoar_db import models as db

NO_COMMIT: Final = "0" * 40
"""Git's null object id: the shipped baseline was activated from the release, not a commit."""
ASSISTED_TRAILER: Final = "Assisted-by"
"""The trailer a draft's submit writes when the person says Claude helped (ADR 0022 E5)."""
ASSISTANT_NAMES: Final[Mapping[AssistantId, str]] = {AssistantId.CLAUDE: "Claude"}
"""Each assistant's name as the trailer's value."""

FLOW_STATUS: Final[dict[FlowVersionStatus, NotebookVersionStatus]] = {
    FlowVersionStatus.DRAFT: NotebookVersionStatus.DRAFT,
    FlowVersionStatus.TESTED: NotebookVersionStatus.VALIDATED,
    FlowVersionStatus.IN_TEST: NotebookVersionStatus.IN_TEST,
    FlowVersionStatus.IN_PROD: NotebookVersionStatus.IN_PROD,
    FlowVersionStatus.DEGRADED: NotebookVersionStatus.DEGRADED,
    FlowVersionStatus.RETIRED: NotebookVersionStatus.RETIRED,
}
AS_FLOW_STATUS: Final[dict[ConnectorVersionStatus, FlowVersionStatus]] = {
    ConnectorVersionStatus.DRAFT: FlowVersionStatus.DRAFT,
    ConnectorVersionStatus.INVALID: FlowVersionStatus.DRAFT,
    ConnectorVersionStatus.VALIDATED: FlowVersionStatus.TESTED,
    ConnectorVersionStatus.IN_TEST: FlowVersionStatus.IN_TEST,
    ConnectorVersionStatus.IN_PROD: FlowVersionStatus.IN_PROD,
    ConnectorVersionStatus.DEGRADED: FlowVersionStatus.DEGRADED,
    ConnectorVersionStatus.RETIRED: FlowVersionStatus.RETIRED,
}
"""A request notebook's version as the flow gate reads it (``validated`` is ``tested``)."""
LIVE: Final = frozenset(
    {NotebookVersionStatus.IN_TEST, NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED}
)
ENVIRONMENTS: Final[dict[NotebookVersionStatus, FlowEnvironment]] = {
    NotebookVersionStatus.IN_TEST: FlowEnvironment.TEST,
    NotebookVersionStatus.IN_PROD: FlowEnvironment.PROD,
    NotebookVersionStatus.DEGRADED: FlowEnvironment.PROD,
}


_FIELD: Final = "\x1f"
_RECORD: Final = "\x1e"


class _TrailerReader(LocalGitRepository):
    """``git log --no-walk`` of the given commits, their ``Assisted-by`` values only."""

    def assisted(self, commits: Sequence[str]) -> dict[str, list[AssistantId]]:
        if not commits:
            return {}
        done = self._run(
            "log",
            "--no-walk=unsorted",
            "--ignore-missing",
            f"--format=%H%x1f%(trailers:key={ASSISTED_TRAILER},valueonly,unfold,separator=%x1f)"
            "%x1e",
            *commits,
            "--",
        )
        if done.returncode != 0:
            return {}
        names = {name.lower(): assistant for assistant, name in ASSISTANT_NAMES.items()}
        found: dict[str, list[AssistantId]] = {}
        for record in done.stdout.decode(errors="replace").split(_RECORD):
            sha, *values = record.strip().split(_FIELD)
            if not COMMIT.match(sha):
                continue
            seen: list[AssistantId] = []
            for value in values:
                assistant = names.get(value.strip().lower())
                if assistant is not None and assistant not in seen:
                    seen.append(assistant)
            found[sha] = seen[:MAX_ASSISTANTS]
        return found


def assisted_by(
    repository: ContentRepository | None, commits: Iterable[str]
) -> dict[str, list[AssistantId]]:
    """The assistants named by each commit's ``Assisted-by:`` trailers (ADR 0022 E5).
    Commits git does not hold, the null id and a repository that is not local git name
    none; a git failure names none (never an error on a read route)."""
    wanted = sorted({c for c in commits if COMMIT.match(c) and c != NO_COMMIT})
    if not isinstance(repository, LocalGitRepository) or not wanted:
        return {}
    reader = _TrailerReader(repository.root, branch=repository.branch)
    try:
        return reader.assisted(wanted)
    except RepositoryError:
        return {}


def flow_report(row: db.FlowVersion) -> FlowTestReport | None:
    if row.test_ran_at is None or row.test_passed is None or row.tests_run is None:
        return None
    return FlowTestReport(
        passed=row.test_passed,
        tests_run=row.tests_run,
        tests_failed=row.tests_failed or 0,
        coverage_percent=float(row.coverage_percent or 0),
        uncovered_lines=list(row.uncovered_lines)[:500],
        summary=row.test_summary[:5000],
        ran_at=row.test_ran_at,
    )


def is_history(row: db.FlowVersion) -> bool:
    """A version of the flow before it moved: registered from ``flows/<id>/``."""
    return row.manifest_sha256 is None


def flow_version_view(
    found: FlowNotebook,
    row: db.FlowVersion,
    justifications: Mapping[int, str],
    assisted: Mapping[str, list[AssistantId]] | None = None,
) -> NotebookVersion | None:
    status = FLOW_STATUS[row.status]
    justification = justifications.get(row.version)
    history = is_history(row)
    if status in LIVE and (history or justification is None):
        return None
    moved = found.flow.moved_from_path
    return NotebookVersion(
        notebook_id=found.notebook_id,
        version=row.version,
        origin=NotebookVersionOrigin.COMMIT,
        commit_sha=row.commit_sha,
        path=notebook_path(found.capability, found.stem),
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        requests_sha256=row.requests_sha256,
        manifest_sha256=row.manifest_sha256,
        test_report=flow_report(row),
        author=row.author_id,
        committed_at=row.committed_at,
        status=status,
        environment=row.environment,
        justification=justification,
        deployed_by=row.deployed_by,
        deployed_at=row.deployed_at,
        promoted_by=row.promoted_by,
        promoted_at=row.promoted_at,
        degraded_at=row.degraded_at,
        restored_by=row.restored_by,
        restored_at=row.restored_at,
        owner_approval_required=False,
        moved_from_path=f"{moved}flow.ipynb" if history and moved else None,
        legacy_flow_id=found.flow.id if moved else None,
        assisted_by=list((assisted or {}).get(row.commit_sha, [])),
    )


def flow_target(found: FlowNotebook) -> db.FlowVersion | None:
    """The version a rollback returns to: the immediately previous PROD version (the retired
    notebook version that ran in PROD most recently), and only if it never failed a canary;
    never the moved flow's history (its file is ``flows/<id>/``, not the notebook).

    A degraded previous version is no target: the rollback never skips it to an older
    version, which the promotion of the skipped one may have blocked
    (``restorePrevious: blocked``, read only on the current PROD version's promotion), the
    request kinds' rule (NB-080)."""
    candidates = [
        v
        for v in found.versions
        if v.status is FlowVersionStatus.RETIRED and v.promoted_by is not None and not is_history(v)
    ]
    dated = [(at, v.version, v) for v in candidates if (at := v.restored_at or v.promoted_at)]
    if not dated:
        return None
    previous = max(dated, key=lambda item: (item[0], item[1]))[2]
    return previous if previous.degraded_at is None else None


async def test_runs(
    session: AsyncSession, version_ids: Sequence[object]
) -> dict[object, list[db.ConnectorTestRun]]:
    """The finished test runs of the versions (not a process's load run), newest first."""
    if not version_ids:
        return {}
    rows = await session.scalars(
        select(db.ConnectorTestRun)
        .where(
            db.ConnectorTestRun.version_id.in_(list(version_ids)),
            db.ConnectorTestRun.environment != ConnectorTestEnvironment.PROD,
            db.ConnectorTestRun.status != ConnectorRunStatus.RUNNING,
        )
        .order_by(db.ConnectorTestRun.started_at.desc(), db.ConnectorTestRun.id.desc())
    )
    found: dict[object, list[db.ConnectorTestRun]] = {}
    for run in rows:
        found.setdefault(run.version_id, []).append(run)
    return found


def run_report(run: db.ConnectorTestRun) -> FlowTestReport | None:
    """A finished test run of a request notebook as its test report: the notebook's test
    (replays and the code at 100 % line coverage, NB-016)."""
    if run.finished_at is None or run.tests_total <= 0:
        return None
    passed = (
        run.status is ConnectorRunStatus.PASSED
        and run.tests_failed == 0
        and run.guardrail_failures == 0
    )
    return FlowTestReport(
        passed=passed,
        tests_run=run.tests_total,
        tests_failed=min(run.tests_failed, run.tests_total),
        coverage_percent=float(run.script_coverage_percent or 0),
        ran_at=run.finished_at,
    )


def latest_report(runs: Sequence[db.ConnectorTestRun]) -> FlowTestReport | None:
    """The newest finished run with tests: what the gate reads (strict)."""
    for run in runs:
        report = run_report(run)
        if report is not None:
            return report
    return None


def shown_report(runs: Sequence[db.ConnectorTestRun], live: bool) -> FlowTestReport | None:
    """What the page shows: the newest report, or for a version in TEST or PROD the newest
    sufficient one it was deployed with (the gate still reads the newest)."""
    newest = latest_report(runs)
    if not live or (newest is not None and newest.sufficient):
        return newest
    for run in runs:
        report = run_report(run)
        if report is not None and report.sufficient:
            return report
    return newest


def compiled_of(row: db.ConnectorVersion) -> CompiledDefinition | None:
    return connector_store.compiled_or_none(row) or connector_store.compiled_unchecked(row)


def request_version_view(
    found: RequestNotebook,
    row: db.ConnectorVersion,
    runs: Sequence[db.ConnectorTestRun],
    *,
    legacy_connector_id: str | None,
    hashes: Mapping[str, str | None] | None = None,
    assisted: Mapping[str, list[AssistantId]] | None = None,
) -> NotebookVersion | None:
    status = NotebookVersionStatus(row.status.value)
    origin = NotebookVersionOrigin(row.origin.value)
    report = shown_report(runs, status in LIVE)
    baseline = origin is NotebookVersionOrigin.BASELINE
    if (
        status in LIVE
        and not baseline
        and (report is None or not report.sufficient or row.justification is None)
    ):
        return None
    extra = dict(hashes or {})
    return NotebookVersion(
        notebook_id=found.notebook_id,
        version=row.version,
        origin=origin,
        commit_sha=row.commit_sha or NO_COMMIT,
        path=notebook_path(found.capability, found.stem),
        notebook_sha256=row.content_sha256,
        test_sha256=extra.get("test"),
        requests_sha256=extra.get("requests"),
        manifest_sha256=extra.get("manifest"),
        code_sha256=extra.get("code"),
        test_report=report,
        author=row.author_id,
        committed_at=row.committed_at,
        status=status,
        environment=ENVIRONMENTS.get(status, FlowEnvironment.NONE),
        justification=row.justification,
        deployed_by=row.deployed_by,
        deployed_at=row.deployed_at,
        promoted_by=row.promoted_by,
        promoted_at=row.promoted_at,
        degraded_at=row.degraded_at,
        restored_by=row.restored_by,
        restored_at=row.restored_at,
        owner_approval_required=bool(row.owner_approval_required) or found.kind is NotebookKind.ACT,
        legacy_connector_id=legacy_connector_id,
        assisted_by=list((assisted or {}).get(row.commit_sha or NO_COMMIT, [])),
    )


def request_source(found: RequestNotebook) -> str | None:
    named = notebook_source(found.kind, found.stem)
    if named is not None:
        return named
    for row in reversed(found.versions):
        compiled = compiled_of(row)
        if compiled is not None:
            return compiled.id
    return None


def request_action(found: RequestNotebook) -> str | None:
    if found.kind is not NotebookKind.ACT:
        return None
    for row in reversed(found.versions):
        compiled = compiled_of(row)
        if compiled is not None and compiled.connector is not None and compiled.connector.actions:
            return sorted(compiled.connector.actions)[0]
    return None


async def legacy_connector(session: AsyncSession, found: RequestNotebook) -> str | None:
    """The source's connector definition this notebook continues (ND13), if it has one."""
    source = request_source(found)
    if source is None or found.kind is NotebookKind.ACT:
        return None
    return source if await legacy_last_number(session, source) > 0 else None


async def versions_of(
    session: AsyncSession, found: Found, repository: ContentRepository | None
) -> list[NotebookVersion]:
    """Every version as the routes show it; ``assistedBy`` from ``repository`` (``None``
    only where no version's assistants are shown, such as the kernel page)."""
    commits = [r.commit_sha or NO_COMMIT for r in found.versions]
    assisted = await asyncio.to_thread(assisted_by, repository, commits)
    if isinstance(found, FlowNotebook):
        justifications = await events.deploy_justifications(session, found.notebook_id)
        shown = [flow_version_view(found, row, justifications, assisted) for row in found.versions]
    else:
        runs = await test_runs(session, [r.id for r in found.versions])
        legacy = await legacy_connector(session, found)
        shown = [
            request_version_view(
                found, row, runs.get(row.id, []), legacy_connector_id=legacy, assisted=assisted
            )
            for row in found.versions
        ]
    return [v for v in shown if v is not None][-500:]


async def notebook_view(
    session: AsyncSession, found: Found, repository: ContentRepository | None
) -> Notebook:
    versions = await versions_of(session, found, repository)
    test = next((v.version for v in versions if v.status is NotebookVersionStatus.IN_TEST), None)
    prod = next(
        (
            v.version
            for v in versions
            if v.status in (NotebookVersionStatus.IN_PROD, NotebookVersionStatus.DEGRADED)
        ),
        None,
    )
    degraded = any(v.status is NotebookVersionStatus.DEGRADED for v in versions)
    if isinstance(found, FlowNotebook):
        target = flow_target(found) if degraded else None
        return Notebook(
            id=found.notebook_id,
            capability=found.capability,
            stem=found.stem,
            kind=found.kind,
            path=notebook_path(found.capability, found.stem),
            source_id=found.flow.source_id,
            decision_point=found.flow.decision_point,
            description=found.flow.description[:2000],
            enabled=found.flow.enabled and prod is not None,
            test_version=test,
            prod_version=prod,
            rollback_version=None if target is None else target.version,
            versions=versions,
            legacy_flow_id=found.flow.id if found.flow.moved_from_path else None,
        )
    source = request_source(found)
    rollback: int | None = None
    prod_row = found.prod
    if degraded and prod_row is not None:
        target_id = await connector_store.rollback_target_id(session, prod_row)
        rollback = next((r.version for r in found.versions if r.id == target_id), None)
    stopped = source is not None and await connector_store.open_stop(session, source) is not None
    return Notebook(
        id=found.notebook_id,
        capability=found.capability,
        stem=found.stem,
        kind=found.kind,
        path=notebook_path(found.capability, found.stem),
        source_id=source,
        action_id=request_action(found),
        enabled=prod is not None,
        test_version=test,
        prod_version=prod,
        rollback_version=rollback,
        stopped=stopped,
        versions=versions,
        legacy_connector_id=await legacy_connector(session, found),
    )


def connector_in_prod(row: db.ConnectorVersion) -> bool:
    return row.status in CONNECTOR_IN_PROD_STATUSES


__all__ = [
    "ASSISTANT_NAMES",
    "ASSISTED_TRAILER",
    "AS_FLOW_STATUS",
    "FLOW_STATUS",
    "NO_COMMIT",
    "assisted_by",
    "compiled_of",
    "connector_in_prod",
    "flow_report",
    "flow_target",
    "flow_version_view",
    "is_history",
    "latest_report",
    "legacy_connector",
    "notebook_view",
    "request_action",
    "request_source",
    "request_version_view",
    "run_report",
    "shown_report",
    "test_runs",
    "versions_of",
]
