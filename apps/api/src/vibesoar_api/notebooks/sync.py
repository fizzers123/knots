"""``syncNotebooks``: new commits of ``capabilities/`` become notebook versions.

Every commit that touches ``capabilities/`` (``ContentRepository.path_commits``), oldest
first, from the one after the newest commit a notebook version names: the folders are read
at the commit (``content.read_snapshot``: hashed file by file, NB-011's folder rules and
compiler, NB-010's lint), and a notebook whose notebook, test or compiled definition
changed since the previous commit and since its latest version becomes the next version.
What the sync refuses never becomes a version (``NotebookSyncResult.refused``, a path and
a reason code). On top of the content rules (``content``):

- **Authors** are commit authors ``<login>@<domain>`` mapped to KNOTS users, as for flows
  and connectors (``VIBESOAR_FLOWS_AUTHOR_DOMAINS``); other commits are skipped and
  counted. Commits by ``knots@…`` are a release's proposed version of a request notebook
  (``origin: upgrade``, listed as ``upgradeProposed``). The contributors of a version are
  the authors of every commit to its capability folder since its PROD version
  (``contributing_commits``, by ancestry); an author who maps to nobody is ``?`` for a
  flow kind (blocks promotion) and makes a request notebook's version ``invalid``
  (``unmapped_author``), as for flows and connectors.
- **A removed scenario** of the PROD version is refused (``scenario_removed``, ADR 0015).
- **Moved flows** (ND13): the first Silver or Enrich notebook of a source with a flow of
  ``flows/`` in its slot, or the first Decide notebook of a decision point with a decision
  flow, takes over that flow's row: its history continues, the next version is the
  notebook's. A second flow for a decision point or source slot is refused for the whole
  sync (409 ``decision_flow_exists``, ``source_flow_exists``, as the flow sync).
- **The content lint** (AN-071): every registered version's notebook, with its scenarios,
  is linted with the engine of AN-070 (``content_lint``) and its findings are stored per
  content hash; ruff's warnings (KL-20) are added where the pinned ruff exists. A blocking
  finding never stops the sync: it refuses the promotion (the gate's ``lint`` check).
- **Validation is queued to the worker** (NB-016): a flow kind's test
  (``vibesoar.notebooks.test_version``), a request notebook's test, replays and generated
  checks (a ``running`` row of ``connector_test_runs`` and ``vibesoar.notebooks.run_tests``),
  in the same transaction.

One event ``notebook.versions_synced`` (one audit record, no activity entry).
"""

import asyncio
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Final

from knots.repository import Commit, ContentRepository, RepositoryError, author_login
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities.legacy import LEGACY_FLOW_IDS
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content import validation
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.content_lint import store as lint_store
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.rules import display_rules
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_api.notebooks import events, facts, rules, views
from vibesoar_api.notebooks.content import NotebookAt, Snapshot, read_synced
from vibesoar_api.notebooks.storage import (
    SEPARATOR,
    conflict,
    connector_rows,
    flow_row,
    flow_versions,
    legacy_last_number,
    legacy_prod,
    storage_id,
)
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Capability, ErrorCode
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    IN_PROD_STATUSES,
    FlowEnvironment,
    FlowStage,
    FlowVersionStatus,
)
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_VERSIONS_SYNCED,
    CAPABILITIES_FOLDER,
    REQUEST_KINDS,
    NotebookKind,
    NotebookRefusal,
    NotebookSyncRefused,
    NotebookSyncResult,
    NotebookVersionRef,
)
from vibesoar_db import models as db
from vibesoar_db.queueing import defer_unless_queued
from vibesoar_policy.model import Action, ResourceKind
from vibesoar_policy.notebooks import owner_approval_required

SYNC_LOCK: Final = int.from_bytes(b"KNBS")
"""One notebook sync at a time."""
KNOTS_AUTHOR: Final = "knots"
QUEUE: Final = "notebooks"
TEST_TASK: Final = "vibesoar.notebooks.test_version"
"""A flow kind's test in the sandbox (NB-016): ``{"notebook_id", "version"}``, the keyword
arguments of the worker's task."""
RUN_TESTS_TASK: Final = "vibesoar.notebooks.run_tests"
"""A request notebook's test, replays and generated checks (NB-016): ``{"notebook_id",
"run_ids": [...]}`` of ``connector_test_runs``, one job per notebook."""
SCENARIO_TASK: Final = "vibesoar.notebooks.run_scenarios"
"""Scenarios in a TEST tenant or on synthetic batches (NB-016): ``{"notebook_id",
"run_ids": [...]}``; the worker takes the table from the notebook's kind."""
PIPELINE_TASK: Final = "vibesoar.notebooks.run_test_pipeline"
"""A flow kind's TEST pipeline on synthetic batches (NB-016): ``{"notebook_id",
"version"}``."""
EQUIVALENCE_TASK: Final = "vibesoar.notebooks.gold_equivalence"
"""A Gold equivalence run (NB-034): ``{"runId", "capability", "goldVersion", ...}``."""
UNKNOWN: Final = facts.UNKNOWN_CONTRIBUTOR
SLOT_REASONS: Final = frozenset({"decision_flow_exists", "source_flow_exists"})
SOURCE_SLOT: Final = frozenset({FlowStage.INGEST, FlowStage.NORMALISE})
FLOW_STAGES: Final[dict[NotebookKind, FlowStage]] = {
    NotebookKind.SILVER: FlowStage.NORMALISE,
    NotebookKind.ENRICH: FlowStage.ENRICH,
    NotebookKind.GOLD: FlowStage.CORRELATE,
}
"""The ``flows.stage`` of a new notebook (a Decide notebook takes its decision point's).
A Gold notebook is never enabled as a flow: it runs in its capability's kernel (ND11)."""


async def defer(session: AsyncSession, task: str, lock: str, args: Mapping[str, JsonValue]) -> None:
    """Queue one worker job in this transaction (ids only); one per lock: a job for a lock
    that already waits is not queued twice."""
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=task,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=lock,
        args=args,
    )


def queue_test_run(
    session: AsyncSession,
    row: db.ConnectorVersion,
    requested_by: str,
    now: datetime,
    environment: ConnectorTestEnvironment = ConnectorTestEnvironment.TEST,
) -> db.ConnectorTestRun:
    if row.compiled_sha256 is None:
        msg = "a test run needs a compiled value"
        raise RuntimeError(msg)
    run = db.ConnectorTestRun(
        id=uuid.uuid4(),
        version_id=row.id,
        environment=environment,
        status=ConnectorRunStatus.RUNNING,
        compiled_sha256=row.compiled_sha256,
        requested_by=requested_by,
        guardrail_failures=0,
        tests_total=0,
        tests_passed=0,
        tests_failed=0,
        failed_test_ids=[],
        started_at=now,
    )
    session.add(run)
    return run


async def known_commits(session: AsyncSession) -> set[str]:
    flows = await session.scalars(
        select(db.FlowVersion.commit_sha)
        .join(db.Flow, db.Flow.id == db.FlowVersion.flow_id)
        .where(db.Flow.notebook_stem.is_not(None), db.FlowVersion.manifest_sha256.is_not(None))
    )
    connectors = await session.scalars(
        select(db.ConnectorVersion.commit_sha).where(
            db.ConnectorVersion.connector_id.like(f"%{SEPARATOR}%"),
            db.ConnectorVersion.commit_sha.is_not(None),
        )
    )
    return {c for c in [*flows, *connectors] if c is not None}


async def _users(session: AsyncSession, logins: set[str]) -> set[str]:
    if not logins:
        return set()
    return set(await session.scalars(select(db.User.id).where(db.User.id.in_(logins))))


class _Run:
    """One sync: the repository, the snapshots read so far and the answer. ``registered``
    holds ``(notebook id, version, commit, status, origin)``; ``linted`` the content lint's
    inputs of every registered version (AN-071)."""

    def __init__(
        self,
        session: AsyncSession,
        repository: ContentRepository,
        flows: FlowApiSettings,
        content: ConnectorContentSettings,
        principal: Principal,
        now: datetime,
    ) -> None:
        self.session = session
        self.repository = repository
        self.flows = flows
        self.content = content
        self.principal = principal
        self.now = now
        self.snapshots: dict[str, Snapshot | None] = {}
        self.refused: dict[str, NotebookSyncRefused] = {}
        self.registered: list[tuple[str, int, str, str, str]] = []
        self.flow_rows: list[db.FlowVersion] = []
        self.connector_rows: list[db.ConnectorVersion] = []
        self.linted: list[LintInput] = []
        self.skipped = 0
        self.users: set[str] = set()
        self.notebook_flows: dict[str, db.Flow] | None = None

    async def snapshot(self, commit: str) -> Snapshot | None:
        if commit not in self.snapshots:
            self.snapshots[commit] = await facts.snapshot(self.repository, commit)
        return self.snapshots[commit]

    async def heal_paths(self, found: Snapshot) -> None:
        """FT-012: a flow kind's ``flows`` row that still names the notebook's path of
        before the move takes the path its file has now, as ``_move`` does for a moved
        flow. The id, the versions and their hashes stay."""
        if not found.notebooks:
            return
        if self.notebook_flows is None:
            rows = await self.session.scalars(
                select(db.Flow).where(db.Flow.notebook_stem.is_not(None)).with_for_update()
            )
            self.notebook_flows = {
                f"{r.capability_id.value}/{r.notebook_stem}": r
                for r in rows
                if r.capability_id is not None
            }
        for notebook_id, at in sorted(found.notebooks.items()):
            row = self.notebook_flows.get(notebook_id)
            if row is not None and row.repository_path != at.file_path:
                row.repository_path = at.file_path
                row.updated_at = self.now
        await self.session.flush()

    def refuse(self, items: Sequence[NotebookSyncRefused]) -> None:
        for item in items:
            self.refused.setdefault(item.model_dump_json(), item)

    def login(self, commit: Commit) -> str | None:
        login = author_login(commit.author_email, self.flows.author_domains)
        if login is None:
            return None
        return login if login in self.users or login == KNOTS_AUTHOR else None

    async def contributors(
        self, capability: Capability, commit: str, since: str | None
    ) -> list[str]:
        """Authors of every commit to the capability folder since the PROD version up to
        ``commit``, by ancestry; ``?`` for an author who maps to nobody."""
        history = await asyncio.to_thread(
            self.repository.contributing_commits,
            commit,
            since,
            f"{CAPABILITIES_FOLDER}/{capability.value}",
        )
        found = {self.login(c) or UNKNOWN for c in history}
        return sorted(found)

    async def prod_scenarios_flow(self, flow: db.Flow, prod: db.FlowVersion) -> set[str] | None:
        if views.is_history(prod):
            return await facts.history_scenario_ids(
                self.repository, prod.commit_sha, self.flows.folder, flow.id
            )
        at = await self._at(flow.capability_id, flow.notebook_stem, prod.commit_sha)
        return None if at is None else set(at.scenario_hashes)

    async def _at(
        self, capability: Capability | None, stem: str | None, commit: str | None
    ) -> NotebookAt | None:
        if capability is None or stem is None or commit is None:
            return None
        found = await self.snapshot(commit)
        return None if found is None else found.notebook(capability, stem)

    async def notebook(self, at: NotebookAt, commit: Commit, author: str) -> None:
        if at.kind in REQUEST_KINDS:
            await self.request_version(at, commit, author)
        elif author != KNOTS_AUTHOR:
            await self.flow_version(at, commit, author)
        else:
            self.skipped += 1

    async def _flow_for(self, at: NotebookAt) -> db.Flow | None:
        """The notebook's ``flows`` row: its own, a moved flow's, or a new one. ``None``
        when its kind, source or decision point no longer matches the row (refused), or when
        content excludes its storage id. On a database without flows/ (ND13), a moved flow
        keeps its own id."""
        session, meta = self.session, at.meta
        if meta is None:
            return None
        flow = await flow_row(session, at.capability, at.stem, lock=True)
        point = meta.decision_point
        source = None if point is not None else meta.source
        if flow is not None:
            if (flow.notebook_kind, flow.decision_point, flow.source_id) != (
                at.kind,
                point,
                source,
            ):
                self.refuse([_refused(at.path, NotebookRefusal.KIND_MISMATCH)])
                return None
            return flow
        stage = DECISION_POINT_STAGES[point][1] if point is not None else FLOW_STAGES[at.kind]
        legacy = await self._legacy_flow(at, stage, source)
        if legacy is not None:
            return await self._move(legacy, at)
        flow_id = storage_id(at.capability, at.stem)
        if flow_id is None:
            return None
        moved_flow_id = LEGACY_FLOW_IDS.get(at.notebook_id)
        if moved_flow_id is not None and await session.get(db.Flow, moved_flow_id) is None:
            flow_id = moved_flow_id
        flow = db.Flow(
            id=flow_id,
            name=at.stem,
            stage=stage,
            source_id=source,
            decision_point=point,
            description="",
            repository_path=at.file_path,
            enabled=False,
            created_at=self.now,
            updated_at=self.now,
            capability_id=at.capability,
            notebook_kind=at.kind,
            notebook_stem=at.stem,
        )
        session.add(flow)
        await session.flush()
        return flow

    async def _legacy_flow(
        self, at: NotebookAt, stage: FlowStage, source: str | None
    ) -> db.Flow | None:
        """ND13: the flow of ``flows/`` this notebook continues, else ``None``; a second
        notebook for a taken slot is refused for the whole sync (LR-3)."""
        meta = at.meta
        point = None if meta is None else meta.decision_point
        if point is not None:
            rows = list(
                await self.session.scalars(
                    select(db.Flow).where(db.Flow.decision_point == point).with_for_update()
                )
            )
            mine = [f for f in rows if f.notebook_stem is None]
            taken = [f for f in rows if f.notebook_stem is not None]
            if taken or len(mine) > 1:
                other = (taken or mine[1:])[0]
                raise conflict(
                    f"Notebook {at.notebook_id} would be a second flow for decision point "
                    f"{point.value} (flow {other.id} has it)",
                    "decision_flow_exists",
                    notebookId=at.notebook_id,
                    decisionPoint=point.value,
                    otherFlowId=other.id,
                )
            return mine[0] if mine else None
        if source is None:
            return None
        rows = list(
            await self.session.scalars(
                select(db.Flow).where(db.Flow.source_id == source).with_for_update()
            )
        )
        slot = [f for f in rows if _slot(f.stage) == _slot(stage)]
        taken = [f for f in slot if f.notebook_stem is not None]
        if taken:
            raise conflict(
                f"Notebook {at.notebook_id} would be a second flow for source {source}"
                f" (flow {taken[0].id} has it)",
                "source_flow_exists",
                notebookId=at.notebook_id,
                sourceId=source,
                otherFlowId=taken[0].id,
            )
        return slot[0] if len(slot) == 1 else None

    async def _move(self, legacy: db.Flow, at: NotebookAt) -> db.Flow:
        legacy.moved_from_path = legacy.repository_path
        legacy.repository_path = at.file_path
        legacy.capability_id = at.capability
        legacy.notebook_kind = at.kind
        legacy.notebook_stem = at.stem
        legacy.updated_at = self.now
        await self.session.flush()
        return legacy

    async def flow_version(self, at: NotebookAt, commit: Commit, author: str) -> None:
        flow = await self._flow_for(at)
        if flow is None or at.test is None:
            return
        versions = await flow_versions(self.session, flow.id)
        latest = versions[-1] if versions else None
        if latest is not None and not views.is_history(latest):
            last = await self._at(at.capability, at.stem, latest.commit_sha)
            latest_is_this_content = last is not None and last.key == at.key
            if latest_is_this_content:
                return
        prod = next((v for v in versions if v.status in IN_PROD_STATUSES), None)
        if prod is not None:
            kept = await self.prod_scenarios_flow(flow, prod)
            removed = sorted((kept or set()) - set(at.scenario_hashes))
            if kept is None or removed:
                self.refuse([_refused(at.path, NotebookRefusal.SCENARIO_REMOVED)])
                return
        since = None if prod is None else prod.commit_sha
        row = db.FlowVersion(
            flow_id=flow.id,
            version=(latest.version if latest else 0) + 1,
            commit_sha=commit.sha,
            branch=self.repository.branch,
            notebook_sha256=at.sha256,
            test_sha256=at.test_sha256,
            author_id=author,
            committed_at=commit.committed_at,
            contributor_ids=await self.contributors(at.capability, commit.sha, since),
            status=FlowVersionStatus.DRAFT,
            environment=FlowEnvironment.NONE,
            created_at=self.now,
            requests_sha256=None,
            manifest_sha256=at.manifest_sha256,
        )
        self.session.add(row)
        await self.session.flush()
        self.flow_rows.append(row)
        self.linted.extend(facts.lint_inputs(at) or [])
        self.registered.append((at.notebook_id, row.version, commit.sha, "draft", "commit"))

    async def request_version(self, at: NotebookAt, commit: Commit, author: str) -> None:
        """Register a request notebook's new version. The shipped baseline committed
        unchanged stays that baseline (CN-020)."""
        session = self.session
        connector_id = storage_id(at.capability, at.stem)
        if connector_id is None:
            return
        rows = await connector_rows(session, connector_id, lock=True)
        latest = rows[-1] if rows else None
        compiled = at.compilation.compilation if at.compilation is not None else None
        compiled_sha = None if compiled is None else compiled.sha256
        if latest is not None and (latest.content_sha256, latest.compiled_sha256) == (
            at.sha256,
            compiled_sha,
        ):
            shipped_baseline_unchanged = latest.commit_sha is None
            if shipped_baseline_unchanged:
                return
            before = await self._at(at.capability, at.stem, latest.commit_sha)
            latest_is_this_content = before is not None and before.key == at.key
            if latest_is_this_content:
                return
        prod = next((r for r in rows if views.connector_in_prod(r)), None)
        if prod is not None and prod.commit_sha is not None:
            before = await self._at(at.capability, at.stem, prod.commit_sha)
            removed = (
                set() if before is None else set(before.scenario_hashes) - set(at.scenario_hashes)
            )
            if before is None or removed:
                self.refuse([_refused(at.path, NotebookRefusal.SCENARIO_REMOVED)])
                return
        since = None if prod is None else prod.commit_sha
        contributors = await self.contributors(at.capability, commit.sha, since)
        source = at.source_id
        number = latest.version if latest is not None else await legacy_last_number(session, source)
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=connector_id,
            version=number + 1,
            origin=(
                ConnectorVersionOrigin.UPGRADE
                if author == KNOTS_AUTHOR
                else ConnectorVersionOrigin.COMMIT
            ),
            commit_sha=commit.sha,
            content_sha256=at.sha256,
            status=ConnectorVersionStatus.INVALID,
            author_id=author,
            contributor_ids=[c for c in contributors if c != UNKNOWN],
            committed_at=commit.committed_at,
            synced_at=self.now,
        )
        checks: list[db.ConnectorCheck] = []
        if UNKNOWN in contributors:
            checks.append(
                _check(
                    row,
                    ConnectorCheckKind.SCHEMA,
                    "commit.author",
                    validation.UNMAPPED_AUTHOR,
                    self.now,
                )
            )
        elif compiled is None or at.compilation is None:
            checks.extend(_failed(row, at, self.now))
        else:
            row.status = ConnectorVersionStatus.VALIDATED
            row.compiled = connector_store.stored(compiled.canonical_json)
            row.compiled_sha256 = compiled.sha256
            row.script_hashes = []
            row.schema_version = compiled.compiled.schema_version
            against = (
                prod
                if prod is not None
                else (None if at.kind is NotebookKind.ACT else await legacy_prod(session, source))
            )
            prod_compiled = facts.comparable(against, at.kind, connector_id, compiled.compiled)
            flags = validation.flags_against(prod_compiled, compiled.compiled)
            prod_at = (
                None if prod is None else await self._at(at.capability, at.stem, prod.commit_sha)
            )
            owner = flags.owner_approval_required or owner_approval_required(
                at.kind, facts.notebook_summary(prod_at, at)
            )
            actions = flags.actions_changed or at.kind is NotebookKind.ACT
            row.reads_changed = flags.reads_changed
            row.actions_changed = actions
            row.owner_approval_required = owner or actions
            checks.extend(
                db.ConnectorCheck(
                    version_id=row.id,
                    kind=kind,
                    passed=True,
                    compiled_sha256=None if kind is ConnectorCheckKind.SCHEMA else compiled.sha256,
                    failures=[],
                    failure_count=0,
                    checked_at=self.now,
                )
                for kind in (
                    ConnectorCheckKind.SCHEMA,
                    ConnectorCheckKind.COMPILE,
                    ConnectorCheckKind.KINDS,
                    ConnectorCheckKind.GUARDRAILS,
                )
            )
        session.add(row)
        await session.flush()
        session.add_all(checks)
        await session.flush()
        self.connector_rows.append(row)
        self.linted.extend(facts.lint_inputs(at) or [])
        self.registered.append(
            (at.notebook_id, row.version, commit.sha, row.status.value, row.origin.value)
        )


def _slot(stage: FlowStage) -> str:
    return "source" if stage in SOURCE_SLOT else stage.value


def _refused(path: str, reason: NotebookRefusal) -> NotebookSyncRefused:
    return NotebookSyncRefused(path=path, reason=reason)


def _check(
    row: db.ConnectorVersion, kind: ConnectorCheckKind, path: str, reason: str, now: datetime
) -> db.ConnectorCheck:
    return db.ConnectorCheck(
        version_id=row.id,
        kind=kind,
        passed=False,
        compiled_sha256=None,
        failures=[{"path": path, "reason": reason}],
        failure_count=1,
        checked_at=now,
    )


def _failed(row: db.ConnectorVersion, at: NotebookAt, now: datetime) -> list[db.ConnectorCheck]:
    """The failed checks of a request notebook that did not compile: schema paths, reason
    codes and guardrail ids, at the check each refusal belongs to (without a compiled hash
    the kinds and guardrail refusals are the compile's)."""
    by_kind: dict[ConnectorCheckKind, list[dict[str, JsonValue]]] = {}
    for refusal in at.invalid:
        kind = refusal.check or ConnectorCheckKind.SCHEMA
        if kind not in (ConnectorCheckKind.SCHEMA, ConnectorCheckKind.COMPILE):
            kind = ConnectorCheckKind.COMPILE
        by_kind.setdefault(kind, []).append(
            refusal.failure().model_dump(mode="json", by_alias=True, exclude_none=True)
        )
    if not by_kind:
        by_kind[ConnectorCheckKind.SCHEMA] = [{"path": "document", "reason": "invalid_value"}]
    return [
        db.ConnectorCheck(
            version_id=row.id,
            kind=kind,
            passed=False,
            compiled_sha256=None,
            failures=failures[:50],
            failure_count=len(failures),
            checked_at=now,
        )
        for kind, failures in sorted(by_kind.items())
    ]


def _slot_refusal_fixed_since(error: ApiError, commit: Commit, head: str) -> bool:
    """A second flow for a slot is refused for the whole sync at the head (LR-3); at an
    earlier commit, fixed since, the notebook is only skipped."""
    return commit.sha != head and error.details.get("reason") in SLOT_REASONS


async def sync(
    session: AsyncSession,
    principal: Principal,
    repository: ContentRepository,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    now: datetime,
) -> NotebookSyncResult:
    """Register the content repository's new notebook versions, one sync at a time. The lint
    findings of every new version are stored per content hash (AN-071)."""
    rules.require(principal, Action.NOTEBOOK_SYNC, ResourceKind.NOTEBOOK)
    locked = await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": SYNC_LOCK})
    if not locked:
        raise conflict("A sync is running", "sync_running")
    await ensure_caller(session, principal)
    run = _Run(session, repository, flows, content, principal, now)
    try:
        head = await asyncio.to_thread(repository.head)
        commits = await asyncio.to_thread(repository.path_commits, CAPABILITIES_FOLDER)
        logins = {author_login(c.author_email, flows.author_domains) for c in commits}
        run.users = await _users(session, {lo for lo in logins if lo is not None})
        known = await known_commits(session)
        indexes = [i for i, c in enumerate(commits) if c.sha in known]
        start = indexes[-1] + 1 if indexes else 0
        previous: dict[str, tuple[str, str | None, str | None, str]] = {}
        moved = False
        if start > 0:
            before = await asyncio.to_thread(facts.read_history, repository, commits[start - 1].sha)
            previous = {k: v.key for k, v in before.notebooks.items()}
            moved = before.tiered
        for commit in commits[start:]:
            found = await asyncio.to_thread(read_synced, repository, commit.sha, moved=moved)
            moved = moved or found.tiered
            run.snapshots[commit.sha] = found
            run.refuse(found.refused)
            await run.heal_paths(found)
            author = run.login(commit)
            for notebook_id, at in sorted(found.notebooks.items()):
                if previous.get(notebook_id) == at.key:
                    continue
                previous[notebook_id] = at.key
                if not at.registrable:
                    run.refuse(at.refused)
                    continue
                if author is None:
                    run.skipped += 1
                    continue
                try:
                    await run.notebook(at, commit, author)
                except ApiError as error:
                    if not _slot_refusal_fixed_since(error, commit, head):
                        raise
                    run.skipped += 1
    except RepositoryError:
        raise ApiError(503, ErrorCode.INTERNAL, "The content repository is not available") from None
    await lint_store.record_sync(session, run.linted, display_rules(), now)
    await _queue(run)
    refused = list(run.refused.values())[:500]
    registered: list[JsonValue] = [
        {"notebookId": n, "version": v, "commitSha": c, "status": s, "origin": o}
        for n, v, c, s, o in run.registered[:500]
    ]
    upgrades: list[JsonValue] = [
        {"notebookId": n, "version": v} for n, v, _, _, o in run.registered[:500] if o == "upgrade"
    ]
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_VERSIONS_SYNCED,
        events.AGGREGATE_REPOSITORY,
        CAPABILITIES_FOLDER,
        {
            "headCommitSha": head,
            "branch": repository.branch,
            "registered": registered,
            "upgradeProposed": upgrades,
            "refused": [
                {"path": r.path, "reason": r.reason.value, "requestNames": list(r.request_names)}
                for r in refused
            ],
            "skippedCommits": run.skipped,
        },
    )
    await session.flush()
    return NotebookSyncResult(
        synced_at=now,
        head_commit_sha=head,
        registered=[
            NotebookVersionRef(notebook_id=n, version=v, commit_sha=c)
            for n, v, c, _, _ in run.registered[:500]
        ],
        refused=refused,
    )


async def _queue(run: _Run) -> None:
    """Queue the new versions' test jobs. ``request_version`` stores every request row
    under ``storage_id(capability, stem)``, so the connector id splits into both."""
    session = run.session
    for row in run.flow_rows:
        flow = await session.get(db.Flow, row.flow_id)
        notebook_id = (
            f"{flow.capability_id.value}/{flow.notebook_stem}"
            if flow is not None and flow.capability_id is not None
            else row.flow_id
        )
        await defer(
            session,
            TEST_TASK,
            f"notebook-test:{row.flow_id}:{row.version}",
            {"notebook_id": notebook_id, "version": row.version},
        )
    by_notebook: dict[str, list[db.ConnectorTestRun]] = {}
    for version in run.connector_rows:
        if version.status is not ConnectorVersionStatus.VALIDATED:
            continue
        capability, _, stem = version.connector_id.partition(SEPARATOR)
        queued = queue_test_run(session, version, run.principal.user_id, run.now)
        by_notebook.setdefault(f"{capability}/{stem}", []).append(queued)
    await session.flush()
    for notebook_id, runs in sorted(by_notebook.items()):
        await defer(
            session,
            RUN_TESTS_TASK,
            f"{RUN_TESTS_TASK}:{runs[0].id}",
            {"notebook_id": notebook_id, "run_ids": [str(r.id) for r in runs]},
        )


__all__ = [
    "EQUIVALENCE_TASK",
    "KNOTS_AUTHOR",
    "PIPELINE_TASK",
    "QUEUE",
    "RUN_TESTS_TASK",
    "SCENARIO_TASK",
    "TEST_TASK",
    "defer",
    "known_commits",
    "queue_test_run",
    "sync",
]
