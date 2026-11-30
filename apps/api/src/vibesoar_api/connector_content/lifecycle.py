"""The mutating steps of the connector life cycle (ADR 0018 section 5). See ``README.md``.

Every mutating route writes **exactly one** outbox event (one audit record) and **no
activity entry**: change management is outside KNOTS, so there is no work item to note it
on (BD-001). From deploy-test on, that event carries the justification (K15): the step's
own at deploy-test and promotion, the version's for every later step. Events, refusals
and answers carry ids, counts, hashes,
request names, schema paths and reason codes, never a value.

Refusals: 403 ``forbidden`` for the policy (``no_rule``) and for four-eyes reasons, 409
``conflict`` with ``details.reason`` for everything else (and ``details.gate`` for a
refused promotion), as for flows and configuration.

**Validation is queued to the worker** where it needs the worker: the replay tests, the
script tests (CN-022, CN-023, task ``vibesoar.connectors.run_tests``) and the generated
checks and author scenarios in a TEST tenant (task ``vibesoar.connectors.run_scenarios``).
The API inserts the ``running`` rows and the Procrastinate job in the same transaction;
the worker fills the rows. Nothing here changes what any connector sends (CN-021 loads).
"""

import asyncio
import re
import uuid
from datetime import datetime
from typing import Final

from knots.repository import ContentRepository, RepositoryError, author_login
from pydantic import JsonValue
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import (
    common,
    facts,
    files,
    reading,
    rules,
    store,
    validation,
)
from vibesoar_api.connector_content import lint as connector_lint
from vibesoar_api.connector_content.files import ConnectorFiles
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.connector_content.views import (
    approval_of,
    ref_of,
    scenario_run_of,
    test_run_of,
    version_of,
)
from vibesoar_api.content_lint import store as lint_store
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.rules import display_rules
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.connector_content import (
    AUDIT_DEGRADED,
    AUDIT_DEPLOYED_TO_TEST,
    AUDIT_EMERGENCY_STOPPED,
    AUDIT_OWNER_APPROVED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_RESUMED,
    AUDIT_ROLLED_BACK,
    AUDIT_SCENARIOS_RUN,
    AUDIT_TESTS_RUN,
    AUDIT_VERSIONS_SYNCED,
    CODE_CONNECTORS,
    CONNECTOR_COMPILED_STATUSES,
    OPTIONAL_CONNECTORS,
    ConnectorActivationKind,
    ConnectorCheckKind,
    ConnectorDefinitionSummary,
    ConnectorDeploy,
    ConnectorGateCheckName,
    ConnectorGateRefusal,
    ConnectorMarkDegraded,
    ConnectorOwnerApprove,
    ConnectorPromote,
    ConnectorPromotionGate,
    ConnectorRefusal,
    ConnectorResume,
    ConnectorRollback,
    ConnectorRunStatus,
    ConnectorScenarioRun,
    ConnectorScenarioRunCreate,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorStop,
    ConnectorSyncResult,
    ConnectorTestEnvironment,
    ConnectorTestRun,
    ConnectorTestRunCreate,
    ConnectorVersion,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, ErrorCode
from vibesoar_contracts.notebooks import NotebookRefusal
from vibesoar_db import models as db
from vibesoar_db.queueing import defer_unless_queued
from vibesoar_policy.connectors import (
    ConnectorDiffSummary,
    ConnectorRollbackFacts,
    ConnectorStopFacts,
    ConnectorVersionFacts,
    ScriptHashFacts,
    connector_promotion_allowed,
    connector_rollback_allowed,
    mark_degraded_allowed,
    owner_approval_allowed,
    resume_allowed,
    stop_allowed,
)
from vibesoar_policy.model import Action, ResourceKind

CONNECTOR_ID = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
"""``ConnectorId``: a folder with another name is never a definition."""
SYNC_LOCK = 0x4B434E54
"""The advisory lock key of a connector sync, ``KCNT`` in ASCII: one sync at a time."""
KNOTS_AUTHOR = "knots"
"""The author of a release's proposed version (``origin: upgrade``, ADR 0018 section 5)."""
QUEUE = "connectors"
TEST_TASK = "vibesoar.connectors.run_tests"
"""The worker's replay tests and script tests of one or more test runs (CN-022, CN-023)."""
SCENARIO_TASK = "vibesoar.connectors.run_scenarios"
"""The worker's generated checks and author scenarios in a TEST tenant (CN-022)."""
FOUR_EYES_REFUSALS = frozenset(
    {
        ConnectorGateRefusal.PROMOTER_NOT_ADMIN,
        ConnectorGateRefusal.OWN_COMMIT,
        ConnectorGateRefusal.OWN_CONTRIBUTION,
        ConnectorGateRefusal.OWN_DEPLOYMENT,
        ConnectorGateRefusal.NO_RULE,
    }
)
"""Refused with 403: who the promoter is, not the state of the version."""
PERSONAL_REFUSALS = frozenset(
    {ConnectorRefusal.NO_RULE, ConnectorRefusal.OWNER_NOT_IN_TEAM, ConnectorRefusal.OWNER_CONFLICT}
)

NOTEBOOK_CHAIN: Final = "--"
"""The separator of a capability notebook's connector chain (``<capability>--<stem>``,
``vibesoar_api.notebooks.storage``); a connector id of ``connectors/`` never holds it."""


def moved_to_notebooks(connector_id: str) -> None:
    """ND16: the chain of a Bronze or Act notebook changes only through the notebook life
    cycle (``vibesoar_api.notebooks``), with its gate and its records (``notebook.*``); its
    read routes stay for history (NB-080)."""
    if NOTEBOOK_CHAIN in connector_id:
        raise store.conflict(
            "This is a capability notebook's chain: use its notebook page",
            NotebookRefusal.MOVED_TO_NOTEBOOKS.value,
        )


async def defer(session: AsyncSession, task: str, run_ids: list[uuid.UUID]) -> None:
    """Queue one worker job for ``run_ids`` in this transaction (ids only). When a job for
    these runs already waits, the unique lock refuses the second and nothing is queued."""
    if not run_ids:
        return
    args: dict[str, JsonValue] = {"run_ids": [str(r) for r in run_ids]}
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=task,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=f"{task}:{run_ids[0]}",
        args=args,
    )


def _refuse(decision_refusal: ConnectorRefusal, message: str) -> ApiError:
    if decision_refusal in PERSONAL_REFUSALS:
        return store.forbidden(decision_refusal.value)
    return store.conflict(message, decision_refusal.value)


async def _known_users(session: AsyncSession, logins: set[str]) -> set[str]:
    if not logins:
        return set()
    return set(await session.scalars(select(db.User.id).where(db.User.id.in_(logins))))


def _queue_test_run(
    session: AsyncSession, row: db.ConnectorVersion, requested_by: str, now: datetime
) -> db.ConnectorTestRun:
    if row.compiled_sha256 is None:
        msg = "a test run needs a compiled value"
        raise RuntimeError(msg)
    run = db.ConnectorTestRun(
        id=uuid.uuid4(),
        version_id=row.id,
        environment=ConnectorTestEnvironment.TEST,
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


def _record(
    session: AsyncSession,
    row: db.ConnectorVersion,
    result: validation.Validation,
    now: datetime,
) -> None:
    for check in result.checks:
        session.add(
            db.ConnectorCheck(
                version_id=row.id,
                kind=check.kind,
                passed=check.passed,
                compiled_sha256=check.compiled_sha256,
                failures=[
                    f.model_dump(mode="json", by_alias=True, exclude_none=True)
                    for f in check.failures
                ],
                failure_count=check.failure_count,
                checked_at=now,
            )
        )


def _new_row(
    connector_id: str,
    number: int,
    commit_sha: str,
    author: str,
    contributors: list[str],
    committed_at: datetime,
    found: ConnectorFiles,
    result: validation.Validation,
    now: datetime,
) -> db.ConnectorVersion:
    """The version row of one commit. The compiled columns are set only when compiled: an
    unset JSON column is SQL NULL, ``None`` would be JSON null."""
    row = db.ConnectorVersion(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version=number,
        origin=(
            ConnectorVersionOrigin.UPGRADE
            if author == KNOTS_AUTHOR
            else ConnectorVersionOrigin.COMMIT
        ),
        commit_sha=commit_sha,
        content_sha256=found.content_sha256,
        status=result.status,
        author_id=author,
        contributor_ids=contributors,
        committed_at=committed_at,
        synced_at=now,
    )
    compilation = result.compilation
    flags = result.flags
    if result.status is ConnectorVersionStatus.VALIDATED and compilation and flags:
        row.compiled = store.stored(compilation.canonical_json)
        row.compiled_sha256 = compilation.sha256
        row.script_hashes = [s.model_dump(mode="json", by_alias=True) for s in result.script_hashes]
        row.schema_version = compilation.compiled.schema_version
        row.reads_changed = flags.reads_changed
        row.actions_changed = flags.actions_changed
        row.owner_approval_required = flags.owner_approval_required
    return row


async def _sync_connector(
    session: AsyncSession,
    repository: ContentRepository,
    settings: ConnectorContentSettings,
    flows: FlowApiSettings,
    connector_id: str,
    now: datetime,
) -> tuple[list[tuple[db.ConnectorVersion, validation.Validation]], int]:
    """Register the new commits of one connector and lint their action scripts.

    The shipped baseline committed as it is (the demo reset does) is the baseline's own
    content, never a new version. While PROD is the baseline, nobody contributed since
    PROD up to the last commit of PROD's own content. AN-071: the content lint of every
    new version's action scripts is recorded per script hash."""
    commits = await asyncio.to_thread(repository.path_commits, files.folder(connector_id))
    known = set(
        await session.scalars(
            select(db.ConnectorVersion.commit_sha).where(
                db.ConnectorVersion.connector_id == connector_id
            )
        )
    )
    logins = {c.sha: author_login(c.author_email, flows.author_domains) for c in commits}
    users = await _known_users(session, {lo for lo in logins.values() if lo is not None})
    mapped = {
        sha: login if login is not None and (login in users or login == KNOTS_AUTHOR) else None
        for sha, login in logins.items()
    }
    prod = await store.prod_row(session, connector_id)
    prod_compiled = store.compiled_unchecked(prod) if prod is not None else None
    prod_files = await common.files_or_none(repository, settings, prod)
    prod_scenarios = {} if prod_files is None else prod_files.scenarios
    contents = {
        c.sha: await files.files_at(repository, connector_id, c.sha)
        for c in commits
        if c.sha not in known and mapped[c.sha] is not None
    }
    shas = [c.sha for c in commits]
    since = shas.index(prod.commit_sha) + 1 if prod is not None and prod.commit_sha in shas else 0
    shipped = set(
        await session.scalars(
            select(db.ConnectorVersion.content_sha256).where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.origin == ConnectorVersionOrigin.BASELINE,
            )
        )
    )
    baseline = {sha for sha, found in contents.items() if found.content_sha256 in shipped}
    if prod is not None and prod.origin is ConnectorVersionOrigin.BASELINE:
        matches = [
            i
            for i, sha in enumerate(shas)
            if sha in contents and contents[sha].content_sha256 == prod.content_sha256
        ]
        since = matches[-1] + 1 if matches else 0
    number = await store.last_number(session, connector_id)
    registered: list[tuple[db.ConnectorVersion, validation.Validation]] = []
    linted: list[LintInput] = []
    skipped = 0
    for index, commit in enumerate(commits):
        if commit.sha in known or commit.sha in baseline:
            continue
        author = mapped[commit.sha]
        if author is None:
            skipped += 1
            continue
        found = contents[commit.sha]
        window = [mapped[c.sha] for c in commits[min(since, index) : index + 1]]
        contributors = sorted({a for a in window if a is not None})
        if any(a is None for a in window):
            result = validation.refused(
                ConnectorCheckKind.SCHEMA,
                "commit.author",
                validation.UNMAPPED_AUTHOR,
                now,
            )
        else:
            result = await asyncio.to_thread(
                validation.validate,
                found,
                prod=prod_compiled,
                prod_scenarios=prod_scenarios,
                now=now,
            )
        number += 1
        row = _new_row(
            connector_id,
            number,
            commit.sha,
            author,
            contributors,
            commit.committed_at,
            found,
            result,
            now,
        )
        session.add(row)
        await session.flush()
        _record(session, row, result, now)
        registered.append((row, result))
        linted.extend(connector_lint.script_inputs(found))
    await lint_store.record_sync(session, linted, display_rules(), now)
    return registered, skipped


async def sync(
    session: AsyncSession,
    principal: Principal,
    repository: ContentRepository,
    flows: FlowApiSettings,
    settings: ConnectorContentSettings,
    now: datetime,
) -> ConnectorSyncResult:
    """Register every new commit that changes ``connectors/<id>/`` as a version and
    validate it at once (``validated`` or ``invalid`` with paths); the replay and script
    tests of every validated version are queued to the worker. A code connector stays
    code (K3, CG19), and a folder without a valid id is never a definition."""
    rules.require(principal, Action.CONNECTOR_SYNC, ResourceKind.CONNECTOR)
    locked = await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": SYNC_LOCK})
    if not locked:
        raise store.conflict("A sync is running", "sync_running")
    await ensure_caller(session, principal)
    registered: list[tuple[db.ConnectorVersion, validation.Validation]] = []
    skipped = 0
    try:
        head = await asyncio.to_thread(repository.head)
        present = await asyncio.to_thread(files.connector_ids, repository, head)
        ids = sorted(present | set(await store.known_connectors(session)))
        refused = sorted(i for i in ids if i in CODE_CONNECTORS)
        for connector_id in ids:
            if connector_id in CODE_CONNECTORS or not CONNECTOR_ID.match(connector_id):
                continue
            done, skipped_here = await _sync_connector(
                session, repository, settings, flows, connector_id, now
            )
            registered += done
            skipped += skipped_here
    except RepositoryError:
        raise ApiError(503, ErrorCode.INTERNAL, "The content repository is not available") from None
    runs = [
        _queue_test_run(session, row, principal.user_id, now)
        for row, _ in registered
        if row.status is ConnectorVersionStatus.VALIDATED
    ]
    await session.flush()
    await defer(session, TEST_TASK, [r.id for r in runs])
    summary: list[JsonValue] = [
        {
            "connectorId": r.connector_id,
            "version": r.version,
            "commitSha": r.commit_sha,
            "status": r.status.value,
            "origin": r.origin.value,
            "compiledSha256": r.compiled_sha256,
            "failures": [
                f.model_dump(mode="json", by_alias=True, exclude_none=True)
                for f in result.failures()[:20]
            ],
        }
        for r, result in registered
    ]
    test_run_ids: list[JsonValue] = [str(r.id) for r in runs]
    upgrades: list[JsonValue] = [
        {"connectorId": r.connector_id, "version": r.version}
        for r, _ in registered
        if r.origin is ConnectorVersionOrigin.UPGRADE
    ]
    common.emit_connector(
        session,
        principal.user_id,
        AUDIT_VERSIONS_SYNCED,
        "definitions",
        {
            "headCommitSha": head,
            "branch": repository.branch,
            "registered": summary[:500],
            "upgradeProposed": upgrades,
            "testRunIds": test_run_ids[:500],
            "skippedCommits": skipped,
            "codeConnectorsRefused": list(refused),
        },
    )
    await session.flush()
    return ConnectorSyncResult(
        synced_at=now, head_commit_sha=head, registered=[ref_of(r) for r, _ in registered][:500]
    )


async def _none_running(
    session: AsyncSession, row: db.ConnectorVersion, *, scenarios: bool, reason: str
) -> None:
    if scenarios:
        statement = select(db.ConnectorScenarioRun.id).where(
            db.ConnectorScenarioRun.version_id == row.id,
            db.ConnectorScenarioRun.status == ConnectorRunStatus.RUNNING,
        )
    else:
        statement = select(db.ConnectorTestRun.id).where(
            db.ConnectorTestRun.version_id == row.id,
            db.ConnectorTestRun.status == ConnectorRunStatus.RUNNING,
        )
    if await session.scalar(statement.limit(1)) is not None:
        raise store.conflict("Runs of this version are still running", reason)


async def start_test_run(
    session: AsyncSession,
    principal: Principal,
    connector_id: str,
    number: int,
    body: ConnectorTestRunCreate,
    now: datetime,
) -> ConnectorTestRun:
    """The guardrail suite, the replay tests and the script tests again, in the worker."""
    rules.require(principal, Action.CONNECTOR_TEST_RUN, ResourceKind.CONNECTOR_VERSION)
    row = await store.version_row(session, connector_id, number, lock=True)
    if row.compiled_sha256 is None or row.status not in CONNECTOR_COMPILED_STATUSES:
        raise store.conflict("The version did not compile", "not_validated")
    if body.compiled_sha256 != row.compiled_sha256:
        raise store.conflict("The version has another compiled value", "hash_mismatch")
    store.compiled_of(row)
    await _none_running(session, row, scenarios=False, reason="test_run_running")
    await ensure_caller(session, principal)
    run = _queue_test_run(session, row, principal.user_id, now)
    await session.flush()
    await defer(session, TEST_TASK, [run.id])
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_TESTS_RUN,
        row,
        common.payload(row, runId=str(run.id), environment=run.environment.value),
        justification=row.justification,
    )
    await session.flush()
    return test_run_of(run, row)


async def _abort_shadows(session: AsyncSession, row: db.ConnectorVersion, now: datetime) -> None:
    await session.execute(
        update(db.ConnectorShadowRun)
        .where(
            db.ConnectorShadowRun.version_id == row.id,
            db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
        )
        .values(status=ConnectorShadowStatus.ABORTED, ended_at=now)
        .execution_options(synchronize_session=False)
    )


def _start_shadows(
    session: AsyncSession,
    row: db.ConnectorVersion,
    prod: db.ConnectorVersion,
    summary: ConnectorDiffSummary,
    now: datetime,
) -> list[db.ConnectorShadowRun]:
    """The running shadows of a candidate against PROD (K7): a read shadow when a read
    changed, a plan shadow when a declarative action changed. The loaders of the worker
    (CN-021) add the counts; a run ends when the candidate leaves TEST or PROD changes."""
    kinds = []
    if summary.reads_changed:
        kinds.append(ConnectorShadowKind.READ)
    if summary.declarative_actions_changed:
        kinds.append(ConnectorShadowKind.PLAN)
    started = [
        db.ConnectorShadowRun(
            id=uuid.uuid4(),
            version_id=row.id,
            prod_version_id=prod.id,
            kind=kind,
            status=ConnectorShadowStatus.RUNNING,
            started_at=now,
        )
        for kind in kinds
    ]
    session.add_all(started)
    return started


def _start_scenarios(
    session: AsyncSession,
    row: db.ConnectorVersion,
    compiled: CompiledDefinition,
    found: ConnectorFiles,
    requested_by: str,
    now: datetime,
) -> list[db.ConnectorScenarioRun]:
    if row.commit_sha is None:
        msg = "only a committed version runs scenarios"
        raise RuntimeError(msg)
    runs = [
        db.ConnectorScenarioRun(
            id=uuid.uuid4(),
            version_id=row.id,
            commit_sha=row.commit_sha,
            check=planned.check,
            scenario_id=planned.scenario_id,
            scenario_sha256=planned.scenario_sha256,
            request_names=list(planned.request_names),
            action_ids=list(planned.action_ids),
            status=ConnectorRunStatus.RUNNING,
            failures=[],
            requested_by=requested_by,
            started_at=now,
        )
        for planned in facts.planned_checks(compiled, found.scenarios)
    ]
    session.add_all(runs)
    return runs


async def _summary_against_prod(
    row: db.ConnectorVersion, prod: db.ConnectorVersion | None, compiled: CompiledDefinition
) -> ConnectorDiffSummary:
    prod_compiled = None if prod is None else store.compiled_unchecked(prod)
    diff = None if prod_compiled is None else validation.diff_or_none(prod_compiled, compiled)
    return facts.diff_summary(
        prod_compiled,
        compiled,
        diff,
        prod_scripts=facts.script_facts(prod),
        candidate_scripts=facts.script_facts(row),
    )


async def deploy(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    body: ConnectorDeploy,
    repository: ContentRepository,
    now: datetime,
) -> ConnectorVersion:
    """``validated`` → ``in_test`` with the justification; starts the generated checks
    and author scenarios and the shadow. Any platform admin, the author included. A
    first version (an optional definition, LY-032) has no PROD to shadow against."""
    rules.require(principal, Action.CONNECTOR_DEPLOY, ResourceKind.CONNECTOR_VERSION)
    moved_to_notebooks(connector_id)
    prod = await store.prod_row(session, connector_id, lock=True)
    row = await store.version_row(session, connector_id, number, lock=True)
    if row.status is not ConnectorVersionStatus.VALIDATED:
        raise store.conflict(
            "Only a validated version is deployed to TEST",
            "not_validated",
            status=row.status.value,
        )
    if (body.commit_sha, body.content_sha256) != (row.commit_sha, row.content_sha256):
        raise store.conflict("The version has another commit or content", "hash_mismatch")
    if not common.promotable(connector_id):
        raise store.conflict(
            "The mock world does not model this product: no TEST stage", "not_promotable"
        )
    if prod is None and connector_id not in OPTIONAL_CONNECTORS:
        raise store.conflict("No version runs in PROD", "no_prod_version")
    found = await common.verified_files(repository, settings, row)
    compiled = store.compiled_of(row)
    await ensure_caller(session, principal)
    previous = await store.in_test_row(session, connector_id, lock=True)
    if previous is not None:
        await _abort_shadows(session, previous, now)
        previous.status = ConnectorVersionStatus.VALIDATED
        previous.deployed_by, previous.deployed_at, previous.justification = None, None, None
        await session.flush()
    row.status = ConnectorVersionStatus.IN_TEST
    row.deployed_by, row.deployed_at = principal.user_id, now
    row.justification = body.justification
    await session.flush()
    summary = await _summary_against_prod(row, prod, compiled)
    shadows = [] if prod is None else _start_shadows(session, row, prod, summary, now)
    scenarios = _start_scenarios(session, row, compiled, found, principal.user_id, now)
    await session.flush()
    await defer(session, SCENARIO_TASK, [r.id for r in scenarios])
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_DEPLOYED_TO_TEST,
        row,
        common.payload(
            row,
            note=body.note,
            againstVersion=None if prod is None else prod.version,
            replacedVersion=None if previous is None else previous.version,
            shadowRunIds=[str(s.id) for s in shadows],
            scenarioRunIds=[str(s.id) for s in scenarios],
            readsChanged=summary.reads_changed,
            ownerApprovalRequired=bool(row.owner_approval_required),
        ),
        justification=row.justification,
    )
    await session.flush()
    return version_of(row)


async def start_scenarios(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    body: ConnectorScenarioRunCreate,
    repository: ContentRepository,
    now: datetime,
) -> list[ConnectorScenarioRun]:
    """The generated checks and the author's scenarios of the version in TEST again, in a
    fresh TEST tenant (the worker)."""
    rules.require(principal, Action.CONNECTOR_TEST_RUN, ResourceKind.CONNECTOR_VERSION)
    row = await store.version_row(session, connector_id, number, lock=True)
    if row.status is not ConnectorVersionStatus.IN_TEST:
        raise store.conflict("Only the version in TEST runs scenarios", "not_in_test")
    if body.commit_sha != row.commit_sha:
        raise store.conflict("The version has another commit", "stale_commit")
    await _none_running(session, row, scenarios=True, reason="scenario_runs_running")
    found = await common.verified_files(repository, settings, row)
    compiled = store.compiled_of(row)
    await ensure_caller(session, principal)
    runs = _start_scenarios(session, row, compiled, found, principal.user_id, now)
    await session.flush()
    await defer(session, SCENARIO_TASK, [r.id for r in runs])
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_SCENARIOS_RUN,
        row,
        common.payload(
            row,
            runIds=[str(r.id) for r in runs],
            checks=[r.check.value for r in runs],
            scenarioIds=[r.scenario_id for r in runs if r.scenario_id is not None],
        ),
        justification=row.justification,
    )
    await session.flush()
    return [scenario_run_of(r, row) for r in runs]


async def _light_facts(
    session: AsyncSession, settings: ConnectorContentSettings, row: db.ConnectorVersion
) -> ConnectorVersionFacts:
    """What the owner approval needs: the version, its hashes and what it changes."""
    compiled = store.compiled_of(row)
    prod = await store.prod_row(session, row.connector_id)
    summary = await _summary_against_prod(
        row, None if prod is None or prod.id == row.id else prod, compiled
    )
    return ConnectorVersionFacts(
        connector_id=row.connector_id,
        version=row.version,
        status=row.status,
        commit_sha=row.commit_sha or "",
        content_sha256=row.content_sha256,
        author_id=row.author_id,
        compiled_sha256=row.compiled_sha256,
        script_hashes=facts.script_facts(row),
        contributor_ids=frozenset(row.contributor_ids),
        deployed_by=row.deployed_by,
        justification=row.justification,
        owner_approval_flag=row.owner_approval_required,
        diff=summary,
        owner_group=settings.owner_group,
    )


async def approve_owner(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    body: ConnectorOwnerApprove,
    now: datetime,
) -> Approval:
    """The owner team's approval (K5): an active ``approver`` of the owner team who is not
    the author, a contributor or the deployer, bound to the hashes they saw (CN-T15)."""
    rules.require(principal, Action.CONNECTOR_APPROVE_OWNER, ResourceKind.CONNECTOR_VERSION)
    moved_to_notebooks(connector_id)
    if not rules.owner_approver(principal, settings.owner_group):
        raise store.forbidden(ConnectorRefusal.OWNER_NOT_IN_TEAM.value)
    row = await store.version_row(session, connector_id, number, lock=True)
    if row.status is not ConnectorVersionStatus.IN_TEST or row.deployed_by is None:
        raise store.conflict("Only the version in TEST is approved", "not_in_test")
    version_facts = await _light_facts(session, settings, row)
    decision = owner_approval_allowed(
        principal,
        version_facts,
        content_sha256=body.content_sha256,
        compiled_sha256=body.compiled_sha256,
        script_hashes=frozenset(
            ScriptHashFacts(s.action_id, s.sha256, s.test_sha256) for s in body.script_hashes
        ),
    )
    if decision.refusal is not None:
        raise _refuse(decision.refusal, f"Owner approval refused: {decision.refusal.value}")
    existing = await facts.owner_approvals(session, row)
    if any(a.approver_id == principal.user_id for a in existing):
        raise store.conflict("You approved this version already", "already_approved")
    await ensure_caller(session, principal)
    approval = db.Approval(
        id=uuid.uuid4(),
        subject_type=ApprovalSubjectType.CONNECTOR_VERSION,
        subject_id=str(row.id),
        step=1,
        requested_by=row.deployed_by,
        approver_id=principal.user_id,
        decision=ApprovalDecision.APPROVE,
        note=body.note,
        decided_at=now,
    )
    session.add(approval)
    await session.flush()
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_OWNER_APPROVED,
        row,
        common.payload(
            row,
            approvalId=str(approval.id),
            ownerGroup=settings.owner_group,
            scriptHashes=[s.model_dump(mode="json", by_alias=True) for s in body.script_hashes],
            note=body.note,
        ),
        justification=row.justification,
    )
    await session.flush()
    return approval_of(approval)


def _gate_row(row: db.ConnectorVersion) -> None:
    if row.commit_sha is None or row.compiled_sha256 is None:
        raise store.conflict(
            "The version has no gate: it did not compile or is the baseline", "not_validated"
        )


async def promotion_gate(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> ConnectorPromotionGate:
    """The checklist for the caller before they confirm anything: every completed shadow
    run counts as reviewed and no confirmed hash is compared yet."""
    rules.require(principal, Action.CONNECTOR_READ, ResourceKind.CONNECTOR_VERSION)
    row = await store.version_row(session, connector_id, number)
    _gate_row(row)
    inputs = await facts.gate_inputs(session, principal, settings, repository, row, now)
    return connector_promotion_allowed(principal, inputs.facts).to_contract(inputs.facts, now)


async def promote(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    connector_id: str,
    number: int,
    body: ConnectorPromote,
    repository: ContentRepository,
    now: datetime,
) -> ConnectorVersion:
    """TEST → PROD through ``connector_promotion_allowed``; the files are hashed again
    first. The previous PROD version is retired; one ``connector_activations`` row is the
    switch every process polls (CN-021). A first promotion (an optional definition)
    retires nothing."""
    rules.require(principal, Action.CONNECTOR_PROMOTE, ResourceKind.CONNECTOR_VERSION)
    moved_to_notebooks(connector_id)
    prod = await store.prod_row(session, connector_id, lock=True)
    row = await store.version_row(session, connector_id, number, lock=True)
    _gate_row(row)
    await common.verified_files(repository, settings, row)
    inputs = await facts.gate_inputs(session, principal, settings, repository, row, now)
    gate = connector_promotion_allowed(principal, inputs.facts, body)
    if not gate.allowed:
        contract = gate.to_contract(inputs.facts, now)
        details: dict[str, JsonValue] = {"gate": contract.model_dump(mode="json", by_alias=True)}
        personal = next((c.refusal for c in gate.checks if c.refusal in FOUR_EYES_REFUSALS), None)
        if personal is not None:
            raise ApiError(
                403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": personal.value, **details}
            )
        refusal = gate.refusal or ConnectorGateRefusal.NO_RULE
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            f"Promotion refused: {refusal.value}",
            {"reason": refusal.value, **details},
        )
    if prod is None and connector_id not in OPTIONAL_CONNECTORS:
        raise store.conflict("No version runs in PROD", "no_prod_version")
    await ensure_caller(session, principal)
    await _abort_shadows(session, row, now)
    if prod is not None:
        prod.status = ConnectorVersionStatus.RETIRED
    await session.flush()
    row.status = ConnectorVersionStatus.IN_PROD
    row.promoted_by, row.promoted_at = principal.user_id, now
    row.restore_previous = body.restore_previous
    await session.flush()
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=row.id,
        from_version_id=None if prod is None else prod.id,
        kind=ConnectorActivationKind.PROMOTE,
        activated_by=principal.user_id,
        activated_at=now,
    )
    session.add(activation)
    await session.flush()
    reviewed: list[JsonValue] = [str(i) for i in sorted(body.reviewed_shadow_run_ids)]
    owner = gate.check(ConnectorGateCheckName.OWNER_APPROVAL)
    shadow = gate.check(ConnectorGateCheckName.SHADOW)
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_PROMOTED_TO_PROD,
        row,
        common.payload(
            row,
            activationId=str(activation.id),
            retiredVersion=None if prod is None else prod.version,
            reviewedShadowRunIds=reviewed,
            missingConfirmed=body.missing_confirmed,
            shadowWaived=shadow.waived,
            ownerApprovalId=owner.approval_id,
            restorePrevious=body.restore_previous.value,
            gate=gate.to_contract(inputs.facts, now).model_dump(mode="json", by_alias=True),
            note=body.note,
        ),
        justification=body.justification,
    )
    await session.flush()
    return version_of(row)


async def mark_degraded(
    session: AsyncSession,
    principal: Principal,
    connector_id: str,
    number: int,
    body: ConnectorMarkDegraded,
    now: datetime,
) -> ConnectorVersion:
    rules.require(principal, Action.CONNECTOR_MARK_DEGRADED, ResourceKind.CONNECTOR_VERSION)
    moved_to_notebooks(connector_id)
    row = await store.version_row(session, connector_id, number, lock=True)
    if row.status is ConnectorVersionStatus.DEGRADED:
        raise store.conflict("The version is degraded already", "already_degraded")
    decision = mark_degraded_allowed(principal, row.status)
    if decision.refusal is not None:
        raise _refuse(decision.refusal, "Only the version PROD runs is marked degraded")
    await ensure_caller(session, principal)
    row.status = ConnectorVersionStatus.DEGRADED
    row.degraded_at = now
    await session.flush()
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_DEGRADED,
        row,
        common.payload(row, reason=body.reason, source="person"),
        justification=row.justification,
    )
    await session.flush()
    return version_of(row)


async def _passes_today(session: AsyncSession, row: db.ConnectorVersion) -> bool:
    """The version still passes today's kinds and guardrails (``verify_compiled``), and
    its replay tests passed on its compiled hash (the shipped baseline is proven by the
    golden wire log, CN-013)."""
    data = store.compiled_bytes(row)
    if data is None or row.compiled_sha256 is None:
        return False
    today = await asyncio.to_thread(validation.check_today, data, row.compiled_sha256)
    if not today.passed:
        return False
    if row.origin is ConnectorVersionOrigin.BASELINE:
        return True
    last = await session.scalar(
        select(db.ConnectorTestRun.status)
        .where(
            db.ConnectorTestRun.version_id == row.id,
            db.ConnectorTestRun.compiled_sha256 == row.compiled_sha256,
            db.ConnectorTestRun.environment != ConnectorTestEnvironment.PROD,
            db.ConnectorTestRun.status != ConnectorRunStatus.RUNNING,
        )
        .order_by(db.ConnectorTestRun.started_at.desc())
        .limit(1)
    )
    return last is ConnectorRunStatus.PASSED


async def rollback(
    session: AsyncSession,
    principal: Principal,
    connector_id: str,
    body: ConnectorRollback,
    now: datetime,
) -> ConnectorDefinitionSummary:
    """One click by any platform admin, without a second person, only from a degraded
    version to the immediately previous PROD version, only if that version passes today's
    checks, never past ``restorePrevious: blocked`` (CN-T5). PROD changes under a
    candidate in TEST, so its shadows start again against the restored version."""
    rules.require(principal, Action.CONNECTOR_ROLLBACK, ResourceKind.CONNECTOR)
    moved_to_notebooks(connector_id)
    prod = await store.prod_row(session, connector_id, lock=True)
    previous: db.ConnectorVersion | None = None
    if prod is not None:
        target_id = await store.rollback_target_id(session, prod)
        if target_id is not None:
            previous = await session.get(db.ConnectorVersion, target_id, with_for_update=True)
    passes = previous is not None and await _passes_today(session, previous)
    decision = connector_rollback_allowed(
        principal,
        ConnectorRollbackFacts(
            prod_version=None if prod is None else prod.version,
            prod_status=None if prod is None else prod.status,
            previous_version=None if previous is None else previous.version,
            restore_previous=None if prod is None else prod.restore_previous,
            previous_passes_today=passes,
        ),
        from_version=body.from_version,
        to_version=body.to_version,
    )
    if decision.refusal is not None:
        raise _refuse(decision.refusal, f"Rollback refused: {decision.refusal.value}")
    if prod is None or previous is None:
        raise store.conflict("Rollback refused", ConnectorRefusal.NO_PREVIOUS_VERSION.value)
    await ensure_caller(session, principal)
    candidate = await store.in_test_row(session, connector_id, lock=True)
    prod.status = ConnectorVersionStatus.RETIRED
    await session.flush()
    previous.status = ConnectorVersionStatus.IN_PROD
    previous.restored_by, previous.restored_at = principal.user_id, now
    await session.flush()
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=previous.id,
        from_version_id=prod.id,
        kind=ConnectorActivationKind.ROLLBACK,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.reason,
    )
    session.add(activation)
    if candidate is not None:
        await _abort_shadows(session, candidate, now)
        compiled = store.compiled_unchecked(candidate)
        if compiled is not None:
            summary = await _summary_against_prod(candidate, previous, compiled)
            _start_shadows(session, candidate, previous, summary, now)
    await session.flush()
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_ROLLED_BACK,
        prod,
        common.payload(
            prod,
            activationId=str(activation.id),
            fromVersion=prod.version,
            toVersion=previous.version,
            toCompiledSha256=previous.compiled_sha256,
            reason=body.reason,
        ),
        justification=prod.justification,
    )
    await session.flush()
    return await reading.summary_or_404(
        session, connector_id, now, admin=reading.is_admin(principal)
    )


async def emergency_stop(
    session: AsyncSession,
    principal: Principal,
    connector_id: str,
    body: ConnectorStop,
    now: datetime,
) -> ConnectorDefinitionSummary:
    """K18: any platform admin or SOC lead stops every call to the instance at once. The
    version stays; the stop is a ``connector_activations`` row, a banner and a note."""
    prod = await store.prod_row(session, connector_id, lock=True)
    stop = await store.open_stop(session, connector_id)
    decision = stop_allowed(
        principal,
        ConnectorStopFacts(
            stop_activation_id=None if stop is None else str(stop.id),
            stopped_by=None if stop is None else stop.activated_by,
        ),
    )
    if decision.refusal is not None:
        raise _refuse(decision.refusal, f"Stop refused: {decision.refusal.value}")
    if prod is None:
        raise store.conflict("No version runs in PROD", ConnectorRefusal.NOT_IN_PROD.value)
    await ensure_caller(session, principal)
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=prod.id,
        kind=ConnectorActivationKind.STOP,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.reason,
    )
    session.add(activation)
    await session.flush()
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_EMERGENCY_STOPPED,
        prod,
        common.payload(prod, activationId=str(activation.id), reason=body.reason, banner=True),
        justification=prod.justification,
    )
    await session.flush()
    return await reading.summary_or_404(
        session, connector_id, now, admin=reading.is_admin(principal)
    )


async def resume(
    session: AsyncSession,
    principal: Principal,
    connector_id: str,
    body: ConnectorResume,
    now: datetime,
) -> ConnectorDefinitionSummary:
    """K18: another platform admin or SOC lead than the one who stopped it, for exactly the
    open stop. The database repeats the rule (trigger ``connector_activations_insert``)."""
    prod = await store.prod_row(session, connector_id, lock=True)
    stop = await store.open_stop(session, connector_id)
    decision = resume_allowed(
        principal,
        ConnectorStopFacts(
            stop_activation_id=None if stop is None else str(stop.id),
            stopped_by=None if stop is None else stop.activated_by,
        ),
        stop_activation_id=body.stop_activation_id,
    )
    if decision.refusal is ConnectorRefusal.SAME_PERSON:
        raise store.forbidden(decision.refusal.value)
    if decision.refusal is not None:
        raise _refuse(decision.refusal, f"Resume refused: {decision.refusal.value}")
    if prod is None or stop is None:
        raise store.conflict("No version runs in PROD", ConnectorRefusal.NOT_IN_PROD.value)
    await ensure_caller(session, principal)
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=prod.id,
        kind=ConnectorActivationKind.RESUME,
        ends_activation_id=stop.id,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.reason,
    )
    session.add(activation)
    await session.flush()
    common.emit_step(
        session,
        principal.user_id,
        AUDIT_RESUMED,
        prod,
        common.payload(
            prod,
            activationId=str(activation.id),
            stopActivationId=str(stop.id),
            stoppedBy=stop.activated_by,
            reason=body.reason,
        ),
        justification=prod.justification,
    )
    await session.flush()
    return await reading.summary_or_404(
        session, connector_id, now, admin=reading.is_admin(principal)
    )
