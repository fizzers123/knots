"""The configuration life cycle (ADR 0017 section 2), RBAC first. See ``README.md``.

Every mutating route writes **exactly one** outbox event (one audit record) and **no
activity entry**: the bank's change management is outside KNOTS, so there is no work item
to note it on (BD-001). From deploy-test on, that event carries the justification (C7): the
step's own at deploy-test and promotion, the version's for every later step. Reports,
events and refusals carry ids, counts, hashes, schema paths and case ids, never a value.

Refusals: 403 ``forbidden`` for the pipeline's rules (G17) and for four-eyes reasons, 409
``conflict`` with ``details.reason`` for everything else (and ``details.gate`` for a
refused promotion), as for flows.
"""

import asyncio
import base64
import binascii
import difflib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime

from knots.repository import Commit, ContentRepository, RepositoryError, author_login
from pydantic import JsonValue
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import access_simulation
from vibesoar_api.config import (
    content,
    crossdomain,
    impact,
    lint_impact,
    response_impact,
    rules,
    store,
    validation,
)
from vibesoar_api.config.content import DomainFiles
from vibesoar_api.config.rules import ConfigAction
from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.config.views import (
    approval_of,
    check_of,
    compiled_text,
    load_of,
    ref_of,
    shadow_of,
    test_run_of,
    version_of,
)
from vibesoar_api.connector_runtime.loader import RuntimeSettings
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions import impact as suppression_impact
from vibesoar_api.suppressions.settings import SuppressionApiSettings
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.config import (
    AUDIT_ACCESS_TESTS_RUN,
    AUDIT_DEGRADED,
    AUDIT_DEPLOYED_TO_TEST,
    AUDIT_IMPACT_COMPUTED,
    AUDIT_OWNER_APPROVED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    AUDIT_VERSIONS_SYNCED,
    COMPILED_STATUSES,
    AccessImpact,
    AccessTestEnvironment,
    AccessTestRun,
    AccessTestRunCreate,
    ConfigActivationKind,
    ConfigCheck,
    ConfigCheckKind,
    ConfigDeploy,
    ConfigDiff,
    ConfigDiffQuery,
    ConfigDomain,
    ConfigDomainId,
    ConfigFailure,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigMarkDegraded,
    ConfigOwnerApprove,
    ConfigPromote,
    ConfigPromotionGate,
    ConfigRollback,
    ConfigSyncResult,
    ConfigTextDiff,
    ConfigVersion,
    ConfigVersionDetail,
    ConfigVersionOrigin,
    ConfigVersionQuery,
    ConfigVersionStatus,
    ImpactDiffLine,
    RestorePrevious,
    ShadowCoverage,
    ShadowEvaluation,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    ErrorCode,
)
from vibesoar_db import models as db
from vibesoar_policy.config.detection.spec import detection_value
from vibesoar_policy.config.domains import (
    CompiledValue,
    SuiteDiff,
    SuiteSet,
    diff_report,
    spec_for,
)
from vibesoar_policy.config.gate import (
    ConfigRollbackRefusal,
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    RollbackFacts,
    ShadowFacts,
    SuiteRunFacts,
    config_promotion_allowed,
    config_rollback_allowed,
    owner_roles,
)
from vibesoar_policy.config.lint.spec import lint_value
from vibesoar_policy.config.response.spec import response_value

SYNC_LOCK = int.from_bytes(b"KCFG")
"""The advisory lock that keeps to one configuration sync at a time."""
KNOTS_AUTHOR = "knots"
"""The author of a release's config migration (``origin: upgrade``, ADR 0017 section 2)."""
UNMAPPED_AUTHOR = "unmapped_author"
PROCESS_WINDOW_SECONDS = 15
"""A process counts as running when it reported within this window (polls every 5 s)."""
FOUR_EYES_REFUSALS = frozenset(
    {
        ConfigGateRefusal.PROMOTER_NOT_ADMIN,
        ConfigGateRefusal.OWN_COMMIT,
        ConfigGateRefusal.OWN_CONTRIBUTION,
        ConfigGateRefusal.OWN_DEPLOYMENT,
        ConfigGateRefusal.PROMOTER_IS_GAINER,
    }
)
"""Refused with 403: who the promoter is, not the state of the version."""


def _require(principal: Principal, action: ConfigAction, settings: ConfigApiSettings) -> None:
    rules.require(principal, action, settings.owner_group)


def _require_read(
    principal: Principal, settings: ConfigApiSettings, domain: ConfigDomainId
) -> None:
    """Reading one domain's versions, diffs, test runs, shadow evaluations, impact and gate:
    the pipeline's readers and an ``approver`` of ``VIBESOAR_CONFIG_OWNER_GROUP`` as
    before, and the owner team of **that** domain (``owner_for``), who must read what they
    approve: the DPO team ``dpo-ch`` for ``insider`` (AN-021, ADR 0029 Q4). Nothing of
    another domain, and nothing else."""
    owner = owner_for(settings, domain)
    if rules.owner_approver(principal, owner.group, owner.role):
        return
    _require(principal, ConfigAction.READ, settings)


def _payload(row: db.ConfigVersion, **extra: JsonValue) -> dict[str, JsonValue]:
    return {
        "domain": row.domain.value,
        "version": row.version,
        "commitSha": row.commit_sha,
        "contentSha256": row.content_sha256,
        "compiledSha256": row.compiled_sha256,
        "author": row.author_id,
        **extra,
    }


def _emit(
    session: AsyncSession,
    principal: Principal,
    event_type: str,
    row: db.ConfigVersion,
    payload: dict[str, JsonValue],
    *,
    justification: str | None = None,
) -> None:
    """One event: one audit record, no activity entry (no work item, BD-001). From
    deploy-test on it carries the justification: ``justification`` (the step's own) or
    the version's."""
    given = justification if justification is not None else row.justification
    if given is not None:
        payload = {**payload, "justification": given}
    emit(
        session,
        event_type=event_type,
        aggregate_type="config_version",
        aggregate_id=f"{row.domain.value}:{row.version}",
        actor_id=principal.user_id,
        payload=payload,
    )


async def _verified_files(repository: ContentRepository, row: db.ConfigVersion) -> DomainFiles:
    """The version's files read again from its commit, hashed and compared (CF-T9)."""
    try:
        files = (
            content.baseline_files(row.domain)
            if row.commit_sha is None
            else await content.files_at(repository, row.domain, row.commit_sha)
        )
    except RepositoryError:
        raise store.conflict(
            "The content repository cannot be read", "repository_unavailable"
        ) from None
    if files.content_sha256 != row.content_sha256:
        raise store.conflict("The files at the commit do not match the version", "hash_mismatch")
    return files


async def _suites_of(
    repository: ContentRepository, row: db.ConfigVersion | None, domain: ConfigDomainId
) -> SuiteSet:
    """The access suite of a version; empty for none, for the baseline and for an
    unreadable set (the suites of PROD are what a candidate may not remove)."""
    if row is None or row.commit_sha is None:
        return SuiteSet(domain)
    try:
        files = await content.files_at(repository, row.domain, row.commit_sha)
    except RepositoryError:
        return SuiteSet(domain)
    if files.content_sha256 != row.content_sha256:
        return SuiteSet(domain)
    return validation.suites_or_empty(files.suites, domain)


async def _suites_strict(
    repository: ContentRepository, row: db.ConfigVersion | None, domain: ConfigDomainId
) -> SuiteSet | None:
    """The access suite of a version for the gate, fail closed: empty for none and for
    the baseline, ``None`` when its files cannot be read or no longer hash the same."""
    if row is None or row.commit_sha is None:
        return SuiteSet(domain)
    try:
        files = await content.files_at(repository, row.domain, row.commit_sha)
    except RepositoryError:
        return None
    if files.content_sha256 != row.content_sha256:
        return None
    return validation.suites_or_empty(files.suites, domain)


async def _against_current_prod(
    repository: ContentRepository, row: db.ConfigVersion, prod: db.ConfigVersion | None
) -> SuiteDiff | None:
    """The version's suite compared with the suite of the version PROD runs **now**, not
    the PROD of the run's time: a case added by a later promotion counts as removed
    (CF-T4). ``None`` when either suite cannot be read (the gate then has no run)."""
    mine = await _suites_strict(repository, row, row.domain)
    other = None if prod is None or prod.id == row.id else prod
    theirs = await _suites_strict(repository, other, row.domain)
    if mine is None or theirs is None:
        return None
    return spec_for(row.domain).compare_suites(theirs, mine)


async def _processes(
    session: AsyncSession, domain: ConfigDomainId, now: datetime
) -> list[db.ConfigLoad]:
    rows = await session.scalars(
        select(db.ConfigLoad)
        .where(db.ConfigLoad.domain == domain)
        .order_by(db.ConfigLoad.last_seen_at.desc())
        .limit(500)
    )
    latest: dict[str, db.ConfigLoad] = {}
    for row in rows:
        latest.setdefault(row.process_instance, row)
    return list(latest.values())[:200]


async def domain_view(session: AsyncSession, domain: ConfigDomainId, now: datetime) -> ConfigDomain:
    prod = await store.prod_row(session, domain)
    in_test = await store.in_test_row(session, domain)
    numbers = await store.numbers(session, domain)
    loads = await _processes(session, domain, now)
    recent = [
        load
        for load in loads
        if (now - load.last_seen_at).total_seconds() <= PROCESS_WINDOW_SECONDS
    ]
    loaded_by = sum(
        1
        for load in recent
        if prod is not None and load.version_id == prod.id and load.status.value == "loaded"
    )
    rollback = None
    if prod is not None and prod.status is ConfigVersionStatus.DEGRADED:
        activation = await store.activation_of_version(session, prod)
        if (
            activation is not None
            and activation.from_version_id is not None
            and prod.restore_previous is RestorePrevious.ALLOWED
        ):
            rollback = numbers.get(activation.from_version_id)
    upgrade = await session.scalar(
        select(db.ConfigVersion.id)
        .where(
            db.ConfigVersion.domain == domain,
            db.ConfigVersion.origin == ConfigVersionOrigin.UPGRADE,
            db.ConfigVersion.status.in_(
                [ConfigVersionStatus.VALIDATED, ConfigVersionStatus.IN_TEST]
            ),
        )
        .limit(1)
    )
    return ConfigDomain(
        domain=domain,
        prod=None if prod is None else ref_of(prod),
        test=None if in_test is None else ref_of(in_test),
        rollback_version=rollback,
        loads=[load_of(load, numbers[load.version_id]) for load in loads],
        processes=len(recent),
        loaded_by=loaded_by,
        upgrade_pending=upgrade is not None,
    )


async def list_domains(
    session: AsyncSession, principal: Principal, settings: ConfigApiSettings, now: datetime
) -> list[ConfigDomain]:
    """Every domain with a version (RBAC always). A later domain whose first activation is
    held (``holds``: an installation's own values, FT-040) has none yet and is not listed:
    its sources of before decide, and there is nothing to deploy against."""
    _require(principal, ConfigAction.READ, settings)
    return [
        await domain_view(session, domain, now)
        for domain in ConfigDomainId
        if domain is ConfigDomainId.RBAC or await store.last_number(session, domain) > 0
    ]


def _encode(number: int) -> str:
    return base64.urlsafe_b64encode(f"v{number}".encode()).decode().rstrip("=")


def _decode(cursor: str | None) -> int | None:
    if cursor is None:
        return None
    try:
        raw = base64.urlsafe_b64decode((cursor + "=" * (-len(cursor) % 4)).encode()).decode()
        if not raw.startswith("v") or not raw[1:].isdigit():
            raise ValueError(raw)
        return int(raw[1:])
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise ApiError(
            422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"}
        ) from None


async def list_versions(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    query: ConfigVersionQuery,
) -> Page[ConfigVersion]:
    _require_read(principal, settings, domain)
    statement = select(db.ConfigVersion).where(db.ConfigVersion.domain == domain)
    if query.status is not None:
        statement = statement.where(db.ConfigVersion.status == query.status)
    after = _decode(query.cursor)
    if after is not None:
        statement = statement.where(db.ConfigVersion.version < after)
    rows = list(
        await session.scalars(
            statement.order_by(db.ConfigVersion.version.desc()).limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    return Page[ConfigVersion](
        items=[version_of(r) for r in rows],
        next_cursor=_encode(rows[-1].version) if more and rows else None,
    )


async def _checks(session: AsyncSession, row: db.ConfigVersion) -> list[db.ConfigCheck]:
    found = await session.scalars(
        select(db.ConfigCheck)
        .where(db.ConfigCheck.version_id == row.id)
        .order_by(db.ConfigCheck.checked_at.desc())
    )
    latest: dict[ConfigCheckKind, db.ConfigCheck] = {}
    for check in found:
        latest.setdefault(check.kind, check)
    return [latest[k] for k in ConfigCheckKind if k in latest]


async def get_version(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    repository: ContentRepository,
) -> ConfigVersionDetail:
    """One version with its documents, compiled value and checks. A version whose files
    cannot be verified stays readable; its documents are not shown unverified."""
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    try:
        documents = (await _verified_files(repository, row)).contract_documents()
    except ApiError:
        documents = []
    return ConfigVersionDetail(
        version=version_of(row),
        documents=documents,
        compiled=_compiled_json(row),
        checks=[check_of(c) for c in await _checks(session, row)],
    )


def _compiled_json(row: db.ConfigVersion) -> dict[str, JsonValue] | None:
    text = compiled_text(row)
    if text is None:
        return None
    loaded: dict[str, JsonValue] = json.loads(text)
    return loaded


def _compiled_or_conflict(row: db.ConfigVersion) -> CompiledValue:
    if row.compiled is None:
        raise store.conflict("The version did not compile", "not_compiled")
    return store.value_of(row)


async def get_diff(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    query: ConfigDiffQuery,
    repository: ContentRepository,
) -> ConfigDiff:
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    if query.against == "prod":
        other = await store.prod_row(session, domain)
        if other is None:
            raise store.conflict("No version runs in PROD", "no_prod_version")
    else:
        other = await store.version_row(session, domain, int(query.against))
    if other.version == row.version:
        raise store.conflict("A diff compares two versions", "same_version")
    lines = spec_for(domain).structural_diff(
        _compiled_or_conflict(other), _compiled_or_conflict(row)
    )
    texts: list[ConfigTextDiff] = []
    try:
        before = (await _verified_files(repository, other)).files
        after = (await _verified_files(repository, row)).files
    except ApiError:
        before, after = {}, {}
    for path in sorted({*before, *after}):
        old = before.get(path, b"").decode("utf-8", errors="replace").splitlines(keepends=True)
        new = after.get(path, b"").decode("utf-8", errors="replace").splitlines(keepends=True)
        if old == new:
            continue
        diff = "".join(
            difflib.unified_diff(old, new, f"v{other.version}/{path}", f"v{row.version}/{path}")
        )
        texts.append(ConfigTextDiff(path=path, unified_diff=diff[: 2 * 256 * 1024]))
    return ConfigDiff(
        domain=domain,
        version=row.version,
        against_version=other.version,
        lines=lines,
        text=texts[:100],
    )


async def _known_users(session: AsyncSession, logins: set[str]) -> set[str]:
    if not logins:
        return set()
    return set(await session.scalars(select(db.User.id).where(db.User.id.in_(logins))))


@dataclass
class _Authors:
    """Commit → mapped KNOTS login (or ``knots`` for a release's migration), else None."""

    session: AsyncSession
    domains: frozenset[str]
    mapped: dict[str, str | None]

    async def add(self, commits: list[Commit]) -> None:
        missing = [c for c in commits if c.sha not in self.mapped]
        logins = {c.sha: author_login(c.author_email, self.domains) for c in missing}
        users = await _known_users(self.session, {lo for lo in logins.values() if lo is not None})
        for sha, login in logins.items():
            known = login is not None and (login in users or login == KNOTS_AUTHOR)
            self.mapped[sha] = login if known else None

    async def contributors(
        self,
        repository: ContentRepository,
        sha: str,
        prod_commit: str | None,
        folder: str,
    ) -> tuple[list[str], bool]:
        """Authors of every commit of ``folder`` reachable from ``sha`` and not from the
        PROD commit (ancestry, full history: a side branch merged after PROD counts,
        whatever its date), and whether one is unmapped. Without a PROD commit that is an
        ancestor, every commit counts (fail closed, four-eyes)."""
        try:
            commits = await asyncio.to_thread(
                repository.contributing_commits, sha, prod_commit, folder
            )
        except RepositoryError:
            raise ApiError(
                503, ErrorCode.INTERNAL, "The content repository is not available"
            ) from None
        await self.add(commits)
        found: set[str] = set()
        unmapped = False
        for commit in commits:
            login = self.mapped[commit.sha]
            if login is None:
                unmapped = True
            else:
                found.add(login)
        return sorted(found), unmapped


async def _record_validation(
    session: AsyncSession,
    row: db.ConfigVersion,
    result: validation.Validation,
    files: DomainFiles,
    requested_by: str,
    now: datetime,
) -> None:
    for check in result.checks:
        session.add(
            db.ConfigCheck(
                version_id=row.id,
                kind=check.kind,
                passed=check.passed,
                compiled_sha256=check.compiled_sha256,
                failures=[f.model_dump(mode="json", by_alias=True) for f in check.failures],
                failure_count=check.failure_count,
                checked_at=now,
            )
        )
    if result.compiled is not None:
        row.compiled = store.stored(result.compiled)
        row.compiled_sha256 = result.compiled.sha256()
        row.schema_version = 1
    row.status = result.status
    if result.suite is not None and result.compiled is not None:
        _add_test_run(session, row, result.suite, files, requested_by, now)
    await session.flush()


def _add_test_run(
    session: AsyncSession,
    row: db.ConfigVersion,
    outcome: validation.SuiteOutcome,
    files: DomainFiles,
    requested_by: str,
    now: datetime,
) -> db.AccessTestRun:
    if row.compiled_sha256 is None:
        msg = "a test run needs a compiled value"
        raise RuntimeError(msg)
    run = db.AccessTestRun(
        version_id=row.id,
        environment=AccessTestEnvironment.TEST,
        status=outcome.status,
        compiled_sha256=row.compiled_sha256,
        suite_sha256=files.suite_sha256,
        requested_by=requested_by,
        guardrail_decisions=outcome.guardrail_decisions,
        guardrail_failures=outcome.guardrail_failures,
        cases_total=outcome.cases_total,
        cases_passed=outcome.cases_passed,
        cases_failed=outcome.cases_failed,
        failed_case_ids=list(outcome.failed_case_ids),
        removed_case_ids=list(outcome.removed_case_ids),
        changed_case_ids=list(outcome.changed_case_ids),
        started_at=now,
        finished_at=now,
    )
    session.add(run)
    return run


def _unmapped(now: datetime) -> validation.Validation:
    """A version that contains a commit of an author who maps to no KNOTS user: invalid,
    so nobody can promote content whose author four-eyes cannot check (as flows' ``?``)."""
    return validation.Validation(
        None,
        (
            ConfigCheck(
                kind=ConfigCheckKind.SCHEMA,
                passed=False,
                failures=[ConfigFailure(path="commit.author", reason=UNMAPPED_AUTHOR)],
                failure_count=1,
                checked_at=now,
            ),
        ),
    )


async def _baseline_content(session: AsyncSession, domain: ConfigDomainId) -> str | None:
    """``content_sha256`` of the domain's shipped baseline (version 1), if activated."""
    return await session.scalar(
        select(db.ConfigVersion.content_sha256)
        .where(
            db.ConfigVersion.domain == domain,
            db.ConfigVersion.origin == ConfigVersionOrigin.BASELINE,
        )
        .order_by(db.ConfigVersion.version)
        .limit(1)
    )


async def sync(
    session: AsyncSession,
    principal: Principal,
    repository: ContentRepository,
    flows: FlowApiSettings,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    now: datetime,
) -> ConfigSyncResult:
    """Register every new commit that changes ``config/<domain>/`` as a version and
    validate it at once: ``validated`` or ``invalid`` with paths and case ids.

    The shipped baseline committed to the repository (ADR 0017 section 4, step 4) is
    exactly the files of version 1, so it is version 1 in git, the parent the first change
    is diffed against, never a version of its own. That holds only before any other
    commit: a later return to the same files is a change."""
    _require(principal, ConfigAction.SYNC, settings)
    locked = await session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": SYNC_LOCK})
    if not locked:
        raise store.conflict("A sync is running", "sync_running")
    try:
        head = await asyncio.to_thread(repository.head)
        commits = await asyncio.to_thread(repository.path_commits, content.folder(domain))
    except RepositoryError:
        raise ApiError(503, ErrorCode.INTERNAL, "The content repository is not available") from None
    await ensure_caller(session, principal)
    known = set(
        await session.scalars(
            select(db.ConfigVersion.commit_sha).where(db.ConfigVersion.domain == domain)
        )
    )
    authors = _Authors(session, flows.author_domains, {})
    await authors.add(commits)
    mapped = authors.mapped
    prod = await store.prod_row(session, domain)
    prod_commit = None if prod is None else prod.commit_sha
    prod_suites = await _suites_of(repository, prod, domain)
    number = await store.last_number(session, domain)
    baseline_sha256 = await _baseline_content(session, domain)
    registered: list[tuple[db.ConfigVersion, validation.Validation]] = []
    baseline_commits: list[JsonValue] = []
    skipped = 0
    leading = True
    for commit in commits:
        if commit.sha in known:
            leading = False
            continue
        author = mapped[commit.sha]
        if author is None:
            skipped += 1
            leading = False
            continue
        try:
            files = await content.files_at(repository, domain, commit.sha)
        except RepositoryError:
            raise ApiError(
                503, ErrorCode.INTERNAL, "The content repository is not available"
            ) from None
        commits_the_shipped_baseline = leading and files.content_sha256 == baseline_sha256
        if commits_the_shipped_baseline:
            baseline_commits.append(commit.sha)
            continue
        leading = False
        contributors, unmapped = await authors.contributors(
            repository, commit.sha, prod_commit, content.folder(domain)
        )
        number += 1
        row = db.ConfigVersion(
            id=uuid.uuid4(),
            domain=domain,
            version=number,
            origin=(
                ConfigVersionOrigin.UPGRADE
                if author == KNOTS_AUTHOR
                else ConfigVersionOrigin.COMMIT
            ),
            commit_sha=commit.sha,
            content_sha256=files.content_sha256,
            status=ConfigVersionStatus.DRAFT,
            author_id=author,
            contributor_ids=contributors,
            committed_at=commit.committed_at,
            synced_at=now,
            emergency=False,
        )
        session.add(row)
        await session.flush()
        result = (
            _unmapped(now)
            if unmapped
            else await asyncio.to_thread(
                validation.validate, files.documents, files.suites, prod_suites, now, domain
            )
        )
        await _record_validation(session, row, result, files, principal.user_id, now)
        registered.append((row, result))
    refs = [ref_of(r) for r, _ in registered]
    validated: list[JsonValue] = [
        {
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
    emit(
        session,
        event_type=AUDIT_VERSIONS_SYNCED,
        aggregate_type="config_domain",
        aggregate_id=domain.value,
        actor_id=principal.user_id,
        payload={
            "domain": domain.value,
            "headCommitSha": head,
            "branch": repository.branch,
            "registered": validated,
            "upgradeProposed": [
                r.version for r, _ in registered if r.origin is ConfigVersionOrigin.UPGRADE
            ],
            "skippedCommits": skipped,
            "baselineCommits": baseline_commits,
        },
    )
    await session.flush()
    return ConfigSyncResult(domain=domain, synced_at=now, head_commit_sha=head, registered=refs)


async def start_test_run(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    body: AccessTestRunCreate,
    repository: ContentRepository,
    now: datetime,
) -> AccessTestRun:
    """Run both suites again on a compiled version, against today's PROD suite."""
    _require(principal, ConfigAction.TEST_RUN, settings)
    row = await store.version_row(session, domain, number, lock=True)
    if row.compiled_sha256 is None or row.status not in COMPILED_STATUSES:
        raise store.conflict("The version did not compile", "not_validated")
    if body.compiled_sha256 != row.compiled_sha256:
        raise store.conflict("The version has another compiled value", "hash_mismatch")
    compiled = store.value_of(row)
    files = await _verified_files(repository, row)
    prod = await store.prod_row(session, domain)
    other = None if prod is None or prod.id == row.id else prod
    prod_suites = await _suites_of(repository, other, domain)
    _, _, outcome, _ = await asyncio.to_thread(
        validation.run_both, compiled, files.suites, prod_suites, now, domain
    )
    await ensure_caller(session, principal)
    run = _add_test_run(session, row, outcome, files, principal.user_id, now)
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_ACCESS_TESTS_RUN,
        row,
        _payload(
            row,
            runId=str(run.id),
            status=outcome.status.value,
            guardrailDecisions=outcome.guardrail_decisions,
            guardrailFailures=outcome.guardrail_failures,
            casesTotal=outcome.cases_total,
            casesFailed=outcome.cases_failed,
            failedCaseIds=list(outcome.failed_case_ids[:50]),
            removedCaseIds=list(outcome.removed_case_ids[:50]),
            changedCaseIds=list(outcome.changed_case_ids[:50]),
        ),
    )
    await session.flush()
    return test_run_of(run, row.version, row)


async def list_test_runs(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
) -> list[AccessTestRun]:
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    runs = await session.scalars(
        select(db.AccessTestRun)
        .where(db.AccessTestRun.version_id == row.id)
        .order_by(db.AccessTestRun.started_at.desc(), db.AccessTestRun.id.desc())
        .limit(200)
    )
    return [test_run_of(r, row.version, row) for r in runs]


async def _compute_impact(
    session: AsyncSession,
    row: db.ConfigVersion,
    prod: db.ConfigVersion,
    now: datetime,
    repository: ContentRepository,
) -> AccessImpact:
    """The impact report of ``row`` against PROD, stored. Next to the structural diff:

    - ``detection`` (FT-030, ADR 0025 S1): the standing rules over 30 days of stored
      signals, and the active suppressions the candidate puts outside its guardrails;
    - ``response`` (FT-093): what the candidate's values would do differently over the
      stored playbook runs of the last 30 days;
    - ``lint`` (AN-074): the shadow report, the candidate's rules over every content item
      in PROD.

    Fail closed: a shadow report that cannot list every content item, and an access report
    that cannot list every gainer (CF-T1), are never stored, so the gate has no report to
    count and stays shut."""
    report_id = uuid.uuid4()
    spec = spec_for(row.domain)
    if not spec.people_impact:
        before_value, after_value = store.value_of(prod), store.value_of(row)
        extra: list[ImpactDiffLine] = []
        coverage: ShadowCoverage | None = None
        if row.domain is ConfigDomainId.DETECTION:
            extra = await suppression_impact.detection_lines(
                session,
                detection_value(before_value),
                detection_value(after_value),
                now,
                max_rows=SuppressionApiSettings().preview_max_rows,
            )
        elif row.domain is ConfigDomainId.RESPONSE:
            extra = await response_impact.response_lines(
                session, response_value(before_value), response_value(after_value), now
            )
        elif row.domain is ConfigDomainId.LINT:
            try:
                extra, coverage = await lint_impact.lint_lines(
                    session,
                    lint_value(before_value),
                    lint_value(after_value),
                    repository=repository,
                    folders=_shipped_folders(),
                )
            except lint_impact.LintShadowError as refused:
                raise store.conflict(
                    "The shadow report cannot list every content item in PROD", refused.reason
                ) from None
        report = diff_report(
            spec,
            impact_id=str(report_id),
            version=row.version,
            against_version=prod.version,
            before=before_value,
            after=after_value,
            now=now,
            extra_lines=extra,
            shadow_coverage=coverage,
        )
        return await _store_impact(session, row, prod, report, now)
    before, after = store.compiled_of(prod), store.compiled_of(row)
    synced = await store.latest_directory_sync(session) or now
    try:
        report = await access_simulation.compute_impact(
            session,
            impact_id=str(report_id),
            domain=row.domain,
            version=row.version,
            against_version=prod.version,
            before=before,
            after=after,
            directory_synced_at=synced,
            now=now,
        )
    except impact.ImpactTooLargeError as refused:
        raise store.conflict(
            "The impact report cannot list every gainer", "impact_too_large", check=str(refused)
        ) from None
    return await _store_impact(session, row, prod, report, now)


async def _store_impact(
    session: AsyncSession,
    row: db.ConfigVersion,
    prod: db.ConfigVersion,
    report: AccessImpact,
    now: datetime,
) -> AccessImpact:
    session.add(
        db.AccessImpact(
            id=uuid.UUID(report.id),
            version_id=row.id,
            against_version_id=prod.id,
            directory_synced_at=report.directory_synced_at,
            computed_at=now,
            report=report.model_dump(mode="json", by_alias=True),
            report_sha256=report.report_sha256,
            people_gaining=report.totals.people_gaining,
            people_losing=report.totals.people_losing,
            wider=report.wider,
            narrower=report.narrower,
        )
    )
    row.wider, row.narrower = report.wider, report.narrower
    await session.flush()
    return report


async def _abort_shadow(session: AsyncSession, row: db.ConfigVersion, now: datetime) -> None:
    await session.execute(
        update(db.ConfigShadowEvaluation)
        .where(
            db.ConfigShadowEvaluation.version_id == row.id,
            db.ConfigShadowEvaluation.status == ShadowEvaluationStatus.RUNNING,
        )
        .values(status=ShadowEvaluationStatus.ABORTED, ended_at=now)
        .execution_options(synchronize_session=False)
    )


def _start_shadow(
    session: AsyncSession, row: db.ConfigVersion, prod: db.ConfigVersion, now: datetime
) -> db.ConfigShadowEvaluation:
    """The running shadow evaluation of a candidate against PROD. The loader of every
    process (CF-021) adds its counts; an evaluation ends when the window closes, when the
    candidate leaves TEST or when PROD changes (``aborted``)."""
    evaluation = db.ConfigShadowEvaluation(
        id=uuid.uuid4(),
        version_id=row.id,
        prod_version_id=prod.id,
        status=ShadowEvaluationStatus.RUNNING,
        started_at=now,
        same=0,
        newly_allowed=0,
        newly_denied=0,
        breakdown=[],
    )
    session.add(evaluation)
    return evaluation


async def deploy(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    body: ConfigDeploy,
    repository: ContentRepository,
    now: datetime,
) -> ConfigVersion:
    """``validated`` → ``in_test`` with the justification; starts the shadow evaluation
    and computes the impact report. Any platform admin, the author included."""
    _require(principal, ConfigAction.DEPLOY, settings)
    prod = await store.prod_row(session, domain, lock=True)
    row = await store.version_row(session, domain, number, lock=True)
    if row.status is not ConfigVersionStatus.VALIDATED:
        raise store.conflict(
            "Only a validated version is deployed to TEST", "not_validated", status=row.status.value
        )
    if body.commit_sha != row.commit_sha:
        raise store.conflict("The version has another commit", "stale_commit")
    if prod is None:
        raise store.conflict("No version runs in PROD", "no_prod_version")
    await _verified_files(repository, row)
    store.value_of(row)
    await ensure_caller(session, principal)
    previous = await store.in_test_row(session, domain, lock=True)
    if previous is not None:
        await _abort_shadow(session, previous, now)
        previous.status = ConfigVersionStatus.VALIDATED
        previous.deployed_by, previous.deployed_at, previous.justification = None, None, None
        await session.flush()
    row.status = ConfigVersionStatus.IN_TEST
    row.deployed_by, row.deployed_at = principal.user_id, now
    row.justification = body.justification
    await session.flush()
    evaluation = _start_shadow(session, row, prod, now) if spec_for(domain).shadow is None else None
    report = await _compute_impact(session, row, prod, now, repository)
    _emit(
        session,
        principal,
        AUDIT_DEPLOYED_TO_TEST,
        row,
        _payload(
            row,
            note=body.note,
            againstVersion=prod.version,
            replacedVersion=None if previous is None else previous.version,
            shadowEvaluationId=None if evaluation is None else str(evaluation.id),
            impactId=report.id,
            impactSha256=report.report_sha256,
            peopleGaining=report.totals.people_gaining,
            peopleLosing=report.totals.people_losing,
            wider=report.wider,
            narrower=report.narrower,
        ),
    )
    await session.flush()
    return version_of(row)


async def list_shadow(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
) -> list[ShadowEvaluation]:
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    numbers = await store.numbers(session, domain)
    found = await session.scalars(
        select(db.ConfigShadowEvaluation)
        .where(db.ConfigShadowEvaluation.version_id == row.id)
        .order_by(db.ConfigShadowEvaluation.started_at.desc())
        .limit(200)
    )
    return [shadow_of(s, row, numbers) for s in found]


async def get_impact(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
) -> AccessImpact:
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    found = await store.latest_impact(session, row)
    if found is None:
        raise store.conflict("No impact report yet", ConfigGateRefusal.IMPACT_MISSING.value)
    return access_simulation.impact_for(principal, AccessImpact.model_validate(found.report))


async def compute_impact(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    now: datetime,
    repository: ContentRepository,
) -> AccessImpact:
    """The impact report of the version in TEST again (after a directory sync, or when
    PROD changed under it)."""
    _require(principal, ConfigAction.DEPLOY, settings)
    prod = await store.prod_row(session, domain, lock=True)
    row = await store.version_row(session, domain, number, lock=True)
    if row.status is not ConfigVersionStatus.IN_TEST:
        raise store.conflict("Only the version in TEST has an impact report", "not_in_test")
    if prod is None:
        raise store.conflict("No version runs in PROD", "no_prod_version")
    await ensure_caller(session, principal)
    report = await _compute_impact(session, row, prod, now, repository)
    _emit(
        session,
        principal,
        AUDIT_IMPACT_COMPUTED,
        row,
        _payload(
            row,
            againstVersion=prod.version,
            impactId=report.id,
            impactSha256=report.report_sha256,
            peopleGaining=report.totals.people_gaining,
            peopleLosing=report.totals.people_losing,
            wider=report.wider,
            narrower=report.narrower,
        ),
    )
    await session.flush()
    return access_simulation.impact_for(principal, report)


def _shipped_folders() -> lint_impact.Folders:
    """The release's folders a baseline version's content is read from (AN-074)."""
    runtime = RuntimeSettings()
    return lint_impact.Folders(runtime.connector_baseline_dir, runtime.notebooks_baseline_dir)


async def _current_content_digest(
    session: AsyncSession, row: db.ConfigVersion, repository: ContentRepository
) -> str | None:
    """``lint`` (AN-074): PROD's content set read again for the gate; ``None`` for every
    other domain. A set that cannot be read refuses the gate (409), never passes it."""
    if row.domain is not ConfigDomainId.LINT:
        return None
    try:
        return await lint_impact.current_digest(session, repository, _shipped_folders())
    except lint_impact.LintShadowError as refused:
        raise store.conflict(
            "The content set in PROD cannot be read for the shadow report", refused.reason
        ) from None


def _impact_facts(
    found: db.AccessImpact | None, numbers: dict[uuid.UUID, int]
) -> ImpactFacts | None:
    if found is None:
        return None
    report = AccessImpact.model_validate(found.report)
    coverage = report.shadow_coverage
    return ImpactFacts(
        sha256=found.report_sha256,
        against_version=numbers[found.against_version_id],
        directory_synced_at=found.directory_synced_at,
        gainers=impact.gainers(report),
        losers=impact.losers(report),
        wider=found.wider,
        narrower=found.narrower,
        content_digest=None if coverage is None else coverage.content_digest,
    )


async def _owner_approvals(
    session: AsyncSession, row: db.ConfigVersion
) -> tuple[list[db.Approval], tuple[OwnerApprovalFacts, ...]]:
    """Owner approvals of the version. Each binds to the version's compiled hash (written
    once) and to the impact report that was the latest when it was given (CF-T15): a new
    report with another hash needs a new approval."""
    rows = list(
        await session.scalars(
            select(db.Approval)
            .where(
                db.Approval.subject_type == ApprovalSubjectType.CONFIG_VERSION,
                db.Approval.subject_id == str(row.id),
            )
            .order_by(db.Approval.decided_at)
        )
    )
    facts: list[OwnerApprovalFacts] = []
    for approval in rows:
        if approval.decided_at is None or approval.approver_id is None:
            continue
        seen = await store.latest_impact(session, row, at=approval.decided_at)
        facts.append(
            OwnerApprovalFacts(
                approval_id=str(approval.id),
                approver_id=approval.approver_id,
                approver_roles=owner_roles(row.domain),
                approver_in_owner_group=True,
                compiled_sha256=row.compiled_sha256 or "",
                impact_sha256="" if seen is None else seen.report_sha256,
                approved=approval.decision is ApprovalDecision.APPROVE,
            )
        )
    return rows, tuple(facts)


async def _facts(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    row: db.ConfigVersion,
    repository: ContentRepository,
    now: datetime,
) -> ConfigVersionFacts:
    """What the promotion gate decides on. The latest suite run's own cases decide pass
    and fail; which PROD cases are removed or changed is compared with today's PROD, never
    the PROD of the run's time. A domain without people reads no directory, so a sign-in
    never makes its report stale."""
    numbers = await store.numbers(session, row.domain)
    prod = await store.prod_row(session, row.domain)
    run = await session.scalar(
        select(db.AccessTestRun)
        .where(
            db.AccessTestRun.version_id == row.id,
            db.AccessTestRun.environment == AccessTestEnvironment.TEST,
            db.AccessTestRun.finished_at.is_not(None),
        )
        .order_by(db.AccessTestRun.finished_at.desc(), db.AccessTestRun.started_at.desc())
        .limit(1)
    )
    suite_run = None
    comparison = None if run is None else await _against_current_prod(repository, row, prod)
    if run is not None and comparison is not None:
        suite_run = SuiteRunFacts(
            compiled_sha256=run.compiled_sha256,
            guardrails_passed=run.guardrail_failures == 0 and run.status.value != "error",
            cases_failed=tuple(run.failed_case_ids),
            cases_removed=comparison.removed_case_ids,
            cases_changed=comparison.changed_case_ids,
        )
    shadows = await session.scalars(
        select(db.ConfigShadowEvaluation).where(db.ConfigShadowEvaluation.version_id == row.id)
    )
    shadow = tuple(
        ShadowFacts(
            evaluation_id=str(s.id),
            candidate_version=row.version,
            prod_version=numbers[s.prod_version_id],
            status=s.status,
            hours=((s.ended_at or now) - s.started_at).total_seconds() / 3600,
            decisions=s.same + s.newly_allowed + s.newly_denied,
        )
        for s in shadows
    )
    _, approvals = await _owner_approvals(session, row)
    spec = spec_for(row.domain)
    return ConfigVersionFacts(
        domain=row.domain,
        version=row.version,
        commit_sha=row.commit_sha or "",
        compiled_sha256=row.compiled_sha256 or "",
        status=row.status,
        author_id=row.author_id,
        contributor_ids=frozenset(row.contributor_ids),
        deployed_by=row.deployed_by,
        prod_version=None if prod is None else prod.version,
        suite_run=suite_run,
        shadow=shadow,
        impact=_impact_facts(await store.latest_impact(session, row), numbers),
        latest_directory_sync=(
            await store.latest_directory_sync(session) if spec.people_impact else None
        ),
        owner_approvals=approvals,
        justification=row.justification,
        shadow_min_hours=settings.shadow_min_hours,
        shadow_min_decisions=settings.shadow_min_decisions,
        shadow_not_applicable=None if spec.shadow is None else spec.shadow.reason,
        owner_approves_every_change=spec.owner_approves_every_change,
        current_content_digest=await _current_content_digest(session, row, repository),
    )


def _gate_row(row: db.ConfigVersion) -> None:
    if row.commit_sha is None or row.compiled_sha256 is None:
        raise store.conflict(
            "The version has no gate: it did not compile or is the baseline", "not_validated"
        )


async def promotion_gate(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> ConfigPromotionGate:
    """The checklist for the caller, before they confirm anything: every completed shadow
    evaluation counts as reviewed and no hash is compared yet."""
    _require_read(principal, settings, domain)
    row = await store.version_row(session, domain, number)
    _gate_row(row)
    facts = await _facts(session, principal, settings, row, repository, now)
    return config_promotion_allowed(principal, facts).to_contract(now)


async def approve_owner(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    body: ConfigOwnerApprove,
    now: datetime,
) -> Approval:
    """The owner team's approval of a version that widens (C1): an active ``approver`` of
    ``VIBESOAR_CONFIG_OWNER_GROUP`` (for ``detection`` a ``soc_lead`` of
    ``VIBESOAR_CONFIG_DETECTION_OWNER_GROUP``, ADR 0025 Q1; for ``response`` one of
    ``VIBESOAR_CONFIG_RESPONSE_OWNER_GROUP``, FT-031) who is not the author, a contributor
    or the deployer, and gains nothing. Bound to the compiled hash and the impact report it
    saw."""
    owner = owner_for(settings, domain)
    if not rules.owner_approver(principal, owner.group, owner.role):
        raise store.forbidden("no_rule")
    row = await store.version_row(session, domain, number, lock=True)
    if row.status is not ConfigVersionStatus.IN_TEST:
        raise store.conflict("Only the version in TEST is approved", "not_in_test")
    if body.compiled_sha256 != row.compiled_sha256:
        raise store.conflict("The version has another compiled value", "hash_mismatch")
    found = await store.latest_impact(session, row)
    if found is None:
        raise store.conflict("No impact report yet", ConfigGateRefusal.IMPACT_MISSING.value)
    if body.impact_sha256 != found.report_sha256:
        raise store.conflict(
            "The impact report changed; review the latest one",
            ConfigGateRefusal.IMPACT_NOT_REVIEWED.value,
        )
    if principal.user_id == row.author_id or principal.user_id in row.contributor_ids:
        raise store.forbidden(ConfigGateRefusal.OWNER_IS_AUTHOR.value)
    if principal.user_id == row.deployed_by:
        raise store.forbidden(ConfigGateRefusal.OWN_DEPLOYMENT.value)
    report = AccessImpact.model_validate(found.report)
    if principal.user_id in impact.gainers(report):
        raise store.forbidden(ConfigGateRefusal.OWNER_IS_GAINER.value)
    existing, _ = await _owner_approvals(session, row)
    if any(
        a.approver_id == principal.user_id
        and a.decided_at is not None
        and a.decided_at >= found.computed_at
        for a in existing
    ):
        raise store.conflict("You approved this report already", "already_approved")
    if row.deployed_by is None:
        raise store.conflict("Only the version in TEST is approved", "not_in_test")
    await ensure_caller(session, principal)
    approval = db.Approval(
        id=uuid.uuid4(),
        subject_type=ApprovalSubjectType.CONFIG_VERSION,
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
    _emit(
        session,
        principal,
        AUDIT_OWNER_APPROVED,
        row,
        _payload(
            row,
            approvalId=str(approval.id),
            ownerGroup=owner.group,
            impactSha256=found.report_sha256,
            note=body.note,
        ),
    )
    await session.flush()
    return approval_of(approval)


async def promote(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    body: ConfigPromote,
    repository: ContentRepository,
    now: datetime,
) -> ConfigVersion:
    """TEST → PROD through ``config_promotion_allowed``; the files are hashed again first.
    The previous PROD version is retired; one ``config_activations`` row is the switch.
    The SLA never allows more time than the reporting clock in force (FT-093)."""
    _require(principal, ConfigAction.PROMOTE, settings)
    prod = await store.prod_row(session, domain, lock=True)
    row = await store.version_row(session, domain, number, lock=True)
    _gate_row(row)
    await _verified_files(repository, row)
    facts = await _facts(session, principal, settings, row, repository, now)
    confirmed = PromoteConfirmation(
        commit_sha=body.commit_sha,
        compiled_sha256=body.compiled_sha256,
        impact_sha256=body.impact_sha256,
        reviewed_shadow_evaluation_ids=frozenset(body.reviewed_shadow_evaluation_ids),
        justification=body.justification,
        emergency=body.emergency,
    )
    gate = config_promotion_allowed(principal, facts, confirmed)
    if not gate.allowed:
        contract = gate.to_contract(now)
        details: dict[str, JsonValue] = {"gate": contract.model_dump(mode="json", by_alias=True)}
        personal = next((c.refusal for c in gate.checks if c.refusal in FOUR_EYES_REFUSALS), None)
        if personal is not None:
            raise ApiError(
                403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": personal.value, **details}
            )
        refusal = gate.refusal or ConfigGateRefusal.NO_RULE
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            f"Promotion refused: {refusal.value}",
            {"reason": refusal.value, **details},
        )
    if prod is None:
        raise store.conflict("No version runs in PROD", "no_prod_version")
    found = await store.latest_impact(session, row)
    if found is None:
        raise store.conflict("No impact report yet", ConfigGateRefusal.IMPACT_MISSING.value)
    await crossdomain.refuse_conflicts(session, domain, store.value_of(row))
    await ensure_caller(session, principal)
    await _abort_shadow(session, row, now)
    prod.status = ConfigVersionStatus.RETIRED
    await session.flush()
    row.status = ConfigVersionStatus.IN_PROD
    row.promoted_by, row.promoted_at = principal.user_id, now
    row.restore_previous = body.restore_previous
    row.wider, row.narrower = found.wider, found.narrower
    row.emergency = body.emergency
    await session.flush()
    activation = db.ConfigActivation(
        id=uuid.uuid4(),
        domain=domain,
        version_id=row.id,
        from_version_id=prod.id,
        kind=ConfigActivationKind.PROMOTE,
        activated_by=principal.user_id,
        activated_at=now,
    )
    session.add(activation)
    await session.flush()
    report = AccessImpact.model_validate(found.report)
    shadow = next(c for c in gate.checks if c.name is ConfigGateCheckName.SHADOW)
    owner = next(c for c in gate.checks if c.name is ConfigGateCheckName.OWNER_APPROVAL)
    reviewed: list[JsonValue] = [i for i in sorted(body.reviewed_shadow_evaluation_ids)]
    _emit(
        session,
        principal,
        AUDIT_PROMOTED_TO_PROD,
        row,
        _payload(
            row,
            activationId=str(activation.id),
            retiredVersion=prod.version,
            impactSha256=found.report_sha256,
            reviewedShadowEvaluationIds=reviewed,
            shadowHours=shadow.shadow_hours,
            shadowDecisions=shadow.shadow_decisions,
            shadowWaived=shadow.waived,
            ownerApprovalId=owner.approval_id,
            emergency=body.emergency,
            restorePrevious=body.restore_previous.value,
            peopleGaining=report.totals.people_gaining,
            peopleLosing=report.totals.people_losing,
            note=body.note,
        ),
        justification=body.justification,
    )
    await session.flush()
    return version_of(row)


async def mark_degraded(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    body: ConfigMarkDegraded,
    now: datetime,
) -> ConfigVersion:
    _require(principal, ConfigAction.MARK_DEGRADED, settings)
    row = await store.version_row(session, domain, number, lock=True)
    if row.status is ConfigVersionStatus.DEGRADED:
        raise store.conflict("The version is degraded already", "already_degraded")
    if row.status is not ConfigVersionStatus.IN_PROD:
        raise store.conflict("Only the version PROD runs is marked degraded", "not_in_prod")
    await ensure_caller(session, principal)
    row.status = ConfigVersionStatus.DEGRADED
    row.degraded_at = now
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_DEGRADED,
        row,
        _payload(row, reason=body.reason, source="person"),
    )
    await session.flush()
    return version_of(row)


async def rollback(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    body: ConfigRollback,
    repository: ContentRepository,
    now: datetime,
) -> ConfigDomain:
    """One click by any platform admin, without a second person, only from a degraded
    version to the immediately previous PROD version, only if that version passes today's
    guardrails and the pinned cases of the current suite, never past ``blocked``. A
    candidate in TEST starts a new evaluation: PROD changed under it."""
    _require(principal, ConfigAction.ROLLBACK, settings)
    prod = await store.prod_row(session, domain, lock=True)
    previous: db.ConfigVersion | None = None
    if prod is not None:
        activation = await store.activation_of_version(session, prod)
        if activation is not None and activation.from_version_id is not None:
            previous = await session.get(db.ConfigVersion, activation.from_version_id)
    today = validation.TodayCheck(False)
    if previous is not None and prod is not None and prod.status is ConfigVersionStatus.DEGRADED:
        stored_text = compiled_text(previous)
        if stored_text is not None and store.compiled_ok(previous):
            current = await _suites_of(repository, prod, domain)
            today = await asyncio.to_thread(validation.check_today, stored_text, current, domain)
    facts = RollbackFacts(
        prod_version=None if prod is None else prod.version,
        prod_status=None if prod is None else prod.status,
        previous_prod_version=None if previous is None else previous.version,
        restore_previous=None if prod is None else prod.restore_previous,
        previous_guardrails_passed=today.guardrails_passed,
        previous_pinned_failed=today.pinned_failed,
    )
    decision = config_rollback_allowed(
        principal, facts, from_version=body.from_version, to_version=body.to_version
    )
    if decision.refusal is not None:
        if decision.refusal is ConfigRollbackRefusal.NO_RULE:
            raise store.forbidden("no_rule")
        failed: list[JsonValue] = list(decision.failed_case_ids)
        raise store.conflict(
            f"Rollback refused: {decision.refusal.value}",
            decision.refusal.value,
            failedCaseIds=failed,
        )
    if prod is None or previous is None:
        raise store.conflict("Rollback refused", ConfigRollbackRefusal.NO_PREVIOUS_VERSION.value)
    await crossdomain.refuse_conflicts(session, domain, store.value_of(previous))
    await ensure_caller(session, principal)
    candidate = await store.in_test_row(session, domain, lock=True)
    prod.status = ConfigVersionStatus.RETIRED
    await session.flush()
    previous.status = ConfigVersionStatus.IN_PROD
    previous.restored_by, previous.restored_at = principal.user_id, now
    await session.flush()
    activation = db.ConfigActivation(
        id=uuid.uuid4(),
        domain=domain,
        version_id=previous.id,
        from_version_id=prod.id,
        kind=ConfigActivationKind.ROLLBACK,
        activated_by=principal.user_id,
        activated_at=now,
    )
    session.add(activation)
    if candidate is not None:
        await _abort_shadow(session, candidate, now)
        if spec_for(domain).shadow is None:
            _start_shadow(session, candidate, previous, now)
    await session.flush()
    _emit(
        session,
        principal,
        AUDIT_ROLLED_BACK,
        prod,
        _payload(
            prod,
            activationId=str(activation.id),
            fromVersion=prod.version,
            toVersion=previous.version,
            toCompiledSha256=previous.compiled_sha256,
            reason=body.reason,
        ),
    )
    await session.flush()
    return await domain_view(session, domain, now)


__all__ = [
    "approve_owner",
    "compute_impact",
    "deploy",
    "domain_view",
    "get_diff",
    "get_impact",
    "get_version",
    "list_domains",
    "list_shadow",
    "list_test_runs",
    "list_versions",
    "mark_degraded",
    "promote",
    "promotion_gate",
    "rollback",
    "start_test_run",
    "sync",
]
