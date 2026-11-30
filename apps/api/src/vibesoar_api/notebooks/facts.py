"""What the gate (``vibesoar_policy.notebooks.notebook_promotion_allowed``) needs to know
about one version, read from the tables and from git at the version's commit. Deny by
default: what cannot be read fails its check (an unreadable scenario set counts as none,
unreadable files are not promotable).

For every kind the version is also a flow version (``FlowVersionFacts``): its test, its
TEST run, the four eyes over the author, every contributor since PROD and the deployer.
A request notebook's test report is its newest finished test run (``connector_test_runs``,
written by the worker, NB-016); its TEST run is the newest finished run started after it
was deployed. Its compiled definition is a connector version (``ConnectorVersionFacts``),
read with CN-020's helpers; the version it is compared with is the notebook's own PROD
version, or for the first notebook of a source the source's connector definition in PROD
(ND13), so a generated notebook is shadowed against what runs today.
"""

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from knots.repository import ContentRepository, LocalGitRepository, RepositoryError
from knots.scenario import LoadedScenario, ScenarioError, parse_scenario
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import dependencies, validation
from vibesoar_api.connector_content import facts as connector_facts
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content.common import promotable
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.content_lint.engine import LintInput, notebook_inputs
from vibesoar_api.content_lint.facts import lint_facts
from vibesoar_api.flows import content_tests as flow_content
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import owners, views, waivers
from vibesoar_api.notebooks.content import NAMESPACES, NotebookAt, Snapshot, read_snapshot
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import (
    FlowNotebook,
    RequestNotebook,
    conflict,
    legacy_prod,
)
from vibesoar_connector_sdk.content import DefinitionRefusedError, verify_compiled
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry
from vibesoar_connector_sdk.content.notebooks import kinds_for, notebook_diff
from vibesoar_connector_sdk.plan import CompiledDefinition, SourcePlan
from vibesoar_contracts.connector_content import (
    CONNECTOR_IN_PROD_STATUSES,
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, Capability, Role
from vibesoar_contracts.flows import IN_PROD_STATUSES as FLOW_IN_PROD
from vibesoar_contracts.flows import FlowRunStatus, RunEnvironment
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_policy import (
    ContentTestFacts,
    FlowVersionFacts,
    ScenarioFacts,
    ScenarioRunFacts,
    ShadowRunFacts,
)
from vibesoar_policy.connectors import (
    AuthorScenario,
    CheckFacts,
    ConnectorScenarioRunFacts,
    ConnectorShadowRunFacts,
    ConnectorTestRunFacts,
    ConnectorVersionFacts,
    OwnerApprovalFacts,
)
from vibesoar_policy.notebooks import (
    EquivalenceRunFacts,
    NotebookDiffSummary,
    NotebookVersionFacts,
    OwnerTeamFacts,
    RequestShadowRunFacts,
)
from vibesoar_policy.roles import standing_roles

UNKNOWN_CONTRIBUTOR = "?"
"""A contributor whose commit address maps to no KNOTS user: blocks promotion."""
RELEASE_AUTHOR = "knots"
"""The author of a version a KNOTS release proposes (``sync.KNOTS_AUTHOR``, origin
``upgrade``)."""


def read_history(repository: ContentRepository, commit: str) -> Snapshot:
    """``capabilities/`` at the commit of a registered version: a version registered before
    FT-012's move holds its notebook at the flat path, and is read as it is (blocking)."""
    return read_snapshot(repository, commit, history=True)


async def snapshot(repository: ContentRepository, commit: str) -> Snapshot | None:
    """``capabilities/`` at the commit of a registered version (:func:`read_history`), or
    ``None`` when git cannot give it."""
    try:
        return await asyncio.to_thread(read_history, repository, commit)
    except RepositoryError:
        return None


def matches(at: NotebookAt | None, notebook_sha256: str, compiled_sha256: str | None) -> bool:
    """The files at the commit still give the registered version (no rewritten history)."""
    if at is None or at.sha256 != notebook_sha256:
        return False
    if compiled_sha256 is None:
        return True
    compiled = at.compilation.compilation if at.compilation is not None else None
    return compiled is not None and compiled.sha256 == compiled_sha256


async def version_files(
    repository: ContentRepository,
    capability: Capability,
    stem: str,
    commit: str,
    notebook_sha256: str,
    compiled_sha256: str | None = None,
) -> NotebookAt | None:
    found = await snapshot(repository, commit)
    at = None if found is None else found.notebook(capability, stem)
    return at if matches(at, notebook_sha256, compiled_sha256) else None


async def verified_files(
    repository: ContentRepository,
    capability: Capability,
    stem: str,
    commit: str,
    notebook_sha256: str,
    compiled_sha256: str | None = None,
) -> NotebookAt:
    """409 ``hash_mismatch`` when the files at the commit no longer give the version."""
    try:
        found = await asyncio.to_thread(read_history, repository, commit)
    except RepositoryError:
        raise conflict("The content repository cannot be read", "repository_unavailable") from None
    at = found.notebook(capability, stem)
    if at is None or not matches(at, notebook_sha256, compiled_sha256):
        raise conflict("The files at the commit do not match the version", "hash_mismatch")
    return at


async def history_scenario_ids(
    repository: ContentRepository, commit: str, folder: str, flow_id: str
) -> set[str] | None:
    """The scenario ids of a moved flow's version of ``flows/<id>/`` (its history), or
    ``None`` when they cannot be read (409 ``scenario_invalid`` counts as unreadable)."""
    if not isinstance(repository, LocalGitRepository):
        return None
    try:
        loaded = await flow_content.scenarios_at(repository, commit, folder, flow_id=flow_id)
    except ApiError:
        return None
    return {item.scenario.id for item in loaded}


class _Source:
    """``scenarios/<stem>/`` as ``knots.scenario`` reads a flow's ``scenarios/`` folder:
    ``flows/<flow id>/scenarios/<name>`` is ``scenarios/<stem>/<name>`` of the notebook
    (the folder only names the scenario's ``path``, which never leaves the gate)."""

    def __init__(self, files: dict[str, bytes], folder: str) -> None:
        self._files = files
        self._prefix = f"{folder}/scenarios/"

    def list(self, folder: str) -> list[str]:
        if f"{folder.rstrip('/')}/" != self._prefix:
            return []
        return sorted({path.split("/", 1)[0] for path in self._files})

    def read(self, path: str) -> bytes:
        relative = path.removeprefix(self._prefix)
        if relative == path or relative not in self._files:
            msg = f"{path}: missing"
            raise ScenarioError(msg)
        return self._files[relative]


def flow_scenarios(at: NotebookAt, flow_id: str) -> list[LoadedScenario] | None:
    """The notebook's flow scenarios (``scenarios/<stem>/<id>.yaml``) parsed as flow
    scenarios; ``None`` when one cannot be used (the gate counts none)."""
    folder = f"flows/{flow_id}"
    source = _Source(dict(at.scenarios), folder)
    try:
        return [
            parse_scenario(source, folder, name, flow_id=flow_id)
            for name in sorted(at.scenarios)
            if "/" not in name and name.endswith(".yaml")
        ]
    except (ScenarioError, ValueError):
        return None


async def _admins(session: AsyncSession, logins: set[str]) -> set[str]:
    """Standing platform admins (LV-040 RR-3): a role unconfirmed for 30 days no longer
    counts, so a former admin's commits are never an admin's."""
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


async def people(
    session: AsyncSession, author: str, contributors: list[str]
) -> tuple[bool, frozenset[str], bool]:
    everyone = set(contributors) | {author}
    admins = await _admins(session, everyone - {UNKNOWN_CONTRIBUTOR})
    return author in admins, frozenset(everyone), everyone <= admins


async def release_facts(session: AsyncSession, row: db.ConnectorVersion) -> tuple[bool, bool]:
    """``release`` and ``deployer_is_platform_admin`` of NB-025's four eyes: a version the
    KNOTS release proposed (origin ``upgrade``, author ``knots``) whose every other
    contributor is a standing platform admin, and whether its deployer to TEST is one. A
    personal commit in the range makes it no release: the author rule applies."""
    deployer = {row.deployed_by} if row.deployed_by is not None else set()
    others = set(row.contributor_ids) - {RELEASE_AUTHOR}
    admins = await _admins(session, (others | deployer) - {UNKNOWN_CONTRIBUTOR})
    release = (
        row.origin is ConnectorVersionOrigin.UPGRADE
        and row.author_id == RELEASE_AUTHOR
        and others <= admins
    )
    return release, bool(deployer) and deployer <= admins


async def _clean_flow_run(session: AsyncSession, row: db.FlowVersion) -> bool:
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


async def content_tests(
    session: AsyncSession,
    found: FlowNotebook,
    row: db.FlowVersion,
    at: NotebookAt | None,
    required_shadow_batches: int,
) -> ContentTestFacts:
    loaded = None if at is None else flow_scenarios(at, found.flow.id)
    scenarios = tuple(ScenarioFacts(s.scenario.id, s.scenario.sha256) for s in loaded or [])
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
    prod = found.prod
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
        prod_version=None if prod is None or prod.version == row.version else prod.version,
        required_shadow_batches=required_shadow_batches,
    )


async def flow_version_facts(
    session: AsyncSession,
    found: FlowNotebook,
    row: db.FlowVersion,
    at: NotebookAt | None,
    flows: FlowApiSettings,
) -> FlowVersionFacts:
    is_admin, contributors, all_admins = await people(
        session, row.author_id, list(row.contributor_ids)
    )
    return FlowVersionFacts(
        author_id=row.author_id,
        author_is_platform_admin=is_admin,
        status=row.status,
        commit_sha=row.commit_sha,
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        test_passed=row.test_passed,
        tests_run=row.tests_run or 0,
        tests_failed=row.tests_failed or 0,
        coverage_percent=None if row.coverage_percent is None else float(row.coverage_percent),
        contributor_ids=contributors,
        contributors_are_admins=all_admins,
        content_tests=await content_tests(session, found, row, at, flows.shadow_batches),
        deployed_by=row.deployed_by,
        clean_test_run=await _clean_flow_run(session, row),
    )


async def equivalence_runs(
    session: AsyncSession, capability: Capability
) -> tuple[EquivalenceRunFacts, ...]:
    rows = await session.scalars(
        select(db.GoldEquivalenceRunRow)
        .where(db.GoldEquivalenceRunRow.capability == capability)
        .order_by(db.GoldEquivalenceRunRow.ended_at.desc())
        .limit(50)
    )
    return tuple(
        EquivalenceRunFacts(
            run_id=str(r.id),
            capability=r.capability,
            gold_version=r.gold_version,
            status=r.status,
            requested_by=r.requested_by,
            ended_at=r.ended_at,
        )
        for r in rows
    )


async def flow_notebook_facts(
    session: AsyncSession,
    found: FlowNotebook,
    row: db.FlowVersion,
    at: NotebookAt | None,
    flows: FlowApiSettings,
    justification: str | None,
) -> NotebookVersionFacts:
    flow = await flow_version_facts(session, found, row, at, flows)
    outcomes: frozenset[str] | None = None
    if found.kind is NotebookKind.DECIDE:
        loaded = None if at is None else flow_scenarios(at, found.flow.id)
        outcomes = frozenset(o for s in loaded or [] for o in s.scenario.outcomes)
    gold = found.kind is NotebookKind.GOLD
    return NotebookVersionFacts(
        notebook_id=found.notebook_id,
        kind=found.kind,
        version=row.version,
        commit_sha=row.commit_sha,
        notebook_sha256=row.notebook_sha256,
        test_sha256=row.test_sha256,
        flow=flow,
        justification=justification,
        decision_outcomes=outcomes,
        equivalence_runs=await equivalence_runs(session, found.capability) if gold else (),
        lint=await lint_facts(
            session,
            version_ref=flow_version_ref(row),
            inputs=lint_inputs(at),
            now=datetime.now(UTC),
        ),
    )


def flow_version_ref(row: db.FlowVersion) -> str:
    """The version row a lint waiver of a flow kind binds to (AN-071)."""
    return f"{row.flow_id}:{row.version}"


def lint_inputs(at: NotebookAt | None) -> list[LintInput] | None:
    """The notebook as the content lint reads it (AN-071): ``None`` when its files at the
    commit do not give the version (the gate refuses ``lint_unavailable``)."""
    if at is None:
        return None
    return notebook_inputs(at.file_path, at.data, at.stem, at.scenarios)


def comparable(
    against: db.ConnectorVersion | None,
    kind: NotebookKind,
    connector_id: str,
    candidate: CompiledDefinition,
) -> CompiledDefinition | None:
    """The compiled value a version is compared with: the notebook's own PROD version as
    it is, or the source's connector definition as ``comparable_to`` reads it."""
    if against is None:
        return None
    compiled = connector_store.compiled_unchecked(against)
    if compiled is None or against.connector_id == connector_id:
        return compiled
    return comparable_to(compiled, kind, candidate)


def comparable_to(
    compiled: CompiledDefinition, kind: NotebookKind, candidate: CompiledDefinition
) -> CompiledDefinition:
    """A source's connector definition as one of its first notebooks declares it. The
    definition holds what all notebooks of the source declare together (ND1), so the
    comparison keeps only what this notebook takes over, and nothing another notebook of
    the source keeps counts as removed:

    - an intake notebook is compared with the definition's source block. A connector-only
      product reads its events and inventory in its connector block, and its intake
      notebook moves them into a source block (NB-011): those reads (health, events,
      inventory, at the connector's base path) are compared as the source block they
      become. The actions stay with the connector and later the Act notebooks (NB-050);
      the queries with the requests notebook. Every read the notebook changes, every
      changed effect and every request with named statements still shows in the diff;
    - a requests notebook is compared with the connector block without its actions.

    A definition without a block to compare with is compared whole (deny by default)."""
    if kind is NotebookKind.BRONZE_INTAKE:
        source = compiled.source if compiled.source is not None else _reads_as_source(compiled)
        if source is None:
            return compiled
        kept = compiled.model_copy(update={"source": source, "connector": None})
        names = set(source.request_names())
    elif kind is NotebookKind.BRONZE_REQUESTS and compiled.connector is not None:
        plan = compiled.connector.model_copy(update={"actions": {}})
        kept = compiled.model_copy(update={"connector": plan, "source": None})
        names = set(plan.request_names())
    else:
        return compiled
    names |= set(candidate.requests)
    return kept.model_copy(
        update={"requests": {n: r for n, r in compiled.requests.items() if n in names}}
    )


def _reads_as_source(compiled: CompiledDefinition) -> SourcePlan | None:
    """A connector block's reads as the source block of an intake notebook, or ``None``
    when the block has no health or no events and inventory to move."""
    plan = compiled.connector
    if plan is None or plan.health is None or (plan.events is None and plan.inventory is None):
        return None
    return SourcePlan(
        base_path=plan.base_path,
        health=plan.health,
        events=plan.events,
        inventory=plan.inventory,
    )


async def comparison_row(
    session: AsyncSession, found: RequestNotebook, source_id: str | None
) -> db.ConnectorVersion | None:
    """What the version is compared with: the notebook's PROD version, else the source's
    connector definition in PROD (ND13, the first notebook of a source)."""
    if found.prod is not None:
        return found.prod
    if found.kind is NotebookKind.ACT:
        return None
    return await legacy_prod(session, source_id)


async def switch_from(
    session: AsyncSession, found: RequestNotebook, source_id: str | None
) -> db.ConnectorVersion | None:
    """The version a promotion switches from (``connector_activations.from_version_id``):
    the notebook's PROD version, else its source's connector definition in PROD, which the
    first notebook version continues (ND13). The database refuses a first promotion that
    names none (migration 0024), as for a connector."""
    if found.prod is not None:
        return found.prod
    return await legacy_prod(session, source_id)


async def _checks(session: AsyncSession, row: db.ConnectorVersion) -> tuple[CheckFacts, ...]:
    found = await session.scalars(
        select(db.ConnectorCheck)
        .where(db.ConnectorCheck.version_id == row.id)
        .order_by(db.ConnectorCheck.checked_at, db.ConnectorCheck.id)
    )
    checks = tuple(CheckFacts(c.kind, c.passed, c.compiled_sha256) for c in found)
    runs = await session.scalars(
        select(db.ConnectorTestRun).where(db.ConnectorTestRun.version_id == row.id).limit(500)
    )
    derived = replay_check(row, list(runs), checks)
    return checks if derived is None else (*checks, derived)


def replay_check(
    row: db.ConnectorVersion,
    runs: Sequence[db.ConnectorTestRun],
    checks: Sequence[CheckFacts],
) -> CheckFacts | None:
    """The ``replay`` check of a notebook version, from its own test run (NB-025). The
    connector worker records a replay check row with its test run; NB-016's notebook test
    job replays the declared requests inside its test run and records only the run. So
    the newest finished run of **this** version on **this** compiled hash (not in PROD)
    gives the check, passed only when that run passed: the job replays every declared
    request of a request kind, and a run that stops before the replay is ``error``. A
    run of another version or an older hash, an unfinished, failed or errored run gives
    none. A ``replay`` row of ``connector_checks`` on this hash is honoured as it is."""
    digest = row.compiled_sha256
    if digest is None or any(
        c.kind is ConnectorCheckKind.REPLAY and c.compiled_sha256 == digest for c in checks
    ):
        return None
    finished = [
        r
        for r in runs
        if r.version_id == row.id
        and r.compiled_sha256 == digest
        and r.environment is not ConnectorTestEnvironment.PROD
        and r.status is not ConnectorRunStatus.RUNNING
        and r.finished_at is not None
    ]
    if not finished:
        return None
    newest = max(finished, key=lambda r: (r.started_at, r.finished_at or r.started_at))
    if newest.status is not ConnectorRunStatus.PASSED or newest.tests_failed:
        return None
    return CheckFacts(ConnectorCheckKind.REPLAY, True, digest)


async def _test_runs(
    session: AsyncSession, row: db.ConnectorVersion
) -> tuple[ConnectorTestRunFacts, ...]:
    found = await session.scalars(
        select(db.ConnectorTestRun).where(db.ConnectorTestRun.version_id == row.id).limit(500)
    )
    return tuple(
        ConnectorTestRunFacts(
            run_id=str(r.id),
            environment=r.environment,
            status=r.status,
            compiled_sha256=r.compiled_sha256,
            started_at=r.started_at,
            guardrail_failures=r.guardrail_failures,
            tests_failed=r.tests_failed,
            failed_test_ids=tuple(r.failed_test_ids),
            script_coverage_percent=r.script_coverage_percent,
        )
        for r in found
    )


async def _scenario_runs(
    session: AsyncSession, row: db.ConnectorVersion
) -> tuple[ConnectorScenarioRunFacts, ...]:
    found = await session.scalars(
        select(db.ConnectorScenarioRun)
        .where(db.ConnectorScenarioRun.version_id == row.id)
        .limit(2000)
    )
    return tuple(
        ConnectorScenarioRunFacts(
            run_id=str(r.id),
            check=r.check,
            commit_sha=r.commit_sha,
            status=r.status,
            started_at=r.started_at,
            scenario_id=r.scenario_id,
            scenario_sha256=r.scenario_sha256,
            request_names=frozenset(r.request_names),
        )
        for r in found
    )


async def _read_and_plan_shadow_runs(
    session: AsyncSession, row: db.ConnectorVersion
) -> tuple[ConnectorShadowRunFacts, ...]:
    runs = list(
        await session.scalars(
            select(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.version_id == row.id)
            .limit(500)
        )
    )
    numbers: dict[object, int] = {}
    ids = list({r.prod_version_id for r in runs})
    if ids:
        found = await session.execute(
            select(db.ConnectorVersion.id, db.ConnectorVersion.version).where(
                db.ConnectorVersion.id.in_(ids)
            )
        )
        numbers = {i: n for i, n in found}
    return tuple(
        ConnectorShadowRunFacts(
            run_id=str(r.id),
            kind=r.kind,
            status=r.status,
            prod_version=numbers.get(r.prod_version_id, 0),
            polls=r.polls,
            missing=r.missing_count,
            plan_runs=r.plan_runs,
            plan_render_errors=r.plan_render_errors,
        )
        for r in runs
    )


async def owner_approvals(session: AsyncSession, row: db.ConnectorVersion) -> list[db.Approval]:
    return await connector_facts.owner_approvals(session, row)


def _approval_facts(
    rows: list[db.Approval], row: db.ConnectorVersion, configured: str
) -> tuple[OwnerApprovalFacts, ...]:
    """Each approval binds to this version row, whose hashes are written once; the route
    checked the approver's role, team and the hashes they confirmed. The team is the one
    the approval recorded (ADR 0024 O4): the gate compares it with the owner in force."""
    return tuple(
        OwnerApprovalFacts(
            approval_id=str(a.id),
            approver_id=a.approver_id,
            approver_roles=frozenset({Role.APPROVER}),
            approver_group_ids=frozenset({owners.approval_group(a.approver_group_id, configured)}),
            content_sha256=row.content_sha256,
            compiled_sha256=row.compiled_sha256 or "",
        )
        for a in rows
        if a.approver_id is not None
        and a.decided_at is not None
        and a.decision is ApprovalDecision.APPROVE
        and a.subject_type is ApprovalSubjectType.CONNECTOR_VERSION
    )


def notebook_summary(prod: NotebookAt | None, candidate: NotebookAt) -> NotebookDiffSummary:
    """NB-011's structural diff of the notebook against PROD's, as the policy reads it.
    Without a PROD notebook every request is new."""
    compiled = candidate.compilation
    if compiled is None:
        return NotebookDiffSummary(code_changed=True)
    if prod is None or prod.compilation is None or prod.kind is not candidate.kind:
        names = frozenset(compiled.compiled.requests) if compiled.compiled else frozenset()
        statements = compiled.compiled is not None and any(
            r.statements for r in compiled.compiled.requests.values()
        )
        return NotebookDiffSummary(
            requests_changed=names,
            inputs_changed=bool(compiled.meta.inputs),
            outputs_changed=bool(compiled.meta.outputs),
            schedule_changed=compiled.meta.schedule is not None,
            code_changed=True,
            named_statements=statements,
        )
    summary = notebook_diff(prod.compilation, compiled).summary()
    return NotebookDiffSummary(
        requests_changed=summary.requests_changed,
        effects_changed=summary.effects_changed,
        inputs_changed=summary.inputs_changed,
        outputs_changed=summary.outputs_changed,
        schedule_changed=summary.schedule_changed,
        code_changed=summary.code_changed,
        named_statements=summary.named_statements,
    )


def _clean_request_run(row: db.ConnectorVersion, runs: list[db.ConnectorTestRun]) -> bool:
    """The TEST pipeline of a request notebook: the newest finished run started once it
    was in TEST passed."""
    if row.deployed_at is None:
        return False
    after = [r for r in runs if r.started_at >= row.deployed_at]
    if not after:
        return False
    report = views.run_report(after[0])
    return report is not None and report.passed


def verified_compiled(
    row: db.ConnectorVersion, kind: NotebookKind, source: str | None
) -> CompiledDefinition:
    """The stored compiled value, its hash and today's kinds and guardrails checked with the
    notebook's kinds (a requests notebook's namespaces, NB-011); 409 ``hash_mismatch``."""
    data = connector_store.compiled_bytes(row)
    if data is None or row.compiled_sha256 is None:
        raise conflict("The version did not compile", "not_validated")
    try:
        return verify_compiled(data, row.compiled_sha256, kinds=kinds_of(kind, source))
    except DefinitionRefusedError:
        raise conflict(
            "The compiled definition of the version cannot be verified", "hash_mismatch"
        ) from None


def kinds_of(kind: NotebookKind, source: str | None) -> KindRegistry:
    if kind is NotebookKind.BRONZE_REQUESTS:
        return kinds_for(NAMESPACES.get(source or "", frozenset()))
    return DEFAULT_KINDS


def passes_today(row: db.ConnectorVersion, kind: NotebookKind, source: str | None) -> bool:
    data = connector_store.compiled_bytes(row)
    if data is None or row.compiled_sha256 is None:
        return False
    try:
        verify_compiled(data, row.compiled_sha256, kinds=kinds_of(kind, source))
    except DefinitionRefusedError:
        return False
    return True


@dataclass(frozen=True)
class RequestInputs:
    facts: NotebookVersionFacts
    compiled: CompiledDefinition
    against: db.ConnectorVersion | None


async def request_notebook_facts(
    session: AsyncSession,
    principal: Principal,
    found: RequestNotebook,
    row: db.ConnectorVersion,
    at: NotebookAt | None,
    prod_at: NotebookAt | None,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    *,
    owner: OwnerTeamFacts,
) -> RequestInputs:
    """``owner``: the owner facts of the version's capability (``owners.owner_team``).
    ``principal`` is not read: the policy reads the subject itself. The read shadow waiver
    facts (AN-048) are what a waiver binds to and the version's waivers."""
    del principal
    source = views.request_source(found)
    compiled = verified_compiled(row, found.kind, source)
    against = await comparison_row(session, found, source)
    prod_compiled = (
        None
        if against is None or against.id == row.id
        else comparable(against, found.kind, found.connector_id, compiled)
    )
    diff = validation.diff_or_none(prod_compiled, compiled) if prod_compiled else None
    summary = connector_facts.diff_summary(prod_compiled, compiled, diff)
    try:
        playbooks = dependencies.playbook_actions(content.playbook_dir)
    except dependencies.PlaybooksUnavailableError:
        raise conflict(
            "The PROD playbooks cannot be read for the dependency check", "playbooks_unavailable"
        ) from None
    deps = dependencies.dependencies(
        prod=prod_compiled,
        candidate=compiled,
        playbooks=playbooks,
        rules=await dependencies.enabled_rules(session),
    )
    approvals = await owner_approvals(session, row)
    runs = (await views.test_runs(session, [row.id])).get(row.id, [])
    report = views.latest_report(runs)
    connector = ConnectorVersionFacts(
        connector_id=source or found.connector_id,
        version=row.version,
        status=row.status,
        commit_sha=row.commit_sha or "",
        content_sha256=row.content_sha256,
        author_id=row.author_id,
        compiled_sha256=row.compiled_sha256,
        contributor_ids=frozenset(row.contributor_ids),
        deployed_by=row.deployed_by,
        justification=row.justification,
        promotable=source is not None and promotable(source) and at is not None,
        owner_approval_flag=row.owner_approval_required,
        diff=summary,
        checks=await _checks(session, row),
        test_runs=await _test_runs(session, row),
        purity_required=connector_facts.purity_names(compiled),
        generated_checks=connector_facts.generated_checks(compiled),
        scenarios=frozenset(
            AuthorScenario(i, s) for i, s in (at.scenario_hashes if at else {}).items()
        ),
        scenario_runs=await _scenario_runs(session, row),
        prod_version=None if against is None or against.id == row.id else against.version,
        shadow_runs=await _read_and_plan_shadow_runs(session, row),
        shadow_min_polls=content.shadow_min_polls,
        dependencies=tuple(deps),
        owner_approvals=_approval_facts(approvals, row, content.owner_group),
        owner_group=content.owner_group,
    )
    is_admin, contributors, all_admins = await people(
        session, row.author_id, list(row.contributor_ids)
    )
    flow = FlowVersionFacts(
        author_id=row.author_id,
        author_is_platform_admin=is_admin,
        status=views.AS_FLOW_STATUS[row.status],
        commit_sha=row.commit_sha or "",
        notebook_sha256=row.content_sha256,
        test_sha256=(at.test_sha256 if at is not None else None) or "",
        test_passed=None if report is None else report.passed,
        tests_run=0 if report is None else report.tests_run,
        tests_failed=0 if report is None else report.tests_failed,
        coverage_percent=None if report is None else report.coverage_percent,
        contributor_ids=contributors,
        contributors_are_admins=all_admins,
        deployed_by=row.deployed_by,
        clean_test_run=_clean_request_run(row, runs),
    )
    release, deployer_admin = await release_facts(session, row)
    candidate_at = at
    shadows = await _read_and_plan_shadow_runs(session, row)
    request_shadows = (
        tuple(
            RequestShadowRunFacts(
                run_id=s.run_id,
                status=s.status,
                candidate_version=row.version,
                prod_version=s.prod_version,
                calls=s.polls,
                missing=s.missing,
            )
            for s in shadows
            if s.kind is ConnectorShadowKind.READ
        )
        if found.kind is NotebookKind.BRONZE_REQUESTS
        else ()
    )
    facts = NotebookVersionFacts(
        notebook_id=found.notebook_id,
        kind=found.kind,
        version=row.version,
        commit_sha=row.commit_sha or "",
        notebook_sha256=row.content_sha256,
        test_sha256=flow.test_sha256,
        flow=flow,
        connector=connector,
        requests_sha256=None if candidate_at is None else candidate_at.requests_sha256,
        justification=row.justification,
        diff=(
            NotebookDiffSummary(code_changed=True)
            if candidate_at is None
            else notebook_summary(prod_at, candidate_at)
        ),
        owner_approval_flag=row.owner_approval_required,
        action_id=views.request_action(found),
        request_shadow_runs=request_shadows,
        shadow_required=settings.shadow_required,
        release=release,
        deployer_is_platform_admin=deployer_admin,
        owner_team=owner,
        version_row_id=str(row.id),
        deployed_at=row.deployed_at,
        prod_version_id=None if against is None or against.id == row.id else str(against.id),
        endpoints=await waivers.endpoints(session, found.kind, source, compiled, prod_compiled),
        shadow_waivers=waivers.all_facts(await waivers.rows(session, row.id)),
        lint=await lint_facts(
            session, version_ref=str(row.id), inputs=lint_inputs(at), now=datetime.now(UTC)
        ),
    )
    return RequestInputs(facts, compiled, against)


def in_prod(row: db.ConnectorVersion | db.FlowVersion) -> bool:
    if isinstance(row, db.ConnectorVersion):
        return row.status in CONNECTOR_IN_PROD_STATUSES
    return row.status in FLOW_IN_PROD


__all__ = [
    "RELEASE_AUTHOR",
    "UNKNOWN_CONTRIBUTOR",
    "RequestInputs",
    "comparable",
    "comparable_to",
    "comparison_row",
    "content_tests",
    "equivalence_runs",
    "flow_notebook_facts",
    "flow_scenarios",
    "flow_version_facts",
    "flow_version_ref",
    "history_scenario_ids",
    "in_prod",
    "kinds_of",
    "lint_inputs",
    "matches",
    "notebook_summary",
    "owner_approvals",
    "passes_today",
    "read_history",
    "release_facts",
    "replay_check",
    "request_notebook_facts",
    "snapshot",
    "switch_from",
    "verified_compiled",
    "verified_files",
    "version_files",
]
