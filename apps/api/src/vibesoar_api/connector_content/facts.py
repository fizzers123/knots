"""What the promotion gate (``vibesoar_policy.connectors``) needs to know about a version,
read from the tables, the content repository and the PROD playbooks."""

from dataclasses import dataclass
from datetime import datetime

from knots.repository import ContentRepository
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import common, dependencies, store, validation
from vibesoar_api.connector_content import lint as connector_lint
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.connector_content.views import script_hashes_of
from vibesoar_api.kernel.principal import Principal
from vibesoar_connector_sdk.content import StructuralDiff, purity_required
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_contracts.connector_content import (
    ConnectorDiffArea,
    ConnectorScenarioCheck,
)
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, Role
from vibesoar_db import models as db
from vibesoar_policy.connectors import (
    AuthorScenario,
    CheckFacts,
    ConnectorDiffSummary,
    ConnectorScenarioRunFacts,
    ConnectorShadowRunFacts,
    ConnectorTestRunFacts,
    ConnectorVersionFacts,
    OwnerApprovalFacts,
    ScriptHashFacts,
)

ACTION_PATH = "connector.actions."
RISK_KEYS = frozenset({".riskClass"})
BLAST_KEYS = frozenset({".blastRadiusLimit"})
SCRIPT_KEYS = (".script", ".scriptSha256", ".uses")


def _suffix(path: str, action_id: str) -> str:
    return path.removeprefix(f"{ACTION_PATH}{action_id}")


def diff_summary(
    prod: CompiledDefinition | None,
    candidate: CompiledDefinition,
    diff: StructuralDiff | None,
    *,
    prod_scripts: frozenset[ScriptHashFacts] = frozenset(),
    candidate_scripts: frozenset[ScriptHashFacts] = frozenset(),
) -> ConnectorDiffSummary:
    """The names of what changed, for ``owner_approval_required`` and the shadow check.
    Without a PROD version (or with an unreadable one) everything counts as new."""
    new_actions = candidate.connector.actions if candidate.connector else {}
    if prod is None or diff is None:
        return ConnectorDiffSummary(
            reads_changed=True,
            actions_added=frozenset(new_actions),
            scripts_changed=frozenset(
                a for a, i in new_actions.items() if isinstance(i, ScriptImplementation)
            ),
            declarative_actions_changed=frozenset(
                a for a, i in new_actions.items() if not isinstance(i, ScriptImplementation)
            ),
        )
    old_actions = prod.connector.actions if prod.connector else {}
    added = frozenset(set(new_actions) - set(old_actions))
    removed = frozenset(set(old_actions) - set(new_actions))
    risks: set[str] = set()
    blast: set[str] = set()
    scripts: set[str] = set()
    implementations: set[str] = set()
    effects: set[str] = set()
    for line in diff.lines:
        if line.area is ConnectorDiffArea.REQUEST and line.path.endswith(".effect"):
            if line.request_name is not None:
                effects.add(line.request_name)
            continue
        action_id = line.action_id
        if line.area is not ConnectorDiffArea.ACTION or action_id is None:
            continue
        if action_id in added or action_id in removed:
            continue
        suffix = _suffix(line.path, action_id)
        if suffix in RISK_KEYS:
            risks.add(action_id)
        elif suffix in BLAST_KEYS:
            blast.add(action_id)
        elif suffix.startswith(SCRIPT_KEYS):
            scripts.add(action_id)
        else:
            implementations.add(action_id)
    old_scripts = {s.action_id: s for s in prod_scripts}
    for script in candidate_scripts:
        if script.action_id in old_scripts and old_scripts[script.action_id] != script:
            scripts.add(script.action_id)
    changed = added | risks | blast | scripts | implementations
    return ConnectorDiffSummary(
        reads_changed=diff.reads_changed,
        actions_added=added,
        actions_removed=removed,
        implementations_changed=frozenset(implementations),
        effects_changed=frozenset(effects),
        risk_classes_changed=frozenset(risks),
        blast_radius_changed=frozenset(blast),
        scripts_changed=frozenset(scripts),
        declarative_actions_changed=frozenset(
            a
            for a in changed
            if a in new_actions and not isinstance(new_actions[a], ScriptImplementation)
        ),
    )


def purity_names(compiled: CompiledDefinition) -> frozenset[str]:
    """CG7, K6: every non-``GET`` read and the requests of every native dry run."""
    purity = purity_required(compiled)
    names = set(purity.non_get_reads)
    plan = compiled.connector
    if plan is not None:
        for action_id in purity.native_dry_runs:
            names.update(plan.actions[action_id].request_names())
    return frozenset(names)


@dataclass(frozen=True)
class PlannedCheck:
    """One generated check or author scenario a TEST run of the version starts."""

    check: ConnectorScenarioCheck
    request_names: tuple[str, ...] = ()
    action_ids: tuple[str, ...] = ()
    scenario_id: str | None = None
    scenario_sha256: str | None = None


def generated_checks(compiled: CompiledDefinition) -> frozenset[ConnectorScenarioCheck]:
    """Besides purity: error mapping always, target confinement and idempotency with
    actions (ADR 0018 section 5, step 4)."""
    found = {ConnectorScenarioCheck.ERROR_MAPPING}
    if compiled.connector is not None and compiled.connector.actions:
        found |= {ConnectorScenarioCheck.TARGET_CONFINEMENT, ConnectorScenarioCheck.IDEMPOTENCY}
    return frozenset(found)


def planned_checks(compiled: CompiledDefinition, scenarios: dict[str, str]) -> list[PlannedCheck]:
    actions = tuple(sorted(compiled.connector.actions)) if compiled.connector else ()
    planned: list[PlannedCheck] = []
    purity = purity_required(compiled)
    names = purity_names(compiled)
    if names:
        planned.append(
            PlannedCheck(
                ConnectorScenarioCheck.READ_PURITY,
                request_names=tuple(sorted(names))[:50],
                action_ids=tuple(sorted(purity.native_dry_runs))[:50],
            )
        )
    for check in sorted(generated_checks(compiled)):
        with_actions = check is not ConnectorScenarioCheck.ERROR_MAPPING
        planned.append(PlannedCheck(check, action_ids=actions[:50] if with_actions else ()))
    for scenario_id, digest in sorted(scenarios.items()):
        planned.append(
            PlannedCheck(
                ConnectorScenarioCheck.AUTHOR_SCENARIO,
                scenario_id=scenario_id,
                scenario_sha256=digest,
            )
        )
    return planned


def script_facts(row: db.ConnectorVersion | None) -> frozenset[ScriptHashFacts]:
    if row is None:
        return frozenset()
    return frozenset(
        ScriptHashFacts(s.action_id, s.sha256, s.test_sha256) for s in script_hashes_of(row)
    )


async def owner_approvals(session: AsyncSession, row: db.ConnectorVersion) -> list[db.Approval]:
    rows = await session.scalars(
        select(db.Approval)
        .where(
            db.Approval.subject_type == ApprovalSubjectType.CONNECTOR_VERSION,
            db.Approval.subject_id == str(row.id),
        )
        .order_by(db.Approval.decided_at, db.Approval.id)
    )
    return list(rows)


def _approval_facts(
    rows: list[db.Approval], row: db.ConnectorVersion, owner_group: str
) -> tuple[OwnerApprovalFacts, ...]:
    """Each approval binds to this version row, whose content hash, compiled hash and
    script hashes are written once (trigger ``connector_versions_guard``); the route
    checked the approver's role and team and the hashes they confirmed (CN-T15)."""
    return tuple(
        OwnerApprovalFacts(
            approval_id=str(a.id),
            approver_id=a.approver_id,
            approver_roles=frozenset({Role.APPROVER}),
            approver_group_ids=frozenset({owner_group}),
            content_sha256=row.content_sha256,
            compiled_sha256=row.compiled_sha256 or "",
            script_hashes=script_facts(row),
        )
        for a in rows
        if a.approver_id is not None
        and a.decided_at is not None
        and a.decision is ApprovalDecision.APPROVE
    )


async def _checks(session: AsyncSession, row: db.ConnectorVersion) -> tuple[CheckFacts, ...]:
    found = await session.scalars(
        select(db.ConnectorCheck)
        .where(db.ConnectorCheck.version_id == row.id)
        .order_by(db.ConnectorCheck.checked_at, db.ConnectorCheck.id)
    )
    return tuple(CheckFacts(c.kind, c.passed, c.compiled_sha256) for c in found)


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


async def _shadow_runs(
    session: AsyncSession, row: db.ConnectorVersion
) -> tuple[ConnectorShadowRunFacts, ...]:
    numbers = await store.numbers(session, row.connector_id)
    found = await session.scalars(
        select(db.ConnectorShadowRun).where(db.ConnectorShadowRun.version_id == row.id).limit(500)
    )
    return tuple(
        ConnectorShadowRunFacts(
            run_id=str(r.id),
            kind=r.kind,
            status=r.status,
            prod_version=numbers[r.prod_version_id],
            polls=r.polls,
            missing=r.missing_count,
            plan_runs=r.plan_runs,
        )
        for r in found
    )


def _prod_actions_for_dependencies(
    prod: db.ConnectorVersion | None,
    row: db.ConnectorVersion,
    prod_compiled: CompiledDefinition | None,
) -> CompiledDefinition | None:
    """The dependency check needs PROD's actions even when PROD no longer verifies (a
    degraded version): its stored structure, else no promotion at all."""
    if prod is None or prod.id == row.id or prod_compiled is not None:
        return prod_compiled
    unchecked = store.compiled_unchecked(prod)
    if unchecked is None:
        raise store.conflict(
            "The version PROD runs cannot be read for the dependency check",
            "prod_unreadable",
        )
    return unchecked


@dataclass(frozen=True)
class GateInputs:
    facts: ConnectorVersionFacts
    compiled: CompiledDefinition
    prod: db.ConnectorVersion | None
    diff: ConnectorDiffSummary


async def gate_inputs(
    session: AsyncSession,
    principal: Principal,
    settings: ConnectorContentSettings,
    repository: ContentRepository,
    row: db.ConnectorVersion,
    now: datetime,
) -> GateInputs:
    """Every fact of the gate, deny by default: what cannot be read fails its check. A
    version whose files can no longer be read at its commit is not promotable."""
    compiled = store.compiled_of(row)
    prod = await store.prod_row(session, row.connector_id)
    prod_compiled = None if prod is None or prod.id == row.id else store.compiled_or_none(prod)
    diff = validation.diff_or_none(prod_compiled, compiled) if prod_compiled else None
    summary = diff_summary(
        prod_compiled,
        compiled,
        diff,
        prod_scripts=script_facts(prod),
        candidate_scripts=script_facts(row),
    )
    candidate_files = await common.files_or_none(repository, settings, row)
    try:
        playbooks = dependencies.playbook_actions(settings.playbook_dir)
    except dependencies.PlaybooksUnavailableError:
        raise store.conflict(
            "The PROD playbooks cannot be read for the dependency check", "playbooks_unavailable"
        ) from None
    prod_actions = _prod_actions_for_dependencies(prod, row, prod_compiled)
    deps = dependencies.dependencies(
        prod=prod_actions,
        candidate=compiled,
        playbooks=playbooks,
        rules=await dependencies.enabled_rules(session),
    )
    approvals = await owner_approvals(session, row)
    files_readable_at_commit = candidate_files is not None
    scenarios: dict[str, str] = {} if candidate_files is None else candidate_files.scenarios
    facts = ConnectorVersionFacts(
        connector_id=row.connector_id,
        version=row.version,
        status=row.status,
        commit_sha=row.commit_sha or "",
        content_sha256=row.content_sha256,
        author_id=row.author_id,
        compiled_sha256=row.compiled_sha256,
        script_hashes=script_facts(row),
        contributor_ids=frozenset(row.contributor_ids),
        deployed_by=row.deployed_by,
        justification=row.justification,
        promotable=common.promotable(row.connector_id) and files_readable_at_commit,
        owner_approval_flag=row.owner_approval_required,
        diff=summary,
        checks=await _checks(session, row),
        test_runs=await _test_runs(session, row),
        purity_required=purity_names(compiled),
        generated_checks=generated_checks(compiled),
        scenarios=frozenset(AuthorScenario(s, d) for s, d in scenarios.items()),
        scenario_runs=await _scenario_runs(session, row),
        prod_version=None if prod is None or prod.id == row.id else prod.version,
        shadow_runs=await _shadow_runs(session, row),
        shadow_min_polls=settings.shadow_min_polls,
        dependencies=tuple(deps),
        owner_approvals=_approval_facts(approvals, row, settings.owner_group),
        owner_group=settings.owner_group,
        lint=await connector_lint.facts_of(session, row, candidate_files),
    )
    return GateInputs(facts, compiled, prod, summary)


__all__ = [
    "GateInputs",
    "PlannedCheck",
    "diff_summary",
    "gate_inputs",
    "generated_checks",
    "owner_approvals",
    "planned_checks",
    "purity_names",
    "script_facts",
]
