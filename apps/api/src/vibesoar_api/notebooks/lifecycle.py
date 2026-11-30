"""Deploy to TEST, owner approval, the gate, promote, degraded and rollback of a notebook
version, through ``vibesoar_policy.notebooks`` (section 5). See ``README.md``.

Every mutating step writes **exactly one** outbox event (one audit record) and **no
activity entry** (BD-001). From deploy-test on, the event carries a justification: the
step's own at deploy-test, owner approval, promotion and rollback.

Refusals: 403 ``forbidden`` for the policy (``no_rule``) and for four-eyes reasons (who
the caller is), 409 ``conflict`` with ``details.reason`` for the state of the version (and
``details.gate`` for a refused promotion), with the codes the flow and connector routes
answer for the same rule.

The files are read again from git and hashed before every deploy, owner approval and
promotion; a repository that no longer gives the registered notebook refuses with
``hash_mismatch``.
"""

import uuid
from datetime import datetime
from typing import Final

from knots.repository import ContentRepository
from pydantic import JsonValue
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import facts as connector_facts
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content.common import promotable
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.connector_content.views import approval_of
from vibesoar_api.flows.canaries import has_canary
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import events, facts, owners, rules, views
from vibesoar_api.notebooks.content import NotebookAt
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import (
    FlowNotebook,
    Found,
    RequestNotebook,
    conflict,
    forbidden,
    require,
)
from vibesoar_api.notebooks.sync import (
    PIPELINE_TASK,
    RUN_TESTS_TASK,
    SCENARIO_TASK,
    defer,
    queue_test_run,
)
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    OPTIONAL_CONNECTORS,
    ConnectorActivationKind,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import ScenarioEnvironment, ScenarioRunStatus
from vibesoar_contracts.enums import ApprovalDecision, ApprovalSubjectType, Capability, ErrorCode
from vibesoar_contracts.flows import IN_PROD_STATUSES as FLOW_IN_PROD
from vibesoar_contracts.flows import FlowEnvironment, FlowStage, FlowVersionStatus
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_DEGRADED,
    AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
    AUDIT_NOTEBOOK_OWNER_APPROVED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    Notebook,
    NotebookDeploy,
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookMarkDegraded,
    NotebookOwnerApprove,
    NotebookPromote,
    NotebookPromotionGate,
    NotebookRefusal,
    NotebookRollback,
    NotebookVersion,
)
from vibesoar_db import models as db
from vibesoar_policy import Action as FlowAction
from vibesoar_policy import FlowVersionFacts, Reason, Resource, ResourceKind, can
from vibesoar_policy.connectors import ConnectorRollbackFacts
from vibesoar_policy.model import Action
from vibesoar_policy.notebooks import (
    NotebookGateResult,
    NotebookVersionFacts,
    notebook_mark_degraded_allowed,
    notebook_owner_approval_allowed,
    notebook_promotion_allowed,
    notebook_rollback_allowed,
)

G = NotebookGateRefusal
PERSONAL_GATE: Final = frozenset(
    {
        G.OWN_COMMIT,
        G.OWN_CONTRIBUTION,
        G.OWN_DEPLOYMENT,
        G.PROMOTER_NOT_ADMIN,
        G.AUTHOR_NOT_ADMIN,
        G.NO_RULE,
        G.OWN_WAIVER_REQUEST,
    }
)
"""Refused with 403: who the promoter is (the flow and connector gates' 403 codes)."""
PERSONAL: Final = frozenset(
    {
        NotebookRefusal.NO_RULE,
        NotebookRefusal.OWNER_NOT_IN_TEAM,
        NotebookRefusal.OWNER_CONFLICT,
        NotebookRefusal.SAME_PERSON,
        NotebookRefusal.OWN_WAIVER_REQUEST,
        NotebookRefusal.OWN_COMMIT,
        NotebookRefusal.OWN_CONTRIBUTION,
        NotebookRefusal.OWN_DEPLOYMENT,
        NotebookRefusal.PROMOTER_NOT_ADMIN,
        NotebookRefusal.AUTHOR_NOT_ADMIN,
    }
)
"""Refused with 403: who the person is. ``OWN_WAIVER_REQUEST`` is the read shadow waiver's
four eyes (AN-048): who the decider is."""
FLOW_CONFLICTS: Final = frozenset(
    {
        Reason.TEST_INSUFFICIENT,
        Reason.NOT_DEPLOYABLE,
        Reason.NOT_IN_TEST,
        Reason.HASH_MISMATCH,
        Reason.TEST_RUN_MISSING,
    }
)
SOURCE_SLOT: Final = frozenset({FlowStage.INGEST, FlowStage.NORMALISE})


def refuse(refusal: NotebookRefusal, message: str) -> ApiError:
    if refusal in PERSONAL:
        return forbidden(refusal.value)
    return conflict(message, refusal.value)


def _version_aggregate(found: Found, number: int) -> str:
    return events.version_aggregate(found.notebook_id, number)


def _payload(
    found: Found, number: int, commit_sha: str | None, sha256: str, author: str, **extra: JsonValue
) -> dict[str, JsonValue]:
    """Ids and hashes of the version: never a document, a rendered path or a value."""
    return {
        "notebookId": found.notebook_id,
        "kind": found.kind.value,
        "version": number,
        "commitSha": commit_sha,
        "notebookSha256": sha256,
        "author": author,
        **extra,
    }


async def version_view(
    session: AsyncSession, found: Found, number: int, repository: ContentRepository | None
) -> NotebookVersion:
    """The version as the routes answer it, after the step."""
    shown = await views.versions_of(session, found, repository)
    version = next((v for v in shown if v.version == number), None)
    if version is None:  # pragma: no cover - every step leaves a representable version
        raise ApiError(500, ErrorCode.INTERNAL, "The version cannot be shown")
    return version


async def deploy(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    capability: Capability,
    stem: str,
    number: int,
    body: NotebookDeploy,
    repository: ContentRepository,
    now: datetime,
) -> NotebookVersion:
    """A tested (``validated``) version into TEST with its justification; the version in
    TEST before goes back. Starts its scenarios, its TEST pipeline and, for a request
    notebook, its read or plan shadow against PROD. Any platform admin, the author too."""
    rules.require(principal, Action.NOTEBOOK_DEPLOY, ResourceKind.NOTEBOOK_VERSION)
    found = await require(session, capability, stem, lock=True)
    if isinstance(found, FlowNotebook):
        await _deploy_flow(session, principal, flows, found, number, body, repository, now)
    else:
        await _deploy_request(session, principal, content, found, number, body, repository, now)
    found = await require(session, capability, stem)
    return await version_view(session, found, number, repository)


async def _flow_facts_light(session: AsyncSession, row: db.FlowVersion) -> Resource:
    is_admin, contributors, all_admins = await facts.people(
        session, row.author_id, list(row.contributor_ids)
    )
    return Resource(
        kind=ResourceKind.FLOW_VERSION,
        id=f"{row.flow_id}:{row.version}",
        flow_version=FlowVersionFacts(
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
            deployed_by=row.deployed_by,
        ),
    )


async def _deploy_flow(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    found: FlowNotebook,
    number: int,
    body: NotebookDeploy,
    repository: ContentRepository,
    now: datetime,
) -> None:
    row = found.version(number)
    if views.is_history(row):
        raise conflict("A version of the flow before it moved is not a notebook", "not_deployable")
    decision = can(principal, FlowAction.FLOW_DEPLOY, await _flow_facts_light(session, row))
    if not decision:
        if decision.reason in FLOW_CONFLICTS:
            raise conflict("The version cannot do that now", decision.reason.value)
        raise forbidden(decision.reason.value)
    if body.commit_sha != row.commit_sha:
        raise conflict("The version has another commit", "stale_commit")
    if body.notebook_sha256 != row.notebook_sha256:
        raise conflict("The version has another notebook", "hash_mismatch")
    at = await facts.verified_files(
        repository, found.capability, found.stem, row.commit_sha, row.notebook_sha256
    )
    if at.test_sha256 != row.test_sha256:
        raise conflict("The files at the commit do not match the version", "hash_mismatch")
    loaded = facts.flow_scenarios(at, found.flow.id)
    if loaded is None:
        raise conflict("A scenario of the version cannot be used", "scenario_invalid")
    await ensure_caller(session, principal)
    previous = found.in_test
    if previous is not None and previous.version != row.version:
        previous.status, previous.environment = FlowVersionStatus.TESTED, FlowEnvironment.NONE
        previous.deployed_by, previous.deployed_at = None, None
        await session.flush()
    row.status, row.environment = FlowVersionStatus.IN_TEST, FlowEnvironment.TEST
    row.deployed_by, row.deployed_at = principal.user_id, now
    row.promoted_by, row.promoted_at = None, None
    await session.flush()
    runs = [
        db.ScenarioRun(
            id=uuid.uuid4(),
            flow_id=row.flow_id,
            version=row.version,
            commit_sha=row.commit_sha,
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
    session.add_all(runs)
    await session.flush()
    aggregate = _version_aggregate(found, number)
    if runs:
        await defer(
            session,
            SCENARIO_TASK,
            f"{SCENARIO_TASK}:{aggregate}:{runs[0].id}",
            {"notebook_id": found.notebook_id, "run_ids": [str(r.id) for r in runs]},
        )
    await defer(
        session,
        PIPELINE_TASK,
        f"{PIPELINE_TASK}:{aggregate}",
        {"notebook_id": found.notebook_id, "version": row.version},
    )
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
        events.AGGREGATE_VERSION,
        aggregate,
        _payload(
            found,
            number,
            row.commit_sha,
            row.notebook_sha256,
            row.author_id,
            testSha256=row.test_sha256,
            note=body.note,
            replacedVersion=None if previous is None else previous.version,
            scenarioRunIds=[str(r.id) for r in runs],
        ),
        justification=body.justification,
    )
    await session.flush()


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
    found: RequestNotebook,
    row: db.ConnectorVersion,
    against: db.ConnectorVersion,
    reads_changed: bool,
    now: datetime,
) -> list[db.ConnectorShadowRun]:
    """K7 for the notebook kinds (ADR 0021 section 6), whenever PROD runs a version: an
    intake notebook's read shadow (its code decides what is fetched), a requests notebook's
    request shadow (a ``read`` row of ``connector_shadow_runs`` on the candidate: ``polls``
    are the PROD calls it also answered, ``missingCount`` the items PROD's answers cited and
    its own did not), an Act notebook's plan shadow (ND9). The worker (NB-023) adds the
    counts. ``reads_changed`` is not read: every change starts them, because the notebook's
    code decides what it reads or answers."""
    del reads_changed
    kinds: list[ConnectorShadowKind] = []
    if found.kind in (NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS):
        kinds.append(ConnectorShadowKind.READ)
    if found.kind is NotebookKind.ACT:
        kinds.append(ConnectorShadowKind.PLAN)
    started = [
        db.ConnectorShadowRun(
            id=uuid.uuid4(),
            version_id=row.id,
            prod_version_id=against.id,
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
    at: NotebookAt,
    requested_by: str,
    now: datetime,
) -> list[db.ConnectorScenarioRun]:
    if row.commit_sha is None:  # pragma: no cover - only a committed version is deployed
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
        for planned in connector_facts.planned_checks(compiled, at.scenario_hashes)
    ]
    session.add_all(runs)
    return runs


async def _deploy_request(
    session: AsyncSession,
    principal: Principal,
    content: ConnectorContentSettings,
    found: RequestNotebook,
    number: int,
    body: NotebookDeploy,
    repository: ContentRepository,
    now: datetime,
) -> None:
    row = found.version(number)
    if row.status is not ConnectorVersionStatus.VALIDATED:
        raise conflict(
            "Only a validated version is deployed to TEST",
            "not_validated",
            status=row.status.value,
        )
    if (body.commit_sha, body.notebook_sha256) != (row.commit_sha, row.content_sha256):
        raise conflict("The version has another commit or notebook", "hash_mismatch")
    runs = (await views.test_runs(session, [row.id])).get(row.id, [])
    report = views.latest_report(runs)
    if report is None or not report.sufficient:
        raise conflict("The version's test did not pass at 100 % coverage", "test_insufficient")
    source = views.request_source(found)
    if source is None or not promotable(source):
        raise conflict(
            "The mock world does not model this product: no TEST stage", "not_promotable"
        )
    if (
        await facts.switch_from(session, found, source) is None
        and source not in OPTIONAL_CONNECTORS
    ):
        raise conflict("No version of the source runs in PROD", "no_prod_version")
    if row.commit_sha is None:  # pragma: no cover - a validated version has a commit
        raise conflict("The version has no commit", "hash_mismatch")
    at = await facts.verified_files(
        repository,
        found.capability,
        found.stem,
        row.commit_sha,
        row.content_sha256,
        row.compiled_sha256,
    )
    compiled = facts.verified_compiled(row, found.kind, source)
    await ensure_caller(session, principal)
    previous = next((r for r in found.versions if r.status is ConnectorVersionStatus.IN_TEST), None)
    if previous is not None:
        await _abort_shadows(session, previous, now)
        previous.status = ConnectorVersionStatus.VALIDATED
        previous.deployed_by, previous.deployed_at, previous.justification = None, None, None
        await session.flush()
    row.status = ConnectorVersionStatus.IN_TEST
    row.deployed_by, row.deployed_at = principal.user_id, now
    row.justification = body.justification
    await session.flush()
    against = await facts.comparison_row(session, found, source)
    shadows = (
        []
        if against is None or against.id == row.id
        else _start_shadows(session, found, row, against, bool(row.reads_changed), now)
    )
    scenarios = _start_scenarios(session, row, compiled, at, principal.user_id, now)
    pipeline = queue_test_run(session, row, principal.user_id, now, ConnectorTestEnvironment.TEST)
    await session.flush()
    aggregate = _version_aggregate(found, number)
    if scenarios:
        await defer(
            session,
            SCENARIO_TASK,
            f"{SCENARIO_TASK}:{scenarios[0].id}",
            {"notebook_id": found.notebook_id, "run_ids": [str(s.id) for s in scenarios]},
        )
    await defer(
        session,
        RUN_TESTS_TASK,
        f"{RUN_TESTS_TASK}:{pipeline.id}",
        {"notebook_id": found.notebook_id, "run_ids": [str(pipeline.id)]},
    )
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
        events.AGGREGATE_VERSION,
        aggregate,
        _payload(
            found,
            number,
            row.commit_sha,
            row.content_sha256,
            row.author_id,
            compiledSha256=row.compiled_sha256,
            note=body.note,
            againstVersion=None if against is None else against.version,
            againstConnectorId=None if against is None else against.connector_id,
            replacedVersion=None if previous is None else previous.version,
            shadowRunIds=[str(s.id) for s in shadows],
            scenarioRunIds=[str(s.id) for s in scenarios],
            testRunId=str(pipeline.id),
            ownerApprovalRequired=bool(row.owner_approval_required),
        ),
        justification=body.justification,
    )
    await session.flush()


async def _request_inputs(
    session: AsyncSession,
    principal: Principal,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    found: RequestNotebook,
    row: db.ConnectorVersion,
    repository: ContentRepository,
    *,
    strict: bool,
) -> tuple[facts.RequestInputs, NotebookAt | None]:
    """The gate's facts of a request notebook's version. ``strict``: the files must still
    give the version (409 otherwise); else unreadable files only fail checks."""
    if row.commit_sha is None or row.compiled_sha256 is None:
        raise conflict(
            "The version has no gate: it did not compile or is the baseline", "not_validated"
        )
    if strict:
        at: NotebookAt | None = await facts.verified_files(
            repository,
            found.capability,
            found.stem,
            row.commit_sha,
            row.content_sha256,
            row.compiled_sha256,
        )
    else:
        at = await facts.version_files(
            repository,
            found.capability,
            found.stem,
            row.commit_sha,
            row.content_sha256,
            row.compiled_sha256,
        )
    prod = found.prod
    prod_at = None
    if prod is not None and prod.id != row.id and prod.commit_sha is not None:
        prod_at = await facts.version_files(
            repository, found.capability, found.stem, prod.commit_sha, prod.content_sha256
        )
    owner = await owners.owner_team(
        session, repository, settings, content.owner_group, found.capability, at
    )
    inputs = await facts.request_notebook_facts(
        session, principal, found, row, at, prod_at, content, settings, owner=owner
    )
    return inputs, at


async def approve_owner(
    session: AsyncSession,
    principal: Principal,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    body: NotebookOwnerApprove,
    repository: ContentRepository,
    now: datetime,
) -> Approval:
    """The owner team's approval (K5): an active ``approver`` of the owner team in force of
    the notebook's capability (ADR 0024) who is not the author, a contributor or the
    deployer, bound to the hashes they saw: the notebook, its declared requests and, for an
    Act notebook, its code. The approval records the team it was given for. Without an owner
    team in force the policy has refused ``owner_team_missing`` already; the conflict after
    it only narrows the type."""
    rules.require(principal, Action.NOTEBOOK_APPROVE_OWNER, ResourceKind.NOTEBOOK_VERSION)
    if not rules.owner_reviewer(principal):
        raise forbidden(NotebookRefusal.OWNER_NOT_IN_TEAM.value)
    found = await require(session, capability, stem, lock=True)
    if isinstance(found, FlowNotebook):
        raise conflict(
            "A notebook that declares no requests has no owner approval",
            NotebookRefusal.OWNER_APPROVAL_NOT_REQUIRED.value,
        )
    row = found.version(number)
    if row.status is not ConnectorVersionStatus.IN_TEST or row.deployed_by is None:
        raise conflict("Only the version in TEST is approved", "not_in_test")
    inputs, at = await _request_inputs(
        session, principal, content, settings, found, row, repository, strict=True
    )
    if (
        at is None
        or (found.kind is NotebookKind.ACT and body.code_sha256 != at.code_sha256)
        or (body.code_sha256 is not None and body.code_sha256 != at.code_sha256)
    ):
        raise conflict("Owner approval refused: hash_mismatch", "hash_mismatch")
    decision = notebook_owner_approval_allowed(
        principal,
        inputs.facts,
        notebook_sha256=body.notebook_sha256,
        requests_sha256=body.requests_sha256,
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Owner approval refused: {decision.refusal.value}")
    owner = inputs.facts.owner_team.in_force if inputs.facts.owner_team else None
    if owner is None:
        raise conflict("Owner approval refused: owner_team_missing", "owner_team_missing")
    existing = await facts.owner_approvals(session, row)
    if any(a.approver_id == principal.user_id for a in existing):
        raise conflict("You approved this version already", "already_approved")
    await ensure_caller(session, principal)
    approval = db.Approval(
        id=uuid.uuid4(),
        subject_type=ApprovalSubjectType.CONNECTOR_VERSION,
        subject_id=str(row.id),
        step=1,
        requested_by=row.deployed_by,
        approver_group_id=owners.recorded_group(owner, content.owner_group),
        approver_id=principal.user_id,
        decision=ApprovalDecision.APPROVE,
        note=body.note,
        decided_at=now,
    )
    session.add(approval)
    await session.flush()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_OWNER_APPROVED,
        events.AGGREGATE_VERSION,
        _version_aggregate(found, number),
        _payload(
            found,
            number,
            row.commit_sha,
            row.content_sha256,
            row.author_id,
            approvalId=str(approval.id),
            ownerGroup=owner,
            requestsSha256=body.requests_sha256,
            codeSha256=at.code_sha256,
            note=body.note,
        ),
        justification=body.justification,
    )
    await session.flush()
    return approval_of(approval)


async def _flow_inputs(
    session: AsyncSession,
    found: FlowNotebook,
    row: db.FlowVersion,
    flows: FlowApiSettings,
    repository: ContentRepository,
    *,
    strict: bool,
) -> NotebookVersionFacts:
    if views.is_history(row):
        raise conflict(
            "A version of the flow before it moved has no notebook gate", "not_validated"
        )
    at: NotebookAt | None
    if strict:
        checked = await facts.verified_files(
            repository, found.capability, found.stem, row.commit_sha, row.notebook_sha256
        )
        if checked.test_sha256 != row.test_sha256:
            raise conflict("The files at the commit do not match the version", "hash_mismatch")
        at = checked
    else:
        at = await facts.version_files(
            repository, found.capability, found.stem, row.commit_sha, row.notebook_sha256
        )
    justifications = await events.deploy_justifications(session, found.notebook_id)
    justification = justifications.get(row.version) if row.deployed_by is not None else None
    return await facts.flow_notebook_facts(session, found, row, at, flows, justification)


async def version_facts(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    found: Found,
    number: int,
    repository: ContentRepository,
    *,
    strict: bool,
) -> NotebookVersionFacts:
    if isinstance(found, FlowNotebook):
        return await _flow_inputs(
            session, found, found.version(number), flows, repository, strict=strict
        )
    inputs, _ = await _request_inputs(
        session,
        principal,
        content,
        settings,
        found,
        found.version(number),
        repository,
        strict=strict,
    )
    return inputs.facts


async def promotion_gate(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> NotebookPromotionGate:
    """The checklist for the caller before they confirm anything: the version's own hashes
    and every completed shadow run count as reviewed."""
    rules.require_reader(principal)
    found = await require(session, capability, stem)
    version = await version_facts(
        session, principal, flows, content, settings, found, number, repository, strict=False
    )
    return notebook_promotion_allowed(principal, version).to_contract(version, now)


def _gate_refusal(
    gate: NotebookGateResult, version: NotebookVersionFacts, now: datetime
) -> ApiError:
    contract = gate.to_contract(version, now)
    details: dict[str, JsonValue] = {"gate": contract.model_dump(mode="json", by_alias=True)}
    personal = next((c.refusal for c in gate.checks if c.refusal in PERSONAL_GATE), None)
    if personal is not None:
        return ApiError(
            403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": personal.value, **details}
        )
    refusal = gate.refusal or G.NO_RULE
    failed = next((c for c in gate.checks if not c.passed), None)
    named = [] if failed is None else [*failed.scenario_ids_failed, *failed.scenario_ids_missing]
    message = f"Promotion refused: {refusal.value}"
    if named:
        message += f" ({', '.join(named[:10])})"
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": refusal.value, **details})


async def promote(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    body: NotebookPromote,
    repository: ContentRepository,
    now: datetime,
) -> NotebookVersion:
    """TEST to PROD through ``notebook_promotion_allowed`` with the promoter's
    confirmations; the files are hashed again first. The version PROD ran before is
    retired."""
    rules.require(principal, Action.NOTEBOOK_PROMOTE, ResourceKind.NOTEBOOK_VERSION)
    found = await require(session, capability, stem, lock=True)
    version = await version_facts(
        session, principal, flows, content, settings, found, number, repository, strict=True
    )
    gate = notebook_promotion_allowed(principal, version, body)
    if not gate.allowed:
        raise _gate_refusal(gate, version, now)
    if isinstance(found, FlowNotebook):
        await _promote_flow(
            session, principal, flows, found, number, body, repository, gate, version, now
        )
    else:
        await _promote_request(session, principal, found, number, body, gate, version, now)
    found = await require(session, capability, stem)
    return await version_view(session, found, number, repository)


async def _slot_taken(session: AsyncSession, flow: db.Flow) -> None:
    """LR-3 at promotion: no other flow of the slot runs a version in PROD."""
    if flow.decision_point is not None:
        others = select(db.Flow.id).where(
            db.Flow.decision_point == flow.decision_point, db.Flow.id != flow.id
        )
        prefix, key, value = "decision", "decisionPoint", flow.decision_point.value
    elif flow.source_id is not None and flow.stage in SOURCE_SLOT:
        others = select(db.Flow.id).where(
            db.Flow.source_id == flow.source_id,
            db.Flow.id != flow.id,
            db.Flow.stage.in_(sorted(SOURCE_SLOT)),
        )
        prefix, key, value = "source", "sourceId", flow.source_id
    else:
        return
    in_prod = await session.scalar(
        select(db.FlowVersion.flow_id)
        .where(
            db.FlowVersion.flow_id.in_(others),
            db.FlowVersion.status.in_(sorted(FLOW_IN_PROD)),
        )
        .limit(1)
    )
    if in_prod is not None:
        raise conflict(
            f"Flow {in_prod} has a version in PROD for this {prefix}",
            f"{prefix}_has_prod_flow",
            flowId=flow.id,
            otherFlowId=in_prod,
            **{key: value},
        )


async def _promote_flow(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    found: FlowNotebook,
    number: int,
    body: NotebookPromote,
    repository: ContentRepository,
    gate: NotebookGateResult,
    version: NotebookVersionFacts,
    now: datetime,
) -> None:
    row = found.version(number)
    if not has_canary(found.flow.id, flows.canary_definitions):
        raise conflict(
            f"Notebook {found.notebook_id} has no canary definition",
            "no_canary",
            flowId=found.flow.id,
        )
    await _slot_taken(session, found.flow)
    prod = found.prod
    diff: dict[str, list[str]] | None = None
    if prod is not None and prod.version != row.version:
        at = await facts.verified_files(
            repository, found.capability, found.stem, row.commit_sha, row.notebook_sha256
        )
        mine = set(at.scenario_hashes)
        if views.is_history(prod):
            history = await facts.history_scenario_ids(
                repository, prod.commit_sha, flows.folder, found.flow.id
            )
            if history is None:
                raise conflict("A scenario of the PROD version cannot be used", "scenario_invalid")
            theirs = history
            changed: list[str] = []
        else:
            before = await facts.verified_files(
                repository, found.capability, found.stem, prod.commit_sha, prod.notebook_sha256
            )
            theirs = set(before.scenario_hashes)
            changed = sorted(
                i for i in mine & theirs if at.scenario_hashes[i] != before.scenario_hashes[i]
            )
        diff = {
            "added": sorted(mine - theirs),
            "removed": sorted(theirs - mine),
            "changed": changed,
        }
        if diff["removed"]:
            removed: list[JsonValue] = list(diff["removed"])
            raise conflict(
                "Promotion refused: scenarios of the PROD version removed"
                f" ({', '.join(diff['removed'][:10])})",
                "scenario_removed",
                removedScenarioIds=removed,
            )
    await ensure_caller(session, principal)
    if prod is not None and prod.version != row.version:
        prod.status, prod.environment = FlowVersionStatus.RETIRED, FlowEnvironment.NONE
        await session.flush()
    row.status, row.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
    row.promoted_by, row.promoted_at = principal.user_id, now
    await session.flush()
    _emit_promotion(
        session,
        principal,
        found,
        number,
        row.commit_sha,
        row.notebook_sha256,
        row.author_id,
        body,
        gate,
        version,
        now,
        retired=None if prod is None else prod.version,
        scenario_diff=diff,
    )
    await session.flush()


def _emit_promotion(
    session: AsyncSession,
    principal: Principal,
    found: Found,
    number: int,
    commit_sha: str | None,
    sha256: str,
    author: str,
    body: NotebookPromote,
    gate: NotebookGateResult,
    version: NotebookVersionFacts,
    now: datetime,
    *,
    retired: int | None,
    scenario_diff: dict[str, list[str]] | None = None,
    activation_id: str | None = None,
    compiled_sha256: str | None = None,
) -> None:
    """The promotion's audit record. The worker loads a promoted request notebook only with
    the compiled hash its switch's record states (NB-021, CN-040); ``shadowWaiverId`` is the
    approved read shadow waiver the shadow check passed on (AN-048)."""
    shadow = gate.check(NotebookGateCheckName.SHADOW)
    owner = next((c for c in gate.checks if c.name is NotebookGateCheckName.OWNER_APPROVAL), None)
    reviewed: list[JsonValue] = [str(i) for i in sorted(body.reviewed_shadow_run_ids)]
    diff: JsonValue = (
        None if scenario_diff is None else {k: list(v) for k, v in scenario_diff.items()}
    )
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
        events.AGGREGATE_VERSION,
        _version_aggregate(found, number),
        _payload(
            found,
            number,
            commit_sha,
            sha256,
            author,
            testSha256=body.test_sha256,
            requestsSha256=body.requests_sha256,
            activationId=activation_id,
            compiledSha256=compiled_sha256,
            retiredVersion=retired,
            reviewedShadowRunIds=reviewed,
            missingConfirmed=body.missing_confirmed,
            shadowWaived=shadow.waived,
            shadowWaiverId=None if shadow.waiver is None else shadow.waiver.id,
            ownerApprovalId=None if owner is None else owner.approval_id,
            equivalenceRunId=body.equivalence_run_id,
            restorePrevious=body.restore_previous.value,
            scenarioDiff=diff,
            gate=gate.to_contract(version, now).model_dump(mode="json", by_alias=True),
            note=body.note,
        ),
        justification=body.justification,
    )


async def _promote_request(
    session: AsyncSession,
    principal: Principal,
    found: RequestNotebook,
    number: int,
    body: NotebookPromote,
    gate: NotebookGateResult,
    version: NotebookVersionFacts,
    now: datetime,
) -> None:
    row = found.version(number)
    prod = found.prod
    previous = await facts.switch_from(session, found, views.request_source(found))
    if previous is None or previous.id == row.id:
        raise conflict("No version of the source runs in PROD", "no_prod_version")
    await ensure_caller(session, principal)
    await _abort_shadows(session, row, now)
    if prod is not None and prod.id != row.id:
        prod.status = ConnectorVersionStatus.RETIRED
    await session.flush()
    row.status = ConnectorVersionStatus.IN_PROD
    row.promoted_by, row.promoted_at = principal.user_id, now
    row.restore_previous = body.restore_previous
    await session.flush()
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=found.connector_id,
        version_id=row.id,
        from_version_id=previous.id,
        kind=ConnectorActivationKind.PROMOTE,
        activated_by=principal.user_id,
        activated_at=now,
    )
    session.add(activation)
    await session.flush()
    _emit_promotion(
        session,
        principal,
        found,
        number,
        row.commit_sha,
        row.content_sha256,
        row.author_id,
        body,
        gate,
        version,
        now,
        retired=None if prod is None else prod.version,
        activation_id=str(activation.id),
        compiled_sha256=row.compiled_sha256,
    )
    await session.flush()


async def mark_degraded(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    stem: str,
    number: int,
    body: NotebookMarkDegraded,
    repository: ContentRepository,
    now: datetime,
) -> NotebookVersion:
    """The PROD version degraded, with a reason (platform admins and SOC leads). A flow
    kind's version is degraded by its failing canary only: ``flow_versions`` names the
    canary run of every degraded version (migration 0013), so a person's mark is refused
    until the README's contract change gives it a column."""
    rules.require(principal, Action.NOTEBOOK_MARK_DEGRADED, ResourceKind.NOTEBOOK_VERSION)
    found = await require(session, capability, stem, lock=True)
    if isinstance(found, FlowNotebook):
        row_flow = found.version(number)
        if row_flow.status is FlowVersionStatus.DEGRADED:
            raise conflict("The version is degraded already", "already_degraded")
        decision = notebook_mark_degraded_allowed(principal, row_flow.status in FLOW_IN_PROD)
        if decision.refusal is not None:
            raise refuse(decision.refusal, "Only the version PROD runs is marked degraded")
        raise conflict(
            "A Silver, Gold, Decide or Enrich notebook is degraded by its canary",
            NotebookRefusal.WRONG_RESOURCE.value,
        )
    row = found.version(number)
    if row.status is ConnectorVersionStatus.DEGRADED:
        raise conflict("The version is degraded already", "already_degraded")
    decision = notebook_mark_degraded_allowed(
        principal, row.status is ConnectorVersionStatus.IN_PROD
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, "Only the version PROD runs is marked degraded")
    await ensure_caller(session, principal)
    row.status = ConnectorVersionStatus.DEGRADED
    row.degraded_at = now
    await session.flush()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_DEGRADED,
        events.AGGREGATE_VERSION,
        _version_aggregate(found, number),
        _payload(
            found,
            number,
            row.commit_sha,
            row.content_sha256,
            row.author_id,
            reason=body.reason,
            source="person",
        ),
        justification=row.justification,
    )
    await session.flush()
    found = await require(session, capability, stem)
    return await version_view(session, found, number, repository)


async def _request_passes_today(
    session: AsyncSession, found: RequestNotebook, row: db.ConnectorVersion
) -> bool:
    """Today's kinds and guardrails on its compiled value, and its newest test run on that
    value passed (the shipped baseline is proven by its golden wire log, NB-020)."""
    if not facts.passes_today(row, found.kind, views.request_source(found)):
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
    capability: Capability,
    stem: str,
    body: NotebookRollback,
    repository: ContentRepository,
    now: datetime,
) -> Notebook:
    """Any platform admin, without a second person, only from a degraded PROD version to
    the immediately previous PROD version, only if that version passes today's checks,
    never past ``restorePrevious: blocked`` (the connector rule, CN-T5, for every kind)."""
    rules.require(principal, Action.NOTEBOOK_ROLLBACK, ResourceKind.NOTEBOOK)
    found = await require(session, capability, stem, lock=True)
    if isinstance(found, FlowNotebook):
        await _rollback_flow(session, principal, found, body, now)
    else:
        await _rollback_request(session, principal, found, body, now)
    return await views.notebook_view(session, await require(session, capability, stem), repository)


def _rollback_decision(
    principal: Principal, facts_: ConnectorRollbackFacts, body: NotebookRollback
) -> None:
    decision = notebook_rollback_allowed(
        principal, facts_, from_version=body.from_version, to_version=body.to_version
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Rollback refused: {decision.refusal.value}")


def _recorded_restore_previous(value: object) -> RestorePrevious:
    """Fail closed: a promotion whose event cannot be read blocks the one-click way back."""
    return RestorePrevious(value) if value in ("allowed", "blocked") else RestorePrevious.BLOCKED


async def _rollback_flow(
    session: AsyncSession,
    principal: Principal,
    found: FlowNotebook,
    body: NotebookRollback,
    now: datetime,
) -> None:
    """Roll a flow notebook back to its previous version. The policy already refuses a
    rollback without a PROD or previous version; the conflict after it only narrows the
    types."""
    prod = found.prod
    target = views.flow_target(found)
    restore: RestorePrevious | None = None
    if prod is not None and not views.is_history(prod):
        promoted = (await events.promotions(session, found.notebook_id)).get(prod.version, {})
        restore = _recorded_restore_previous(promoted.get("restorePrevious"))
    report = None if target is None else views.flow_report(target)
    _rollback_decision(
        principal,
        ConnectorRollbackFacts(
            prod_version=None if prod is None else prod.version,
            prod_status=None
            if prod is None
            else ConnectorVersionStatus(views.FLOW_STATUS[prod.status].value),
            previous_version=None if target is None else target.version,
            restore_previous=restore,
            previous_passes_today=report is not None and report.sufficient,
        ),
        body,
    )
    if prod is None or target is None:
        raise conflict("Rollback refused", NotebookRefusal.NO_PREVIOUS_VERSION.value)
    await ensure_caller(session, principal)
    try:
        async with session.begin_nested():
            prod.status, prod.environment = FlowVersionStatus.RETIRED, FlowEnvironment.NONE
            await session.flush()
            target.status, target.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
            target.restored_by, target.restored_at = principal.user_id, now
            await session.flush()
    except DBAPIError:
        raise conflict(
            "The previous version cannot run in PROD again", "refused_by_database"
        ) from None
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_ROLLED_BACK,
        events.AGGREGATE_NOTEBOOK,
        found.notebook_id,
        {
            "notebookId": found.notebook_id,
            "kind": found.kind.value,
            "fromVersion": prod.version,
            "toVersion": target.version,
            "flowId": found.flow.id,
            "degradedCanaryRunId": (
                None if prod.degraded_canary_run_id is None else str(prod.degraded_canary_run_id)
            ),
        },
        justification=body.justification,
    )
    await session.flush()


async def _restart_candidate_shadows(
    session: AsyncSession,
    found: RequestNotebook,
    candidate: db.ConnectorVersion,
    restored: db.ConnectorVersion,
    now: datetime,
) -> None:
    """PROD changed under the candidate in TEST: its shadows start again against the
    restored version."""
    await _abort_shadows(session, candidate, now)
    _start_shadows(session, found, candidate, restored, bool(candidate.reads_changed), now)


async def _rollback_request(
    session: AsyncSession,
    principal: Principal,
    found: RequestNotebook,
    body: NotebookRollback,
    now: datetime,
) -> None:
    """Roll a request notebook back to its previous version. The policy already refuses a
    rollback without a PROD or previous version; the conflict after it only narrows the
    types."""
    prod = found.prod
    previous: db.ConnectorVersion | None = None
    if prod is not None:
        target_id = await connector_store.rollback_target_id(session, prod)
        previous = next((r for r in found.versions if r.id == target_id), None)
    passes = previous is not None and await _request_passes_today(session, found, previous)
    _rollback_decision(
        principal,
        ConnectorRollbackFacts(
            prod_version=None if prod is None else prod.version,
            prod_status=None if prod is None else prod.status,
            previous_version=None if previous is None else previous.version,
            restore_previous=None if prod is None else prod.restore_previous,
            previous_passes_today=passes,
        ),
        body,
    )
    if prod is None or previous is None:
        raise conflict("Rollback refused", NotebookRefusal.NO_PREVIOUS_VERSION.value)
    await ensure_caller(session, principal)
    candidate = next(
        (r for r in found.versions if r.status is ConnectorVersionStatus.IN_TEST), None
    )
    prod.status = ConnectorVersionStatus.RETIRED
    await session.flush()
    previous.status = ConnectorVersionStatus.IN_PROD
    previous.restored_by, previous.restored_at = principal.user_id, now
    await session.flush()
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=found.connector_id,
        version_id=previous.id,
        from_version_id=prod.id,
        kind=ConnectorActivationKind.ROLLBACK,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.justification,
    )
    session.add(activation)
    if candidate is not None:
        await _restart_candidate_shadows(session, found, candidate, previous, now)
    await session.flush()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_ROLLED_BACK,
        events.AGGREGATE_NOTEBOOK,
        found.notebook_id,
        {
            "notebookId": found.notebook_id,
            "kind": found.kind.value,
            "activationId": str(activation.id),
            "fromVersion": prod.version,
            "toVersion": previous.version,
            "toCompiledSha256": previous.compiled_sha256,
        },
        justification=body.justification,
    )
    await session.flush()


__all__ = [
    "approve_owner",
    "deploy",
    "mark_degraded",
    "promote",
    "promotion_gate",
    "rollback",
    "version_facts",
    "version_view",
]
