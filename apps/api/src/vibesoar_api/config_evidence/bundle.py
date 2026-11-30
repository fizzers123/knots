"""The evidence bundle of one version (ADR 0017 section 2, step 8).

Everything comes from the configuration tables of CF-020 and CF-021 and from the audit
trail, never from the version's own claims:

- the version (commit, author, contributors, deployer, promoter, hashes, flags);
- the structural and text diff against the version it replaced in PROD (or, never
  promoted, the PROD version its impact report was computed against);
- the latest checks, every run of both suites, the latest impact report (its hash and
  totals; a platform admin's without read counts), every shadow evaluation;
- the owner approvals with their times, the justification given at deploy-test;
- the gate as the promoter passed it, rebuilt from the ``config.promoted_to_prod`` audit
  record (every check passed, with the evidence that record names);
- every activation to or away from the version (promotion, rollback, break-glass, and the
  one that replaced it), and the processes that loaded it (``config_loads``).

Ids, hashes, counts, schema paths, case ids and reason codes only; never a value of a
work item (NFR-07).
"""

from datetime import datetime
from uuid import UUID

from knots.repository import ContentRepository
from pydantic import JsonValue, ValidationError
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import service, store
from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.config.views import (
    activation_of,
    approval_of,
    check_of,
    load_of,
    shadow_of,
    test_run_of,
    version_of,
)
from vibesoar_api.config_evidence.rules import EvidenceBasis, with_read_counts
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.config import (
    AUDIT_PROMOTED_TO_PROD,
    AccessImpact,
    AccessTestEnvironment,
    ConfigCheckKind,
    ConfigDiff,
    ConfigDiffQuery,
    ConfigDomainId,
    ConfigEvidence,
    ConfigGateCheck,
    ConfigGateCheckName,
    ConfigPromotionGate,
)
from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db import models as db
from vibesoar_policy.config.impact import without_read_counts

MAX_ROWS = 200


def for_reader(report: AccessImpact, basis: EvidenceBasis) -> AccessImpact:
    """The impact report as the caller reads it: a platform admin without read counts
    (``vibesoar_policy.config.impact.without_read_counts``, as ``getConfigImpact``), with
    the stored report's hash."""
    return report if with_read_counts(basis) else without_read_counts(report)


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


async def _activations(session: AsyncSession, row: db.ConfigVersion) -> list[db.ConfigActivation]:
    found = await session.scalars(
        select(db.ConfigActivation)
        .where(
            db.ConfigActivation.domain == row.domain,
            or_(
                db.ConfigActivation.version_id == row.id,
                db.ConfigActivation.from_version_id == row.id,
            ),
        )
        .order_by(db.ConfigActivation.activated_at, db.ConfigActivation.id)
        .limit(MAX_ROWS)
    )
    return list(found)


def _against(
    row: db.ConfigVersion,
    activations: list[db.ConfigActivation],
    impact: db.AccessImpact | None,
    numbers: dict[UUID, int],
) -> int | None:
    """The version this one replaced in PROD; never promoted, the one its impact report
    compared it with; neither (the baseline, a draft): none."""
    entered = next(
        (a for a in activations if a.version_id == row.id and a.from_version_id is not None),
        None,
    )
    if entered is not None and entered.from_version_id is not None:
        return numbers.get(entered.from_version_id)
    if impact is not None:
        return numbers.get(impact.against_version_id)
    return None


async def _diff(
    session: AsyncSession,
    principal: Principal,
    settings: ConfigApiSettings,
    row: db.ConfigVersion,
    against: int | None,
    repository: ContentRepository,
) -> ConfigDiff | None:
    """The diff against the replaced version, or ``None``. When one side did not compile,
    the bundle shows the checks instead."""
    if against is None or against == row.version:
        return None
    try:
        return await service.get_diff(
            session,
            principal,
            settings,
            row.domain,
            row.version,
            ConfigDiffQuery(against=str(against)),
            repository,
        )
    except ApiError:
        return None


def _text(value: JsonValue) -> str | None:
    return value if isinstance(value, str) else None


def _number(value: JsonValue) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


async def promotion_record(
    session: AsyncSession, row: db.ConfigVersion
) -> dict[str, JsonValue] | None:
    """The payload of the ``config.promoted_to_prod`` audit record of the version."""
    details = await session.scalar(
        select(db.AuditRecord.details)
        .where(
            db.AuditRecord.action == AUDIT_PROMOTED_TO_PROD,
            db.AuditRecord.resource == f"config_version:{row.domain.value}:{row.version}",
        )
        .order_by(db.AuditRecord.seq.desc())
        .limit(1)
    )
    if details is None:
        return None
    payload = details.get("payload")
    return payload if isinstance(payload, dict) else None


def gate_of(
    row: db.ConfigVersion,
    payload: dict[str, JsonValue],
    run: db.AccessTestRun | None,
    settings: ConfigApiSettings,
) -> ConfigPromotionGate | None:
    """The gate as the promoter passed it: every check passed (a promotion happens only
    then), with the evidence its audit record names. ``None`` if the record does not
    describe this version or cannot be read."""
    if (
        row.commit_sha is None
        or row.compiled_sha256 is None
        or row.promoted_at is None
        or payload.get("compiledSha256") != row.compiled_sha256
    ):
        return None
    reviewed = payload.get("reviewedShadowEvaluationIds")
    shadow_ids = [i for i in reviewed if isinstance(i, str)] if isinstance(reviewed, list) else []
    hours = _number(payload.get("shadowHours"))
    decisions = _number(payload.get("shadowDecisions"))
    approval = _text(payload.get("ownerApprovalId"))
    changed = [] if run is None else list(run.changed_case_ids)
    by_name: dict[ConfigGateCheckName, dict[str, object]] = {
        ConfigGateCheckName.ACCESS_SUITE: {"case_ids_changed": changed},
        ConfigGateCheckName.SHADOW: {
            "waived": payload.get("shadowWaived") is True,
            "shadow_evaluation_ids": shadow_ids,
            "shadow_hours": hours,
            "shadow_decisions": None if decisions is None else int(decisions),
        },
        ConfigGateCheckName.IMPACT_REVIEWED: {"impact_sha256": _text(payload.get("impactSha256"))},
        ConfigGateCheckName.OWNER_APPROVAL: {"approval_id": approval, "waived": approval is None},
        ConfigGateCheckName.JUSTIFICATION: {"justification": row.justification},
    }
    try:
        checks = [
            ConfigGateCheck.model_validate({"name": name, "passed": True, **by_name.get(name, {})})
            for name in ConfigGateCheckName
        ]
        return ConfigPromotionGate(
            domain=row.domain,
            version=row.version,
            commit_sha=row.commit_sha,
            compiled_sha256=row.compiled_sha256,
            allowed=True,
            checks=checks,
            emergency=payload.get("emergency") is True,
            shadow_min_hours=settings.shadow_min_hours,
            shadow_min_decisions=settings.shadow_min_decisions,
            evaluated_at=row.promoted_at,
        )
    except ValidationError:
        return None


async def _test_runs(session: AsyncSession, row: db.ConfigVersion) -> list[db.AccessTestRun]:
    found = await session.scalars(
        select(db.AccessTestRun)
        .where(db.AccessTestRun.version_id == row.id)
        .order_by(db.AccessTestRun.started_at.desc())
        .limit(MAX_ROWS)
    )
    return list(found)


def _last_test_run(runs: list[db.AccessTestRun], until: datetime | None) -> db.AccessTestRun | None:
    """The TEST run the gate read at promotion: the latest finished one by then."""
    finished = [
        r
        for r in runs
        if r.environment is AccessTestEnvironment.TEST
        and r.finished_at is not None
        and (until is None or r.finished_at <= until)
    ]
    return max(finished, key=lambda r: (r.finished_at or r.started_at, r.started_at), default=None)


async def evidence(
    session: AsyncSession,
    principal: Principal,
    basis: EvidenceBasis,
    settings: ConfigApiSettings,
    domain: ConfigDomainId,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> ConfigEvidence:
    """The bundle of ``domain`` version ``number``; 404 for an unknown version."""
    row = await store.version_row(session, domain, number)
    numbers = await store.numbers(session, domain)
    activations = await _activations(session, row)
    impact = await store.latest_impact(session, row)
    runs = await _test_runs(session, row)
    approvals = await session.scalars(
        select(db.Approval)
        .where(
            db.Approval.subject_type == ApprovalSubjectType.CONFIG_VERSION,
            db.Approval.subject_id == str(row.id),
        )
        .order_by(db.Approval.decided_at)
        .limit(20)
    )
    shadows = await session.scalars(
        select(db.ConfigShadowEvaluation)
        .where(db.ConfigShadowEvaluation.version_id == row.id)
        .order_by(db.ConfigShadowEvaluation.started_at.desc())
        .limit(MAX_ROWS)
    )
    loads = await session.scalars(
        select(db.ConfigLoad)
        .where(db.ConfigLoad.version_id == row.id)
        .order_by(db.ConfigLoad.loaded_at.desc())
        .limit(MAX_ROWS)
    )
    promoted = await promotion_record(session, row)
    gate = (
        None
        if promoted is None
        else gate_of(row, promoted, _last_test_run(runs, row.promoted_at), settings)
    )
    against = _against(row, activations, impact, numbers)
    return ConfigEvidence(
        version=version_of(row),
        diff=await _diff(session, principal, settings, row, against, repository),
        checks=[check_of(c) for c in await _checks(session, row)],
        access_test_runs=[test_run_of(r, row.version, row) for r in runs],
        impact=(
            None
            if impact is None
            else for_reader(AccessImpact.model_validate(impact.report), basis)
        ),
        shadow_evaluations=[shadow_of(s, row, numbers) for s in shadows],
        approvals=[approval_of(a) for a in approvals],
        gate=gate,
        activations=[activation_of(a, numbers) for a in activations],
        loads=[load_of(load, row.version) for load in loads],
        justification=row.justification,
        generated_at=now,
    )
