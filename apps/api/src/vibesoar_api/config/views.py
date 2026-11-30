"""Database rows of the configuration life cycle as contract models."""

import json
from collections.abc import Mapping
from uuid import UUID

from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.config import (
    AccessTestEnvironment,
    AccessTestRun,
    ConfigActivation,
    ConfigCheck,
    ConfigFailure,
    ConfigLoad,
    ConfigVersion,
    ConfigVersionRef,
    ShadowBreakdown,
    ShadowCounts,
    ShadowEvaluation,
)
from vibesoar_db import models as db


def compiled_text(row: db.ConfigVersion) -> str | None:
    """The stored compiled value in its canonical form (``CompiledRbac.to_json``): keys
    sorted, two-space indent, ASCII only, one trailing newline. Its SHA-256 must equal
    ``compiled_sha256``; ``jsonb`` keeps the values, the canonical form fixes the order."""
    if row.compiled is None:
        return None
    return json.dumps(row.compiled, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def version_of(row: db.ConfigVersion) -> ConfigVersion:
    return ConfigVersion(
        id=str(row.id),
        domain=row.domain,
        version=row.version,
        origin=row.origin,
        commit_sha=row.commit_sha,
        content_sha256=row.content_sha256,
        compiled_sha256=row.compiled_sha256,
        schema_version=row.schema_version,
        status=row.status,
        author_id=row.author_id,
        contributor_ids=list(row.contributor_ids),
        committed_at=row.committed_at,
        synced_at=row.synced_at,
        deployed_by=row.deployed_by,
        deployed_at=row.deployed_at,
        justification=row.justification,
        promoted_by=row.promoted_by,
        promoted_at=row.promoted_at,
        restored_by=row.restored_by,
        restored_at=row.restored_at,
        degraded_at=row.degraded_at,
        wider=row.wider,
        narrower=row.narrower,
        emergency=row.emergency,
        restore_previous=row.restore_previous,
    )


def ref_of(row: db.ConfigVersion) -> ConfigVersionRef:
    return ConfigVersionRef(
        domain=row.domain, version=row.version, commit_sha=row.commit_sha, status=row.status
    )


def check_of(row: db.ConfigCheck) -> ConfigCheck:
    return ConfigCheck(
        kind=row.kind,
        passed=row.passed,
        compiled_sha256=row.compiled_sha256,
        failures=[ConfigFailure.model_validate(f) for f in row.failures],
        failure_count=row.failure_count,
        checked_at=row.checked_at,
    )


def test_run_of(row: db.AccessTestRun, version: int, domain: db.ConfigVersion) -> AccessTestRun:
    return AccessTestRun(
        id=str(row.id),
        domain=domain.domain,
        version=version,
        environment=row.environment,
        status=row.status,
        compiled_sha256=row.compiled_sha256,
        suite_sha256=row.suite_sha256,
        process_instance=(
            row.process_instance if row.environment is AccessTestEnvironment.PROD else None
        ),
        requested_by=row.requested_by,
        guardrail_decisions=row.guardrail_decisions,
        guardrail_failures=row.guardrail_failures,
        cases_total=row.cases_total,
        cases_passed=row.cases_passed,
        cases_failed=row.cases_failed,
        failed_case_ids=list(row.failed_case_ids),
        removed_case_ids=list(row.removed_case_ids),
        changed_case_ids=list(row.changed_case_ids),
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def shadow_of(
    row: db.ConfigShadowEvaluation, version: db.ConfigVersion, numbers: Mapping[UUID, int]
) -> ShadowEvaluation:
    return ShadowEvaluation(
        id=str(row.id),
        domain=version.domain,
        version=version.version,
        prod_version=numbers[row.prod_version_id],
        status=row.status,
        started_at=row.started_at,
        ended_at=row.ended_at,
        counts=ShadowCounts(
            same=row.same, newly_allowed=row.newly_allowed, newly_denied=row.newly_denied
        ),
        breakdown=[ShadowBreakdown.model_validate(b) for b in row.breakdown][:2000],
    )


def activation_of(row: db.ConfigActivation, numbers: Mapping[UUID, int]) -> ConfigActivation:
    return ConfigActivation(
        id=str(row.id),
        domain=row.domain,
        version=numbers[row.version_id],
        from_version=None if row.from_version_id is None else numbers[row.from_version_id],
        kind=row.kind,
        activated_by=row.activated_by,
        activated_at=row.activated_at,
    )


def load_of(row: db.ConfigLoad, number: int) -> ConfigLoad:
    return ConfigLoad(
        process_instance=row.process_instance,
        process_kind=row.process_kind,
        domain=row.domain,
        version=number,
        status=row.status,
        refusal=row.refusal,
        loaded_at=row.loaded_at,
        last_seen_at=row.last_seen_at,
    )


def approval_of(row: db.Approval) -> Approval:
    return Approval(
        id=str(row.id),
        subject_type=row.subject_type,
        subject_id=row.subject_id,
        step=row.step,
        requested_by=row.requested_by,
        approver_group_id=row.approver_group_id,
        approver_id=row.approver_id,
        decision=row.decision,
        note=row.note,
        decided_at=row.decided_at,
    )
