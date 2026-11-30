"""Database rows of the connector life cycle as contract models: ids, counts, hashes,
request names, schema paths and field names only."""

from collections.abc import Mapping
from uuid import UUID

from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.connector_content import (
    ConnectorActivation,
    ConnectorCheck,
    ConnectorFailure,
    ConnectorLoad,
    ConnectorScenarioFailure,
    ConnectorScenarioRun,
    ConnectorShadowKind,
    ConnectorShadowRun,
    ConnectorTestRun,
    ConnectorVersion,
    ConnectorVersionRef,
    PlanDifference,
    PlanShadowCounts,
    ReadShadowCounts,
    ScriptHash,
)
from vibesoar_db import models as db


def script_hashes_of(row: db.ConnectorVersion) -> list[ScriptHash]:
    return [ScriptHash.model_validate(s) for s in row.script_hashes or []]


def version_of(row: db.ConnectorVersion) -> ConnectorVersion:
    return ConnectorVersion(
        id=str(row.id),
        connector_id=row.connector_id,
        version=row.version,
        origin=row.origin,
        commit_sha=row.commit_sha,
        content_sha256=row.content_sha256,
        compiled_sha256=row.compiled_sha256,
        script_hashes=script_hashes_of(row),
        schema_version=row.schema_version,
        reads_changed=row.reads_changed,
        actions_changed=row.actions_changed,
        owner_approval_required=row.owner_approval_required,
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
        restore_previous=row.restore_previous,
    )


def ref_of(row: db.ConnectorVersion) -> ConnectorVersionRef:
    return ConnectorVersionRef(
        connector_id=row.connector_id,
        version=row.version,
        commit_sha=row.commit_sha,
        status=row.status,
    )


def check_of(row: db.ConnectorCheck) -> ConnectorCheck:
    return ConnectorCheck(
        kind=row.kind,
        passed=row.passed,
        compiled_sha256=row.compiled_sha256,
        failures=[ConnectorFailure.model_validate(f) for f in row.failures],
        failure_count=row.failure_count,
        checked_at=row.checked_at,
    )


def test_run_of(row: db.ConnectorTestRun, version: db.ConnectorVersion) -> ConnectorTestRun:
    return ConnectorTestRun(
        id=str(row.id),
        connector_id=version.connector_id,
        version=version.version,
        environment=row.environment,
        status=row.status,
        compiled_sha256=row.compiled_sha256,
        process_instance=row.process_instance,
        requested_by=row.requested_by,
        guardrail_failures=row.guardrail_failures,
        tests_total=row.tests_total,
        tests_passed=row.tests_passed,
        tests_failed=row.tests_failed,
        failed_test_ids=list(row.failed_test_ids),
        script_coverage_percent=row.script_coverage_percent,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def scenario_run_of(
    row: db.ConnectorScenarioRun, version: db.ConnectorVersion
) -> ConnectorScenarioRun:
    return ConnectorScenarioRun(
        id=str(row.id),
        connector_id=version.connector_id,
        version=version.version,
        commit_sha=row.commit_sha,
        check=row.check,
        scenario_id=row.scenario_id,
        scenario_sha256=row.scenario_sha256,
        request_names=list(row.request_names),
        action_ids=list(row.action_ids),
        status=row.status,
        failures=[ConnectorScenarioFailure.model_validate(f) for f in row.failures],
        requested_by=row.requested_by,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def shadow_run_of(
    row: db.ConnectorShadowRun, version: db.ConnectorVersion, numbers: Mapping[UUID, int]
) -> ConnectorShadowRun:
    read = plan = None
    if row.kind is ConnectorShadowKind.READ:
        read = ReadShadowCounts(
            polls=row.polls,
            same=row.same_count,
            changed=row.changed_count,
            new=row.new_count,
            missing=row.missing_count,
            errors=row.error_count,
            changed_fields=list(row.changed_fields),
        )
    else:
        plan = PlanShadowCounts(
            runs=row.plan_runs,
            same=row.plan_same,
            differing=[PlanDifference.model_validate(d) for d in row.plan_differing],
            render_errors=row.plan_render_errors,
        )
    return ConnectorShadowRun(
        id=str(row.id),
        connector_id=version.connector_id,
        version=version.version,
        prod_version=numbers[row.prod_version_id],
        kind=row.kind,
        status=row.status,
        read=read,
        plan=plan,
        started_at=row.started_at,
        ended_at=row.ended_at,
    )


def activation_of(row: db.ConnectorActivation, numbers: Mapping[UUID, int]) -> ConnectorActivation:
    return ConnectorActivation(
        id=str(row.id),
        connector_id=row.connector_id,
        version=numbers[row.version_id],
        from_version=None if row.from_version_id is None else numbers[row.from_version_id],
        kind=row.kind,
        activated_by=row.activated_by,
        activated_at=row.activated_at,
        reason=row.reason,
    )


def load_of(row: db.ConnectorLoad, version: int) -> ConnectorLoad:
    return ConnectorLoad(
        process_instance=row.process_instance,
        process_kind=row.process_kind,
        connector_id=row.connector_id,
        version=version,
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
