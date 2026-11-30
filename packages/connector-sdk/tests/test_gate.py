from dataclasses import dataclass

import pytest

from vibesoar_connector_sdk import (
    ActionCatalog,
    ActionParams,
    ActionSpec,
    ApprovalRequirement,
    DryRunNotSupportedError,
    InvalidParamsError,
    RiskClassApprovalRule,
    UnknownActionError,
    plan_run,
)
from vibesoar_connector_sdk.testing import fake_actions
from vibesoar_contracts.actions import ActionRunCreate
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ActionRunStatus

CATALOG = ActionCatalog(fake_actions("fake-edr", "fake"))
RULE = RiskClassApprovalRule()


def request(
    action_id: str, params: dict[str, JsonValue] | None = None, *, dry_run: bool = False
) -> ActionRunCreate:
    return ActionRunCreate(
        action_id=action_id,
        params=params or {},
        dry_run=dry_run,
        idempotency_key="key-00000001",
    )


def devices(n: int) -> dict[str, JsonValue]:
    return {"deviceIds": [f"device:d{i}" for i in range(n)]}


@pytest.mark.parametrize(
    ("action_id", "params", "approvals"),
    [
        ("fake.collect_logs", {}, 0),
        ("fake.isolate_device", devices(1), 0),
        ("fake.disable_account", {}, 1),
        ("fake.wipe_device", devices(1), 2),
    ],
)
def test_risk_class_decides_the_number_of_approvals(
    action_id: str, params: dict[str, JsonValue], approvals: int
) -> None:
    plan = plan_run(CATALOG, RULE, request(action_id, params))
    assert plan.approval.approvals_needed == approvals
    expected = ActionRunStatus.WAITING_FOR_APPROVAL if approvals else ActionRunStatus.QUEUED
    assert plan.initial_status is expected


def test_blast_radius_above_limit_needs_approval() -> None:
    at_limit = plan_run(CATALOG, RULE, request("fake.isolate_device", devices(5)))
    above = plan_run(CATALOG, RULE, request("fake.isolate_device", devices(6)))

    assert at_limit.initial_status is ActionRunStatus.QUEUED
    assert above.initial_status is ActionRunStatus.WAITING_FOR_APPROVAL
    assert above.approval.approvals_needed == 1
    assert any("blast-radius" in reason for reason in above.approval.reasons)
    assert len(above.targets) == 6


def test_dry_run_needs_no_approval() -> None:
    plan = plan_run(CATALOG, RULE, request("fake.wipe_device", devices(3), dry_run=True))
    assert plan.dry_run
    assert plan.initial_status is ActionRunStatus.QUEUED


def test_dry_run_on_action_without_support_is_rejected() -> None:
    with pytest.raises(DryRunNotSupportedError):
        plan_run(CATALOG, RULE, request("fake.collect_logs", dry_run=True))


def test_unknown_action_and_bad_params_are_rejected() -> None:
    with pytest.raises(UnknownActionError):
        plan_run(CATALOG, RULE, request("fake.unknown"))
    with pytest.raises(InvalidParamsError):
        plan_run(CATALOG, RULE, request("fake.isolate_device", {"deviceIds": "x"}))


def test_rule_is_pluggable() -> None:
    @dataclass(frozen=True)
    class EverythingNeedsTwo:
        def requirement(
            self, spec: ActionSpec, params: ActionParams, *, dry_run: bool
        ) -> ApprovalRequirement:
            return ApprovalRequirement(2, ("bank policy",))

    plan = plan_run(CATALOG, EverythingNeedsTwo(), request("fake.collect_logs"))
    assert plan.approval.approvals_needed == 2
    assert plan.initial_status is ActionRunStatus.WAITING_FOR_APPROVAL


def test_approvals_by_risk_can_be_configured() -> None:
    """A risk class missing from the mapping fails closed: one approval."""
    from vibesoar_contracts.enums import RiskClass

    strict = RiskClassApprovalRule({RiskClass.LOW: 1})
    assert plan_run(CATALOG, strict, request("fake.collect_logs")).approval.approvals_needed == 1
    assert plan_run(CATALOG, strict, request("fake.disable_account")).approval.required
