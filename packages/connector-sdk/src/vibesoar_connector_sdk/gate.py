"""Approval gate: decide before execution whether a run needs four-eyes (NFR-05, NFR-16).

The rule is pluggable. ``RiskClassApprovalRule`` is the local default until the policy
package (VS-011) provides the bank's rules; anything with a matching ``requirement``
method can replace it.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from vibesoar_connector_sdk.catalog import ActionCatalog, ActionParams, ActionSpec
from vibesoar_connector_sdk.errors import DryRunNotSupportedError
from vibesoar_contracts.actions import ActionRunCreate
from vibesoar_contracts.enums import ActionRunStatus, RiskClass


@dataclass(frozen=True)
class ApprovalRequirement:
    approvals_needed: int
    reasons: tuple[str, ...] = ()

    @property
    def required(self) -> bool:
        return self.approvals_needed > 0


class ApprovalRule(Protocol):
    def requirement(
        self, spec: ActionSpec, params: ActionParams, *, dry_run: bool
    ) -> ApprovalRequirement: ...


DEFAULT_APPROVALS_BY_RISK: Mapping[RiskClass, int] = {
    RiskClass.LOW: 0,
    RiskClass.MEDIUM: 0,
    RiskClass.HIGH: 1,
    RiskClass.CRITICAL: 2,
}


@dataclass(frozen=True)
class RiskClassApprovalRule:
    """Approvals by risk class; above the blast-radius limit at least one approval.

    Dry runs change nothing and never need approval.
    """

    approvals_by_risk: Mapping[RiskClass, int] = field(
        default_factory=lambda: dict(DEFAULT_APPROVALS_BY_RISK)
    )

    def requirement(
        self, spec: ActionSpec, params: ActionParams, *, dry_run: bool
    ) -> ApprovalRequirement:
        if dry_run:
            return ApprovalRequirement(0)
        needed = self.approvals_by_risk.get(spec.risk_class, 1)
        reasons: list[str] = []
        if needed:
            reasons.append(f"risk class {spec.risk_class.value}")
        if spec.exceeds_blast_radius(params):
            needed = max(needed, 1)
            reasons.append(
                f"{len(set(params.targets()))} targets exceed the blast-radius limit "
                f"of {spec.blast_radius_limit}"
            )
        return ApprovalRequirement(needed, tuple(reasons))


@dataclass(frozen=True)
class RunPlan:
    """A validated request: what to store and in which status the run starts."""

    spec: ActionSpec
    params: ActionParams
    dry_run: bool
    targets: tuple[str, ...]
    approval: ApprovalRequirement

    @property
    def initial_status(self) -> ActionRunStatus:
        if self.approval.required:
            return ActionRunStatus.WAITING_FOR_APPROVAL
        return ActionRunStatus.QUEUED


def plan_run(catalog: ActionCatalog, rule: ApprovalRule, request: ActionRunCreate) -> RunPlan:
    """Validate a run request against the catalog and apply the approval rule.

    Raises ``UnknownActionError``, ``InvalidParamsError`` or ``DryRunNotSupportedError``.
    """
    spec = catalog.get(request.action_id)
    if request.dry_run and not spec.supports_dry_run:
        msg = f"action {spec.id} does not support dry runs"
        raise DryRunNotSupportedError(msg)
    params = spec.parse_params(request.params)
    return RunPlan(
        spec=spec,
        params=params,
        dry_run=request.dry_run,
        targets=tuple(dict.fromkeys(params.targets())),
        approval=rule.requirement(spec, params, dry_run=request.dry_run),
    )
