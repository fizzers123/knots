"""``PolicySet``: every rule table of the policy as one frozen value (CF-010, ADR 0017).

The decision functions of ``engine``, ``four_eyes``, ``roles``, ``jit`` and
``need_to_know`` read their tables from ``active.active_policy()``, which is a
``PolicySet``. The tables that ran before configuration became content are
``baseline.BASELINE``. This module holds the value type, the vocabulary its tables are
written in (scopes, approval steps, exclusions) and its canonical JSON, the form the
golden snapshot ``packages/policy/tests/golden/policy-2026-11.json`` and the compiled
RBAC documents (CF-011) are compared and hashed in.

What a ``PolicySet`` cannot express stays in code, next to the functions that apply it
(ADR 0017, guardrails G1 to G17): deny by default, the classification cap, CID masking,
segregation of duties, canary items, the resource kinds per action and the meaning of
every scope.
"""

import hashlib
import json
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Self

from pydantic import Field, JsonValue, TypeAdapter

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import ApprovalSubjectType, Priority, RiskClass, Role, TicketType
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_policy.model import Action


class Scope(StrEnum):
    GLOBAL = "global"
    """Any resource of the right kind."""
    WORK = "work"
    """Member of the resource's assignment group, or its assignee."""
    INVOLVED = "involved"
    """``WORK``, or the requester, or the data owner."""
    APPROVAL = "approval"
    """``INVOLVED``, or the resource is waiting for an approval decision."""
    PROVENANCE = "provenance"
    """``INVOLVED``, or an ``internal`` request ticket behind the provenance of an entity
    that a ticket in the subject's ``WORK`` scope references (``provenance_links``)."""
    NAMED = "named"
    """``employee``: requester, creator, the person a request is for, or an approver of
    one of its steps. Not watches, not mentions, not the team (ADR 0012)."""
    RAISED = "raised"
    """``employee``: requester, creator or the person a request is for."""
    LINKED = "linked"
    """``SIGNAL_READ``: only signals linked to a ticket the subject reads."""
    BREACH_PARENT = "breach_parent"
    """A per-type read of ``incident`` only (G14): the parent incident of a ``data_breach``
    the subject works (``Resource.breach_children``), read only, CID masked, no signals
    (ADR 0028 PD7)."""


class ApproverScope(StrEnum):
    ANY = "any"
    """Any holder of one of the step's roles."""
    ASSIGNMENT_GROUP = "assignment_group"
    """A member of the resource's assignment group, for example Network Security."""
    DATA_OWNER = "data_owner"
    """The business owner named on the resource."""
    ASSIGNED = "assigned"
    """The person routing assigned this step to (``Resource.step_assignees``)."""
    GROUP = "group"
    """A member of the team the step names (``ApprovalStep.group``), for example the DPO
    team of a breach's controller (ADR 0028 PD7; reused by ADR 0029's reveal steps)."""


@dataclass(frozen=True)
class ApprovalStep:
    roles: frozenset[Role]
    scope: ApproverScope = ApproverScope.ANY
    group: str | None = None
    """The team of a ``group`` step, and only of one (``__post_init__``)."""

    def __post_init__(self) -> None:
        if (self.scope is ApproverScope.GROUP) != (self.group is not None):
            msg = "exactly a group step names its group"
            raise ValueError(msg)


class BreachStep(StrEnum):
    """The approval steps of a personal-data breach, per controller (ADR 0028 PD7):
    ``breaches.<controller>.<step>`` in ``approvals.yaml``."""

    ASSESSMENT = "assessment"
    """The DPO's sign-off of the assessment, the risk evaluation included (step ``dpo``)."""
    DRAFT = "draft"
    """An authority notification draft."""
    NOTICE = "notice"
    """A data-subject notice."""

    @property
    def subject_type(self) -> ApprovalSubjectType:
        return BREACH_SUBJECTS[self]


BREACH_SUBJECTS: Mapping[BreachStep, ApprovalSubjectType] = MappingProxyType(
    {
        BreachStep.ASSESSMENT: ApprovalSubjectType.BREACH_ASSESSMENT,
        BreachStep.DRAFT: ApprovalSubjectType.BREACH_DRAFT,
        BreachStep.NOTICE: ApprovalSubjectType.BREACH_NOTICE,
    }
)
"""The approval subject of each breach step (the ``approvals`` table)."""


class InsiderStep(StrEnum):
    """The approval steps of an insider case (ADR 0029 IR5, IRG6, IR6): ``insider.<step>``
    in ``approvals.yaml``."""

    REVEAL = "reveal"
    """A subject reveal: HR, then Legal (``hr_case_officer`` of ``hr-er``, then
    ``legal_counsel`` of ``legal`` in the demo)."""
    COLLECTION = "collection"
    """A collection request: Legal."""
    EXTENSION = "extension"
    """An extension of the review date: Legal."""
    START = "start"
    """Legal's approval before a whistleblowing case leaves ``open`` (IR2's trigger table,
    AN-044). Optional in a document (a version without it decides no start: fail closed)."""

    @property
    def subject_type(self) -> ApprovalSubjectType:
        return INSIDER_SUBJECTS[self]


INSIDER_SUBJECTS: Mapping[InsiderStep, ApprovalSubjectType] = MappingProxyType(
    {
        InsiderStep.REVEAL: ApprovalSubjectType.INSIDER_REVEAL,
        InsiderStep.COLLECTION: ApprovalSubjectType.INSIDER_COLLECTION,
        InsiderStep.EXTENSION: ApprovalSubjectType.INSIDER_EXTENSION,
        InsiderStep.START: ApprovalSubjectType.INSIDER_START,
    }
)
"""The approval subject of each insider step (the ``approvals`` table)."""


@dataclass(frozen=True)
class ApprovalRequirement:
    steps: tuple[ApprovalStep, ...]

    @property
    def approvals_needed(self) -> int:
        return len(self.steps)


ALWAYS_ACTIVE: frozenset[Role] = frozenset({Role.EMPLOYEE})
"""Active for the whole session whenever eligible; never activated or deactivated."""

LATE_ROLES: frozenset[Role] = frozenset({Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL})
"""Roles added after ``rbac`` version 1 (AN-020). A version configures one by naming it in
``defaultOrder`` (with its row, duration and step-up); an unconfigured one has an empty
row, cannot be activated and holds nothing. An empty row of a late role is left out of the
canonical JSON, so version 1, the golden snapshot and every stored compiled value keep
their bytes and hashes; loading puts the empty row back."""


@dataclass(frozen=True)
class Exclusion:
    """``role`` is never active together with any of ``excludes``."""

    rule: RoleConflictRule
    role: Role
    excludes: frozenset[Role]


def _frozen[K, V](table: Mapping[K, V]) -> Mapping[K, V]:
    return MappingProxyType(dict(table))


def _frozen_rows[K, R, V](table: Mapping[K, Mapping[R, V]]) -> Mapping[K, Mapping[R, V]]:
    return MappingProxyType({key: _frozen(row) for key, row in table.items()})


@dataclass(frozen=True, slots=True)
class PolicySet:
    """Every rule table, frozen. Construct it with plain dicts and sets: every mapping is
    copied into a read-only view, so a ``PolicySet`` never changes after it is built.

    Each field names the module table it replaced; those module names are aliases of
    the fields of ``BASELINE`` now, for the tests that iterate them.
    """

    rules: Mapping[Role, Mapping[Action, Scope]]
    """``engine.RULES``: the scope of each action per role. Missing means denied."""
    type_read_rules: Mapping[Role, Mapping[TicketType, Scope]]
    """``engine.TYPE_READ_RULES`` (GP-009): a wider ``ticket.read`` scope per ticket type."""
    role_max_risk: Mapping[Role, RiskClass]
    """``engine.ROLE_MAX_RISK``: the highest action risk class a role may request."""
    portal_types: frozenset[TicketType]
    """``engine.PORTAL_TYPES``: what ``portal.create`` may raise (ADR 0012)."""
    action_requirements: Mapping[RiskClass, ApprovalRequirement]
    """``four_eyes.ACTION_REQUIREMENTS``: approval steps per action risk class."""
    blast_radius_step: ApprovalStep
    """``four_eyes.BLAST_RADIUS_STEP``: added over the blast-radius limit (NFR-16)."""
    request_requirements: Mapping[TicketType, ApprovalRequirement]
    """``four_eyes.REQUEST_REQUIREMENTS``: approval steps per request ticket type."""
    routed_requirements: Mapping[TicketType, ApprovalRequirement]
    """``four_eyes.ROUTED_REQUIREMENTS``: steps routing assigned to named people."""
    access_session_requirement: ApprovalRequirement
    """``four_eyes.ACCESS_SESSION_REQUIREMENT``: JIT access that is not auto-approved."""
    reclassify_downgrade_requirement: ApprovalRequirement
    """``four_eyes.RECLASSIFY_DOWNGRADE_REQUIREMENT``: lowering a classification."""
    platform_requirement: ApprovalRequirement
    """``four_eyes.PLATFORM_REQUIREMENT``: a second admin for platform changes."""
    role_order: tuple[Role, ...]
    """``roles.ROLE_ORDER``: least privileged first, for the default role."""
    step_up_roles: frozenset[Role]
    """``roles.STEP_UP_ROLES``: activating these needs a fresh step-up."""
    max_duration: Mapping[Role, timedelta]
    """``roles.MAX_DURATION``: the longest activation per role."""
    conflict_matrix: tuple[Exclusion, ...]
    """``roles.CONFLICT_MATRIX``: roles never active together."""
    standing_roles_max_unconfirmed: timedelta
    """``roles.STANDING_ROLES_MAX_UNCONFIRMED``: background authority without the IdP."""
    open_incident_states: frozenset[str]
    """``jit.OPEN_INCIDENT_STATES``: the allowlist of open incident states."""
    auto_approve_priorities: frozenset[Priority]
    """``jit.AUTO_APPROVE_PRIORITIES``: incident priorities that may auto-approve."""
    auto_approve_roles: frozenset[str]
    """``jit.DEFAULT_AUTO_APPROVE_ROLES``: PAM roles that may be auto-approved."""
    roles_with_need_to_know: frozenset[Role]
    """``need_to_know.ROLES_WITH_NEED_TO_KNOW``: roles that may read an envelope."""
    work_type_rules: Mapping[Role, Mapping[TicketType, Scope]] = field(default_factory=dict)
    """``workByTicketType`` (AN-010, ADR 0028 PD7): the work actions
    (``vocabulary.WORK_BY_TYPE_ACTIONS``) on one ticket type, at most ``work``. Empty in
    the baseline, and left out of the canonical JSON while empty."""
    reveal_type_rules: Mapping[Role, Mapping[TicketType, Scope]] = field(default_factory=dict)
    """``revealByTicketType`` (AN-046): ``cid.reveal`` on one per-type-only ticket type, at
    most ``work`` and only where the role works the type (:meth:`reveal_scope`). Empty in
    the baseline, and left out of the canonical JSON while empty."""
    group_bound_approvers: frozenset[str] = frozenset()
    """``groupBoundApprovers``: teams whose members decide only ``group`` steps naming
    their own team (the guard of ADR 0028 PD7, ``four_eyes.bound_groups``)."""
    breach_requirements: Mapping[str, Mapping[BreachStep, ApprovalRequirement]] = field(
        default_factory=dict
    )
    """``breaches.<controller>``: the approval steps of a breach per controller and step."""
    insider_requirements: Mapping[InsiderStep, ApprovalRequirement] = field(default_factory=dict)
    """``insider.<step>`` (AN-020, ADR 0029): the steps of a reveal, a collection request
    and an extension. Empty in the baseline and left out of the canonical JSON while empty."""
    legal_hold_release_requirement: ApprovalRequirement | None = None
    """``legalHolds.release`` (ADR 0029 IR7): who decides a hold's release. A table of its
    own, outside the general ones, so a bank may name a bound DPO group here. ``None`` in
    the baseline: no release can be decided (fail closed)."""

    def __post_init__(self) -> None:
        freeze = object.__setattr__
        freeze(self, "rules", _frozen_rows({**{key: {} for key in LATE_ROLES}, **self.rules}))
        freeze(self, "type_read_rules", _frozen_rows(self.type_read_rules))
        freeze(self, "role_max_risk", _frozen(self.role_max_risk))
        freeze(self, "portal_types", frozenset(self.portal_types))
        freeze(self, "action_requirements", _frozen(self.action_requirements))
        freeze(self, "request_requirements", _frozen(self.request_requirements))
        freeze(self, "routed_requirements", _frozen(self.routed_requirements))
        freeze(self, "role_order", tuple(self.role_order))
        freeze(self, "step_up_roles", frozenset(self.step_up_roles))
        freeze(self, "max_duration", _frozen(self.max_duration))
        freeze(self, "conflict_matrix", tuple(self.conflict_matrix))
        freeze(self, "open_incident_states", frozenset(self.open_incident_states))
        freeze(self, "auto_approve_priorities", frozenset(self.auto_approve_priorities))
        freeze(self, "auto_approve_roles", frozenset(self.auto_approve_roles))
        freeze(self, "roles_with_need_to_know", frozenset(self.roles_with_need_to_know))
        freeze(self, "work_type_rules", _frozen_rows(self.work_type_rules))
        freeze(self, "reveal_type_rules", _frozen_rows(self.reveal_type_rules))
        freeze(self, "group_bound_approvers", frozenset(self.group_bound_approvers))
        freeze(self, "breach_requirements", _frozen_rows(self.breach_requirements))
        freeze(self, "insider_requirements", _frozen(self.insider_requirements))

    def work_scope(
        self, role: Role, ticket_type: TicketType, team_ids: AbstractSet[str]
    ) -> Scope | None:
        """The ``workByTicketType`` scope ``role`` holds on ``ticket_type`` for a person in
        ``team_ids``. A floor in code (ADR 0028 PD7, AN-015): an ``approver``'s per-type
        work applies only to a member of a bound group (``groupBoundApprovers``), so an
        approver outside the DPO teams gains nothing from it. The engine and the impact
        report both ask here, so what the report counts is what the engine grants."""
        if role is Role.APPROVER and not (frozenset(team_ids) & self.group_bound_approvers):
            return None
        return self.work_type_rules.get(role, {}).get(ticket_type)

    def reveal_scope(
        self, role: Role, ticket_type: TicketType, team_ids: AbstractSet[str]
    ) -> Scope | None:
        """The ``revealByTicketType`` scope ``role`` holds on ``ticket_type`` for a person
        in ``team_ids`` (AN-046): only where the role works the type after the floor of
        :meth:`work_scope` (an ``approver`` only in a bound group). It never unmasks alone:
        the engine still needs ``cid`` clearance (``classification.clearance``)."""
        if self.work_scope(role, ticket_type, team_ids) is None:
            return None
        return self.reveal_type_rules.get(role, {}).get(ticket_type)

    def to_json(self) -> str:
        """The canonical JSON (:func:`canonical_json`)."""
        return canonical_json(self)

    def sha256(self) -> str:
        """SHA-256 (hex) of the canonical JSON, encoded as UTF-8."""
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_json(cls, text: str | bytes) -> Self:
        """Load a canonical JSON snapshot, validated (unknown keys and values refused)."""
        return cls.from_snapshot(PolicySnapshot.model_validate_json(text))

    @classmethod
    def from_snapshot(cls, snapshot: "PolicySnapshot") -> Self:
        return cls(
            rules=snapshot.rules,
            type_read_rules=snapshot.type_read_rules,
            role_max_risk=snapshot.role_max_risk,
            portal_types=frozenset(snapshot.portal_types),
            action_requirements=_requirements(snapshot.action_requirements),
            blast_radius_step=snapshot.blast_radius_step.to_step(),
            request_requirements=_requirements(snapshot.request_requirements),
            routed_requirements=_requirements(snapshot.routed_requirements),
            access_session_requirement=_requirement(snapshot.access_session_requirement),
            reclassify_downgrade_requirement=_requirement(
                snapshot.reclassify_downgrade_requirement
            ),
            platform_requirement=_requirement(snapshot.platform_requirement),
            role_order=snapshot.role_order,
            step_up_roles=frozenset(snapshot.step_up_roles),
            max_duration={
                role: timedelta(seconds=seconds)
                for role, seconds in snapshot.max_duration_seconds.items()
            },
            conflict_matrix=tuple(e.to_exclusion() for e in snapshot.conflict_matrix),
            standing_roles_max_unconfirmed=timedelta(
                seconds=snapshot.standing_roles_max_unconfirmed_seconds
            ),
            open_incident_states=frozenset(snapshot.open_incident_states),
            auto_approve_priorities=frozenset(snapshot.auto_approve_priorities),
            auto_approve_roles=frozenset(snapshot.auto_approve_roles),
            roles_with_need_to_know=frozenset(snapshot.roles_with_need_to_know),
            work_type_rules=snapshot.work_type_rules or {},
            reveal_type_rules=snapshot.reveal_type_rules or {},
            group_bound_approvers=frozenset(snapshot.group_bound_approvers or ()),
            breach_requirements={
                controller: _requirements(steps)
                for controller, steps in (snapshot.breach_requirements or {}).items()
            },
            insider_requirements=_requirements(snapshot.insider_requirements or {}),
            legal_hold_release_requirement=None
            if snapshot.legal_hold_release_requirement is None
            else _requirement(snapshot.legal_hold_release_requirement),
        )


def _is_none(value: object) -> bool:
    return value is None


class SnapshotStep(ContractModel):
    roles: tuple[Role, ...]
    """Sorted by value."""
    scope: ApproverScope
    group: str | None = Field(default=None, exclude_if=_is_none)
    """Only for a ``group`` step; left out otherwise, so every older step keeps its form."""

    @classmethod
    def of(cls, step: ApprovalStep) -> Self:
        return cls(roles=_sorted(step.roles), scope=step.scope, group=step.group)

    def to_step(self) -> ApprovalStep:
        return ApprovalStep(frozenset(self.roles), self.scope, self.group)


class SnapshotExclusion(ContractModel):
    rule: RoleConflictRule
    role: Role
    excludes: tuple[Role, ...]
    """Sorted by value."""

    @classmethod
    def of(cls, exclusion: Exclusion) -> Self:
        return cls(rule=exclusion.rule, role=exclusion.role, excludes=_sorted(exclusion.excludes))

    def to_exclusion(self) -> Exclusion:
        return Exclusion(self.rule, self.role, frozenset(self.excludes))


class PolicySnapshot(ContractModel):
    """A ``PolicySet`` as plain JSON values: sets as lists sorted by value, approval
    requirements as their steps in order, durations in whole seconds. ``roleOrder`` and
    ``conflictMatrix`` keep their order, because it means something."""

    rules: dict[Role, dict[Action, Scope]]
    type_read_rules: dict[Role, dict[TicketType, Scope]]
    role_max_risk: dict[Role, RiskClass]
    portal_types: tuple[TicketType, ...]
    action_requirements: dict[RiskClass, tuple[SnapshotStep, ...]]
    blast_radius_step: SnapshotStep
    request_requirements: dict[TicketType, tuple[SnapshotStep, ...]]
    routed_requirements: dict[TicketType, tuple[SnapshotStep, ...]]
    access_session_requirement: tuple[SnapshotStep, ...]
    reclassify_downgrade_requirement: tuple[SnapshotStep, ...]
    platform_requirement: tuple[SnapshotStep, ...]
    role_order: tuple[Role, ...]
    step_up_roles: tuple[Role, ...]
    max_duration_seconds: dict[Role, int]
    conflict_matrix: tuple[SnapshotExclusion, ...]
    standing_roles_max_unconfirmed_seconds: int
    open_incident_states: tuple[str, ...]
    auto_approve_priorities: tuple[Priority, ...]
    auto_approve_roles: tuple[str, ...]
    roles_with_need_to_know: tuple[Role, ...]
    work_type_rules: dict[Role, dict[TicketType, Scope]] | None = Field(
        default=None, exclude_if=_is_none
    )
    reveal_type_rules: dict[Role, dict[TicketType, Scope]] | None = Field(
        default=None, exclude_if=_is_none
    )
    """AN-046's table, left out while empty so every older snapshot keeps its bytes."""
    group_bound_approvers: tuple[str, ...] | None = Field(default=None, exclude_if=_is_none)
    """Sorted."""
    breach_requirements: dict[str, dict[BreachStep, tuple[SnapshotStep, ...]]] | None = Field(
        default=None, exclude_if=_is_none
    )
    """The three tables of AN-010 are left out while empty: the baseline's canonical JSON
    (the golden snapshot) and every stored compiled value keep their bytes and hashes."""
    insider_requirements: dict[InsiderStep, tuple[SnapshotStep, ...]] | None = Field(
        default=None, exclude_if=_is_none
    )
    legal_hold_release_requirement: tuple[SnapshotStep, ...] | None = Field(
        default=None, exclude_if=_is_none
    )
    """The two tables of AN-020, left out while unset for the same reason."""

    @classmethod
    def of(cls, policy: PolicySet) -> Self:
        return cls(
            rules={
                role: dict(row)
                for role, row in policy.rules.items()
                if row or role not in LATE_ROLES
            },
            type_read_rules={role: dict(row) for role, row in policy.type_read_rules.items()},
            role_max_risk=dict(policy.role_max_risk),
            portal_types=_sorted(policy.portal_types),
            action_requirements=_steps_by_key(policy.action_requirements),
            blast_radius_step=SnapshotStep.of(policy.blast_radius_step),
            request_requirements=_steps_by_key(policy.request_requirements),
            routed_requirements=_steps_by_key(policy.routed_requirements),
            access_session_requirement=_steps(policy.access_session_requirement),
            reclassify_downgrade_requirement=_steps(policy.reclassify_downgrade_requirement),
            platform_requirement=_steps(policy.platform_requirement),
            role_order=policy.role_order,
            step_up_roles=_sorted(policy.step_up_roles),
            max_duration_seconds={
                role: _seconds(duration) for role, duration in policy.max_duration.items()
            },
            conflict_matrix=tuple(SnapshotExclusion.of(e) for e in policy.conflict_matrix),
            standing_roles_max_unconfirmed_seconds=_seconds(policy.standing_roles_max_unconfirmed),
            open_incident_states=tuple(sorted(policy.open_incident_states)),
            auto_approve_priorities=_sorted(policy.auto_approve_priorities),
            auto_approve_roles=tuple(sorted(policy.auto_approve_roles)),
            roles_with_need_to_know=_sorted(policy.roles_with_need_to_know),
            work_type_rules={role: dict(row) for role, row in policy.work_type_rules.items() if row}
            or None,
            reveal_type_rules={
                role: dict(row) for role, row in policy.reveal_type_rules.items() if row
            }
            or None,
            group_bound_approvers=tuple(sorted(policy.group_bound_approvers)) or None,
            breach_requirements={
                controller: _steps_by_key(steps)
                for controller, steps in policy.breach_requirements.items()
            }
            or None,
            insider_requirements=_steps_by_key(policy.insider_requirements) or None,
            legal_hold_release_requirement=None
            if policy.legal_hold_release_requirement is None
            else _steps(policy.legal_hold_release_requirement),
        )


def _sorted[E: StrEnum](values: frozenset[E]) -> tuple[E, ...]:
    return tuple(sorted(values, key=lambda value: value.value))


def _seconds(duration: timedelta) -> int:
    seconds = duration.total_seconds()
    if seconds != int(seconds):
        msg = "durations in a PolicySet are whole seconds"
        raise ValueError(msg)
    return int(seconds)


def _steps(requirement: ApprovalRequirement) -> tuple[SnapshotStep, ...]:
    return tuple(SnapshotStep.of(step) for step in requirement.steps)


def _steps_by_key[K](
    table: Mapping[K, ApprovalRequirement],
) -> dict[K, tuple[SnapshotStep, ...]]:
    return {key: _steps(requirement) for key, requirement in table.items()}


def _requirement(steps: tuple[SnapshotStep, ...]) -> ApprovalRequirement:
    return ApprovalRequirement(steps=tuple(step.to_step() for step in steps))


def _requirements[K](
    table: Mapping[K, tuple[SnapshotStep, ...]],
) -> dict[K, ApprovalRequirement]:
    return {key: _requirement(steps) for key, steps in table.items()}


_JSON: TypeAdapter[JsonValue] = TypeAdapter(JsonValue)
_WIDTH = 100
"""The print width of the repository's prettier (``.prettierrc.json``), which checks every
``.json`` file."""


def canonical_json(policy: PolicySet) -> str:
    """The one serialisation of ``policy`` that is compared and hashed.

    Deterministic: keys sorted, two-space indent, ASCII only, one trailing newline. Every
    object is expanded; a list of plain values stays on one line when that line fits in
    100 columns, else it has one value per line. That is exactly the layout prettier
    keeps, so ``prettier --check`` accepts the golden snapshot unchanged.
    """
    value = _JSON.validate_json(PolicySnapshot.of(policy).model_dump_json())
    return _render(value, indent=0, used=0, trailing=0) + "\n"


def _render(value: JsonValue, *, indent: int, used: int, trailing: int) -> str:
    inner = " " * (indent + 2)
    if isinstance(value, dict):
        if not value:
            return "{}"
        keys = sorted(value)
        lines: list[str] = []
        for number, key in enumerate(keys, start=1):
            head = f"{inner}{json.dumps(key)}: "
            comma = "," if number < len(keys) else ""
            body = _render(value[key], indent=indent + 2, used=len(head), trailing=len(comma))
            lines.append(f"{head}{body}{comma}")
        return "{\n" + "\n".join(lines) + "\n" + " " * indent + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if not any(isinstance(item, dict | list) for item in value):
            flat = "[" + ", ".join(json.dumps(item) for item in value) + "]"
            if used + len(flat) + trailing <= _WIDTH:
                return flat
        lines = []
        for number, item in enumerate(value, start=1):
            comma = "," if number < len(value) else ""
            body = _render(item, indent=indent + 2, used=len(inner), trailing=len(comma))
            lines.append(f"{inner}{body}{comma}")
        return "[\n" + "\n".join(lines) + "\n" + " " * indent + "]"
    return json.dumps(value)
