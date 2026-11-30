"""The impact report and the simulation of an RBAC version (ADR 0017 section 3), pure.

The API (``vibesoar_api.access_simulation``) feeds these functions with directory facts
(``users.roles``, ``users.group_ids``, ``users.clearance``, written from validated tokens
only, C12) and with read counts it took under each version's ``reader_scope`` and the
person's row security. Nothing here reads a database, a request or a clock.

**Impact report** of a candidate against the version PROD runs:

1. **The structural diff** of the compiled tables, one line per change: action scopes and
   per-type reads per role, risk ceilings, portal types, approval steps, activation and
   attributes. Each line is ``wider``, ``narrower`` or ``both`` by the containment table
   of the scopes in code (``vibesoar_policy.config.gate.scope_change``).
2. **The people.** Every active person, with every role set they can hold under either
   version (``roles.reachable_role_sets`` over their eligible roles): the permissions
   gained and lost, as action, ticket type and scope, or a need-to-know topic held, and
   the change in the **number** of work items readable by ticket type and classification
   (``readChanges``). A person is listed only with a change.
3. **Totals**: people gaining and losing a permission, and the largest read change.

**Gainers** (:func:`gainers`) are the people who gain a permission **or** whose read count
rises anywhere: G5 keeps every one of them from promoting or approving as owner. The
contract's totals count the permission gains only.

**Limits** (the contract's): ``wider`` and ``narrower`` come from the full diff and every
person's rows. A report lists at most ``MAX_PEOPLE`` rows: every gainer row is kept and only
other rows are cut; when the gainer rows alone do not fit, the report is refused
(:class:`ImpactTooLargeError`, fail closed) instead of being cut. The diff lists at most
``MAX_LINES`` lines and keeps a widening and a narrowing line when the full diff has one.

**Simulation** of one person: their eligible roles, the role sets they can activate, the
conflicts and the step-ups, then per ticket type PROD and the other version side by side:
work items readable by classification (``cid`` masked and revealed), each action with its
scope, and the approval steps they could fill. A probe of one work item gives the
decision and reason of every ticket action on it under both versions.

Ids, role names, scopes, reason codes and counts only: never a title, a field or a value.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from vibesoar_contracts.config import (
    AccessImpact,
    AccessScope,
    AccessSimulation,
    ActionGrant,
    ApprovalStepKind,
    ApprovalStepRef,
    ConfigDomainId,
    ImpactArea,
    ImpactDiffLine,
    ImpactDirection,
    ImpactTotals,
    PermissionRef,
    PersonImpact,
    ProbeDecision,
    ReadableCounts,
    ReadCountChange,
    SimulatedAccess,
    SimulatedType,
    TicketProbe,
)
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.roles import RoleConflict
from vibesoar_policy.active import use_policy
from vibesoar_policy.classification import ceiling_clearance
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.gate import scope_change
from vibesoar_policy.config.vocabulary import (
    INSIDER_TOPIC,
    PER_TYPE_ONLY_TYPES,
    TYPE_OWN_ACTIONS,
    TYPE_ROLE_ACTIONS,
    contains,
    work_by_type_actions,
)
from vibesoar_policy.engine import ACTION_KINDS, can
from vibesoar_policy.model import Action, Actor, Resource, ResourceKind
from vibesoar_policy.policy_set import (
    ApprovalRequirement,
    ApprovalStep,
    BreachStep,
    InsiderStep,
    PolicySet,
    Scope,
)
from vibesoar_policy.roles import eligible_conflicts, reachable_role_sets

W, N, B = ImpactDirection.WIDER, ImpactDirection.NARROWER, ImpactDirection.BOTH
RISK_ORDER = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)
CLASSIFICATIONS = (Classification.INTERNAL, Classification.CONFIDENTIAL, Classification.CID)
MAX_LINES = 5000
MAX_PEOPLE = 5000
MAX_PERMISSIONS = 500
MAX_ROLE_SETS = 256
MAX_LIST = 200

RoleSet = frozenset[Role]


@dataclass(frozen=True)
class Person:
    """One active person of the directory cache: ids, role names and levels only."""

    user_id: str
    eligible: frozenset[Role]
    group_ids: frozenset[str]
    clearance: Classification = Classification.INTERNAL
    """``users.clearance``; missing is ``internal`` (the claim default, G2)."""


class ReadClass(StrEnum):
    """How a work item is read: by classification, ``cid`` split into masked and revealed."""

    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    CID_MASKED = "cid_masked"
    CID_REVEALED = "cid_revealed"


ReadTally = Mapping[tuple[TicketType, ReadClass], int]
"""Work items one role set reads under one version, by ticket type and read class."""


def read_class(classification: Classification, *, revealed: bool) -> ReadClass:
    if classification is Classification.INTERNAL:
        return ReadClass.INTERNAL
    if classification is Classification.CONFIDENTIAL:
        return ReadClass.CONFIDENTIAL
    return ReadClass.CID_REVEALED if revealed else ReadClass.CID_MASKED


def _by_classification(
    tally: ReadTally | None, ticket_type: TicketType, classification: Classification
) -> int:
    if tally is None:
        return 0
    if classification is Classification.CID:
        return tally.get((ticket_type, ReadClass.CID_MASKED), 0) + tally.get(
            (ticket_type, ReadClass.CID_REVEALED), 0
        )
    return tally.get((ticket_type, read_class(classification, revealed=False)), 0)


@dataclass(frozen=True)
class SetReads:
    """The read counts of one role set under PROD (``before``) and the candidate
    (``after``); ``None`` where the set cannot be held under that version."""

    before: ReadTally | None
    after: ReadTally | None


ReadsByPerson = Mapping[str, Mapping[RoleSet, SetReads]]
"""Per user id and role set: the read counts under both versions."""


def read_changes(before: ReadTally | None, after: ReadTally | None) -> list[ReadCountChange]:
    """The counts that differ, by ticket type and classification, in a stable order."""
    found: list[ReadCountChange] = []
    for ticket_type in TicketType:
        for classification in CLASSIFICATIONS:
            old = _by_classification(before, ticket_type, classification)
            new = _by_classification(after, ticket_type, classification)
            if old != new:
                found.append(
                    ReadCountChange(
                        ticket_type=ticket_type,
                        classification=classification,
                        before=old,
                        after=new,
                    )
                )
    return found


def reads_alike(before: PolicySet, after: PolicySet, roles: RoleSet) -> bool:
    """Whether ``roles`` read the same work items under both versions, so the read
    counts of one are the counts of the other.

    Conservative: the whole rule row and per-type read, work and reveal rows of each role,
    the portal types and the bound groups must be equal. The bound groups decide the
    approver's per-type work, its ``cid`` ceiling and its reveal (AN-046). Everything else
    of a read (the scope semantics, CID masking, canary items) is code and the same for
    both.
    """
    if before.portal_types != after.portal_types:
        return False
    if before.group_bound_approvers != after.group_bound_approvers:
        return False
    return all(
        dict(before.rules.get(role, {})) == dict(after.rules.get(role, {}))
        and dict(before.type_read_rules.get(role, {})) == dict(after.type_read_rules.get(role, {}))
        and dict(before.work_type_rules.get(role, {})) == dict(after.work_type_rules.get(role, {}))
        and dict(before.reveal_type_rules.get(role, {}))
        == dict(after.reveal_type_rules.get(role, {}))
        for role in roles
    )


def _value(text: str) -> str:
    """A ``DiffValue``: enums, numbers and separators only, at most 200 characters."""
    return text[:200]


def _line(
    area: ImpactArea,
    path: str,
    before: str | None,
    after: str | None,
    direction: ImpactDirection,
    *,
    role: Role | None = None,
    action: str | None = None,
    ticket_type: TicketType | None = None,
) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=area,
        path=path,
        role=role,
        action=action,
        ticket_type=ticket_type,
        before=None if before is None else _value(before),
        after=None if after is None else _value(after),
        direction=direction,
    )


def _scope(scope: Scope | None) -> str | None:
    return None if scope is None else scope.value


def _scope_lines(before: PolicySet, after: PolicySet) -> list[ImpactDiffLine]:
    lines: list[ImpactDiffLine] = []
    rank = {r: n for n, r in enumerate(RISK_ORDER)}
    for role in Role:
        old, new = before.rules.get(role, {}), after.rules.get(role, {})
        for action in sorted({*old, *new}, key=lambda a: a.value):
            direction = scope_change(old.get(action), new.get(action))
            if direction is None:
                continue
            lines.append(
                _line(
                    ImpactArea.ACTION_SCOPE,
                    f"roles.{role.value}.actions.{action.value}",
                    _scope(old.get(action)),
                    _scope(new.get(action)),
                    direction,
                    role=role,
                    action=action.value,
                )
            )
        old_types = before.type_read_rules.get(role, {})
        new_types = after.type_read_rules.get(role, {})
        for ticket_type in sorted({*old_types, *new_types}, key=lambda t: t.value):
            direction = scope_change(old_types.get(ticket_type), new_types.get(ticket_type))
            if direction is None:
                continue
            lines.append(
                _line(
                    ImpactArea.TYPE_READ,
                    f"roles.{role.value}.readByTicketType.{ticket_type.value}",
                    _scope(old_types.get(ticket_type)),
                    _scope(new_types.get(ticket_type)),
                    direction,
                    role=role,
                    action=Action.TICKET_READ.value,
                    ticket_type=ticket_type,
                )
            )
        old_work = before.work_type_rules.get(role, {})
        new_work = after.work_type_rules.get(role, {})
        for ticket_type in sorted({*old_work, *new_work}, key=lambda t: t.value):
            direction = scope_change(old_work.get(ticket_type), new_work.get(ticket_type))
            if direction is None:
                continue
            lines.append(
                _line(
                    ImpactArea.ACTION_SCOPE,
                    f"roles.{role.value}.workByTicketType.{ticket_type.value}",
                    _scope(old_work.get(ticket_type)),
                    _scope(new_work.get(ticket_type)),
                    direction,
                    role=role,
                    ticket_type=ticket_type,
                )
            )
        old_reveal = before.reveal_type_rules.get(role, {})
        new_reveal = after.reveal_type_rules.get(role, {})
        for ticket_type in sorted({*old_reveal, *new_reveal}, key=lambda t: t.value):
            direction = scope_change(old_reveal.get(ticket_type), new_reveal.get(ticket_type))
            if direction is None:
                continue
            lines.append(
                _line(
                    ImpactArea.ACTION_SCOPE,
                    f"roles.{role.value}.revealByTicketType.{ticket_type.value}",
                    _scope(old_reveal.get(ticket_type)),
                    _scope(new_reveal.get(ticket_type)),
                    direction,
                    role=role,
                    action=Action.CID_REVEAL.value,
                    ticket_type=ticket_type,
                )
            )
        old_risk, new_risk = before.role_max_risk.get(role), after.role_max_risk.get(role)
        if old_risk != new_risk:
            wider = new_risk is not None and (old_risk is None or rank[new_risk] > rank[old_risk])
            lines.append(
                _line(
                    ImpactArea.RISK_CEILING,
                    f"roles.{role.value}.maxActionRisk",
                    None if old_risk is None else old_risk.value,
                    None if new_risk is None else new_risk.value,
                    W if wider else N,
                    role=role,
                )
            )
    return lines


def _set_lines(
    area: ImpactArea,
    path: str,
    before: Iterable[str],
    after: Iterable[str],
    *,
    added: ImpactDirection,
    role: Role | None = None,
) -> list[ImpactDiffLine]:
    """A set of values: one line per added or removed value."""
    old, new = set(before), set(after)
    removed = N if added is W else W
    return [_line(area, path, None, value, added, role=role) for value in sorted(new - old)] + [
        _line(area, path, value, None, removed, role=role) for value in sorted(old - new)
    ]


def _step(step: ApprovalStep) -> str:
    roles = "/".join(sorted(r.value for r in step.roles))
    group = "" if step.group is None else f":{step.group}"
    return f"{roles}:{step.scope.value}{group}"


def _steps(requirement: ApprovalRequirement | None) -> str | None:
    if requirement is None:
        return None
    return ", ".join(_step(s) for s in requirement.steps) or "none"


def _enabling_line(
    path: str, before: ApprovalRequirement | None, after: ApprovalRequirement | None
) -> list[ImpactDiffLine]:
    """Like :func:`_requirement_line` for a table where no steps means nothing can be
    decided (the insider steps, a hold's release; fail closed): steps where there were
    none enable decisions and are ``wider``, removing all of them is ``narrower``."""
    had = before is not None and bool(before.steps)
    has = after is not None and bool(after.steps)
    if had == has:
        return _requirement_line(path, before, after)
    return [_line(ImpactArea.APPROVAL, path, _steps(before), _steps(after), W if has else N)]


def _requirement_line(
    path: str, before: ApprovalRequirement | None, after: ApprovalRequirement | None
) -> list[ImpactDiffLine]:
    """One line per changed requirement. The step **count** alone decides nothing: adding
    a step while swapping in lower-privileged approvers is not a narrowing (CF-T1).
    ``narrower`` only when every old step is kept (as a multiset) and steps were only
    added, ``wider`` only when steps were only removed, ``both`` otherwise."""
    old, new = _steps(before), _steps(after)
    if old == new:
        return []
    steps_before = Counter(() if before is None else before.steps)
    steps_after = Counter(() if after is None else after.steps)
    added, removed = steps_after - steps_before, steps_before - steps_after
    if added and not removed:
        direction = N
    elif removed and not added:
        direction = W
    else:
        direction = B
    return [_line(ImpactArea.APPROVAL, path, old, new, direction)]


def _approval_lines(before: PolicySet, after: PolicySet) -> list[ImpactDiffLine]:
    """The approval lines. A bound group's members lose the general decisions, so adding a
    group narrows and removing one is a gain."""
    lines: list[ImpactDiffLine] = []
    for risk in RISK_ORDER:
        lines += _requirement_line(
            f"approvals.actionRuns.{risk.value}",
            before.action_requirements.get(risk),
            after.action_requirements.get(risk),
        )
    if before.blast_radius_step != after.blast_radius_step:
        lines.append(
            _line(
                ImpactArea.APPROVAL,
                "approvals.actionRuns.blastRadiusStep",
                _step(before.blast_radius_step),
                _step(after.blast_radius_step),
                B,
            )
        )
    for name, old, new in (
        ("requests", before.request_requirements, after.request_requirements),
        ("routed", before.routed_requirements, after.routed_requirements),
    ):
        for ticket_type in sorted({*old, *new}, key=lambda t: t.value):
            lines += _requirement_line(
                f"approvals.{name}.{ticket_type.value}", old.get(ticket_type), new.get(ticket_type)
            )
    lines += _requirement_line(
        "approvals.accessSession",
        before.access_session_requirement,
        after.access_session_requirement,
    )
    lines += _requirement_line(
        "approvals.reclassifyDowngrade",
        before.reclassify_downgrade_requirement,
        after.reclassify_downgrade_requirement,
    )
    old_breaches, new_breaches = before.breach_requirements, after.breach_requirements
    for controller in sorted({*old_breaches, *new_breaches}):
        for kind in BreachStep:
            lines += _requirement_line(
                f"approvals.breaches.{controller}.{kind.value}",
                old_breaches.get(controller, {}).get(kind),
                new_breaches.get(controller, {}).get(kind),
            )
    for step in InsiderStep:
        lines += _enabling_line(
            f"approvals.insider.{step.value}",
            before.insider_requirements.get(step),
            after.insider_requirements.get(step),
        )
    lines += _enabling_line(
        "approvals.legalHolds.release",
        before.legal_hold_release_requirement,
        after.legal_hold_release_requirement,
    )
    lines += _set_lines(
        ImpactArea.APPROVAL,
        "approvals.groupBoundApprovers",
        before.group_bound_approvers,
        after.group_bound_approvers,
        added=N,
    )
    return lines


def _duration(value: timedelta | None) -> str | None:
    return None if value is None else f"{int(value.total_seconds() // 60)}m"


def _activation_lines(before: PolicySet, after: PolicySet) -> list[ImpactDiffLine]:
    lines = _set_lines(
        ImpactArea.ACTIVATION,
        "activation.stepUp",
        (r.value for r in before.step_up_roles),
        (r.value for r in after.step_up_roles),
        added=N,
    )
    for role in Role:
        old, new = before.max_duration.get(role), after.max_duration.get(role)
        if old != new:
            longer = new is not None and (old is None or new > old)
            lines.append(
                _line(
                    ImpactArea.ACTIVATION,
                    f"activation.maxDuration.{role.value}",
                    _duration(old),
                    _duration(new),
                    W if longer else N,
                    role=role,
                )
            )
    old_standing = before.standing_roles_max_unconfirmed
    new_standing = after.standing_roles_max_unconfirmed
    if old_standing != new_standing:
        lines.append(
            _line(
                ImpactArea.ACTIVATION,
                "activation.standingRolesMaxUnconfirmed",
                _duration(old_standing),
                _duration(new_standing),
                W if new_standing > old_standing else N,
            )
        )
    old_conflicts = {
        (e.role.value, tuple(sorted(r.value for r in e.excludes))) for e in before.conflict_matrix
    }
    new_conflicts = {
        (e.role.value, tuple(sorted(r.value for r in e.excludes))) for e in after.conflict_matrix
    }
    lines += _set_lines(
        ImpactArea.ACTIVATION,
        "activation.extraConflicts",
        (f"{r}:{'/'.join(x)}" for r, x in old_conflicts),
        (f"{r}:{'/'.join(x)}" for r, x in new_conflicts),
        added=N,
    )
    lines += _set_lines(
        ImpactArea.ACTIVATION,
        "activation.jit.autoApprovePamRoles",
        before.auto_approve_roles,
        after.auto_approve_roles,
        added=W,
    )
    lines += _set_lines(
        ImpactArea.ACTIVATION,
        "activation.jit.autoApprovePriorities",
        (p.value for p in before.auto_approve_priorities),
        (p.value for p in after.auto_approve_priorities),
        added=W,
    )
    return lines


def _attribute_lines(before: CompiledRbac, after: CompiledRbac) -> list[ImpactDiffLine]:
    old, new = before.attributes, after.attributes
    lines = _set_lines(
        ImpactArea.PORTAL,
        "roles.employee.portalTypes",
        (t.value for t in before.policy.portal_types),
        (t.value for t in after.policy.portal_types),
        added=W,
        role=Role.EMPLOYEE,
    )
    for topic in sorted({*old.need_to_know, *new.need_to_know}):
        was, now = old.need_to_know.get(topic), new.need_to_know.get(topic)
        base = f"attributes.needToKnow.{topic}"
        lines += _set_lines(
            ImpactArea.ATTRIBUTE,
            f"{base}.roles",
            () if was is None else (r.value for r in was.roles),
            () if now is None else (r.value for r in now.roles),
            added=W,
        )
        lines += _set_lines(
            ImpactArea.ATTRIBUTE,
            f"{base}.grantedToTeams",
            () if was is None else was.granted_to_teams,
            () if now is None else now.granted_to_teams,
            added=W,
        )
    for team in sorted({*old.teams, *new.teams}):
        was_team, now_team = old.teams.get(team), new.teams.get(team)
        lines += _set_lines(
            ImpactArea.ATTRIBUTE,
            f"attributes.teams.{team}.idpGroups",
            () if was_team is None else was_team.idp_groups,
            () if now_team is None else now_team.idp_groups,
            added=W,
        )
        if (
            was_team is not None
            and now_team is not None
            and was_team.capability != now_team.capability
        ):
            lines.append(
                _line(
                    ImpactArea.ATTRIBUTE,
                    f"attributes.teams.{team}.capability",
                    was_team.capability.value,
                    now_team.capability.value,
                    B,
                )
            )
    if old.clearance_claim != new.clearance_claim:
        lines.append(_line(ImpactArea.ATTRIBUTE, "attributes.clearance.claim", "claim", None, B))
    lines += _set_lines(
        ImpactArea.ATTRIBUTE,
        "attributes.needToKnow.roleCeiling",
        (r.value for r in before.policy.roles_with_need_to_know),
        (r.value for r in after.policy.roles_with_need_to_know),
        added=W,
    )
    return lines


def full_structural_diff(before: CompiledRbac, after: CompiledRbac) -> list[ImpactDiffLine]:
    """Every change of the compiled tables, in a stable order, uncut: ``wider`` and
    ``narrower`` are decided on this list, never on a shortened copy (CF-T1)."""
    return (
        _scope_lines(before.policy, after.policy)
        + _approval_lines(before.policy, after.policy)
        + _activation_lines(before.policy, after.policy)
        + _attribute_lines(before, after)
    )


def _widens(line: ImpactDiffLine) -> bool:
    return line.direction is not N


def _narrows(line: ImpactDiffLine) -> bool:
    return line.direction is not W


def capped_diff(lines: Sequence[ImpactDiffLine]) -> list[ImpactDiffLine]:
    """At most ``MAX_LINES`` lines (the contract's limit), in their order. A cut list
    keeps a widening and a narrowing line whenever the full list has one, so the
    direction a reader (and the contract's check) derives from it is the full list's."""
    if len(lines) <= MAX_LINES:
        return list(lines)
    base = set(range(MAX_LINES - 2))
    for wanted in (_widens, _narrows):
        if any(wanted(lines[i]) for i in base):
            continue
        first = next((i for i, line in enumerate(lines) if wanted(line)), None)
        if first is not None:
            base.add(first)
    filler = (i for i in range(MAX_LINES - 2, len(lines)) if i not in base)
    while len(base) < MAX_LINES:
        base.add(next(filler))
    return [lines[i] for i in sorted(base)]


def structural_diff(before: CompiledRbac, after: CompiledRbac) -> list[ImpactDiffLine]:
    """Every change of the compiled tables, in a stable order, at most ``MAX_LINES``
    (:func:`capped_diff`)."""
    return capped_diff(full_structural_diff(before, after))


Permission = tuple[str, TicketType | None, Scope | None, str | None]
"""(action, ticket type, scope, need-to-know topic)."""


def teams_of(compiled: CompiledRbac, group_ids: Iterable[str]) -> frozenset[str]:
    """The KNOTS teams whose IdP groups the person is in, under one version."""
    groups = frozenset(group_ids)
    return frozenset(
        team for team, spec in compiled.attributes.teams.items() if spec.idp_groups & groups
    )


def permissions(
    compiled: CompiledRbac,
    roles: RoleSet,
    group_ids: frozenset[str],
    clearance: Classification = Classification.INTERNAL,
) -> frozenset[Permission]:
    """What one role set grants under one version: action scopes, per-type reads and work,
    per-type reveals and the need-to-know topics the person's teams hold.

    ``clearance``: the person's ``users.clearance``. A per-type reveal counts only where
    it takes effect: with ``cid`` clearance on the type after the bound approver's limit in
    code (``classification.ceiling_clearance``, the function ``classification.clearance``
    and so row level security, and ``classification.type_clearance`` use).

    The engine's rules it mirrors, so that nothing counts as gained the engine never grants:

    - a breach's parent is read only by a role that works breaches
      (``engine._reads_breach_parent``);
    - the floor of the per-type work (``PolicySet.work_scope``): an approver works per type
      only as a member of a bound group;
    - the floor of the insider case (``engine._insider_workers``, ADR 0029 IR3, AN-026): a
      role works a case only holding the topic ``insider`` itself, which only the owning
      team's members hold;
    - the per-type reveal (``engine._per_type_reveal``): only where the role works the type
      after the floor, and only with ``cid`` clearance after the ceiling.
    """
    policy = compiled.policy
    teams = teams_of(compiled, group_ids)
    found: set[Permission] = set()
    for role in roles:
        for action, scope in policy.rules.get(role, {}).items():
            found.add((action.value, None, scope, None))
        for ticket_type, scope in policy.type_read_rules.get(role, {}).items():
            if (
                scope is Scope.BREACH_PARENT
                and policy.work_scope(role, TicketType.DATA_BREACH, teams) is None
            ):
                continue
            found.add((Action.TICKET_READ.value, ticket_type, scope, None))
        for ticket_type in policy.work_type_rules.get(role, {}):
            work = policy.work_scope(role, ticket_type, teams)
            if work is None:
                continue
            if ticket_type is TicketType.INSIDER_CASE and not _holds_topic(
                compiled, role, teams, INSIDER_TOPIC
            ):
                continue
            for action in work_by_type_actions(ticket_type):
                found.add((action.value, ticket_type, work, None))
        for ticket_type in policy.reveal_type_rules.get(role, {}):
            reveal = policy.reveal_scope(role, ticket_type, teams)
            cleared = ceiling_clearance(
                clearance,
                roles,
                teams,
                policy.group_bound_approvers,
                on_revealed_type=reveal is not None,
            )
            if reveal is not None and cleared is Classification.CID:
                found.add((Action.CID_REVEAL.value, ticket_type, reveal, None))
    for topic, holder in compiled.attributes.need_to_know.items():
        if (
            roles & holder.roles & policy.roles_with_need_to_know
            and teams & holder.granted_to_teams
        ):
            found.add(("", None, None, topic))
    return frozenset(found)


def _holds_topic(compiled: CompiledRbac, role: Role, teams: frozenset[str], topic: str) -> bool:
    """``role`` holds ``topic`` for a person in ``teams`` (``need_to_know.holds_topic`` for
    one role, without grants: a grant is a person's, never a version's)."""
    holder = compiled.attributes.need_to_know.get(topic)
    return (
        holder is not None
        and role in holder.roles
        and role in compiled.policy.roles_with_need_to_know
        and bool(teams & holder.granted_to_teams)
    )


def _covered(item: Permission, others: frozenset[Permission]) -> bool:
    action, ticket_type, scope, topic = item
    for other_action, other_type, other_scope, other_topic in others:
        if topic is not None:
            if other_topic == topic:
                return True
            continue
        if (
            other_topic is None
            and other_action == action
            and other_type == ticket_type
            and scope is not None
            and other_scope is not None
            and contains(other_scope, scope)
        ):
            return True
    return False


def _ref(item: Permission) -> PermissionRef:
    action, ticket_type, scope, topic = item
    if topic is not None:
        return PermissionRef(need_to_know=topic)
    return PermissionRef(
        action=action,
        ticket_type=ticket_type,
        scope=None if scope is None else AccessScope(scope.value),
    )


def _sorted(items: Iterable[Permission]) -> list[PermissionRef]:
    def key(item: Permission) -> tuple[str, str, str, str]:
        action, ticket_type, scope, topic = item
        return (
            topic or "",
            action,
            "" if ticket_type is None else ticket_type.value,
            "" if scope is None else scope.value,
        )

    return [_ref(i) for i in sorted(items, key=key)][:MAX_PERMISSIONS]


def role_sets(compiled: CompiledRbac, eligible: Iterable[Role]) -> tuple[RoleSet, ...]:
    """Every non-empty role set a person eligible for ``eligible`` can hold under one
    version, least privileged first (that version's role order)."""
    order = {r: n for n, r in enumerate(compiled.policy.role_order)}
    with use_policy(compiled.policy):
        found = {s for s in reachable_role_sets(frozenset(eligible)) if s}
    return tuple(sorted(found, key=lambda s: sorted(order.get(r, 99) for r in s)))


def _ordered(roles: Iterable[Role], compiled: CompiledRbac) -> list[Role]:
    order = {r: n for n, r in enumerate(compiled.policy.role_order)}
    return sorted(roles, key=lambda r: (order.get(r, 99), r.value))


def person_changes(
    before: CompiledRbac,
    after: CompiledRbac,
    person: Person,
    reads: Mapping[RoleSet, SetReads] | None = None,
) -> list[PersonImpact]:
    """What changes for one person, per role set they can hold under either version.

    ``reads``: the read counts per role set (absent: the report has no read counts)."""
    sets_before = frozenset(role_sets(before, person.eligible))
    sets_after = frozenset(role_sets(after, person.eligible))
    order = {r: n for n, r in enumerate(after.policy.role_order)}
    found: list[PersonImpact] = []
    for roles in sorted(
        sets_before | sets_after, key=lambda s: sorted(order.get(r, 99) for r in s)
    ):
        old = (
            permissions(before, roles, person.group_ids, person.clearance)
            if roles in sets_before
            else frozenset()
        )
        new = (
            permissions(after, roles, person.group_ids, person.clearance)
            if roles in sets_after
            else frozenset()
        )
        gained = [p for p in new if not _covered(p, old)]
        lost = [p for p in old if not _covered(p, new)]
        counted: list[ReadCountChange] | None = None
        if reads is not None:
            pair = reads.get(roles, SetReads(None, None))
            counted = read_changes(
                pair.before if roles in sets_before else None,
                pair.after if roles in sets_after else None,
            )
        if not gained and not lost and not counted:
            continue
        found.append(
            PersonImpact(
                user_id=person.user_id,
                role_set=_ordered(roles, after),
                gained=_sorted(gained),
                lost=_sorted(lost),
                read_changes=counted,
            )
        )
    return found


def report_sha256(fields: Mapping[str, object]) -> str:
    """SHA-256 of the report's canonical JSON, without its id, its computing time and
    the hash itself: the same rules, people, counts and directory sync give the same
    hash."""
    body = {k: v for k, v in fields.items() if k not in ("id", "computedAt", "reportSha256")}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


class ImpactTooLargeError(ValueError):
    """The report cannot list every gainer within the contract's limits (``MAX_PEOPLE``
    rows), or a cut report would show another direction than the full one. Fail closed
    (G5, G16): no report is stored, so the gate has nothing to count and stays shut. The
    message is a reason code, never a value."""


def _gains(change: PersonImpact) -> bool:
    """A row that makes its person a gainer (:func:`gainers`)."""
    return bool(change.gained) or any(c.after > c.before for c in change.read_changes or ())


def _kept_rows(every: Sequence[PersonImpact]) -> list[PersonImpact]:
    """The rows the report lists, in their order: **every** gainer row first (G5 reads
    the gainers from the stored report, so a cut gainer could approve or promote their
    own gain), then rows that lose a permission, then rows with read counts only, up to
    ``MAX_PEOPLE``. Refused when the gainer rows alone do not fit."""
    if len(every) <= MAX_PEOPLE:
        return list(every)
    gainer_rows = {i for i, c in enumerate(every) if _gains(c)}
    if len(gainer_rows) > MAX_PEOPLE:
        raise ImpactTooLargeError("too_many_gainers")
    losing = [i for i, c in enumerate(every) if c.lost and i not in gainer_rows]
    others = [i for i, c in enumerate(every) if not c.lost and not _gains(c)]
    kept = [*sorted(gainer_rows), *losing, *others][:MAX_PEOPLE]
    return [every[i] for i in sorted(kept)]


def _largest(changes: Sequence[PersonImpact]) -> int:
    return max(
        (abs(c.after - c.before) for p in changes for c in p.read_changes or ()),
        default=0,
    )


def compute(
    *,
    impact_id: str,
    domain: ConfigDomainId,
    version: int,
    against_version: int,
    before: CompiledRbac,
    after: CompiledRbac,
    people: Sequence[Person],
    directory_synced_at: datetime,
    now: datetime,
    reads: ReadsByPerson | None = None,
) -> AccessImpact:
    """The impact report of ``after`` (the candidate) against ``before`` (PROD).

    ``reads``: the read counts per person and role set; without them ``readChanges`` and
    ``largestReadChange`` are absent."""
    full_diff = full_structural_diff(before, after)
    diff = capped_diff(full_diff)
    every = [
        c
        for p in sorted(people, key=lambda p: p.user_id)
        for c in person_changes(
            before, after, p, None if reads is None else reads.get(p.user_id, {})
        )
    ]
    wider = any(_widens(d) for d in full_diff) or any(c.gained for c in every)
    narrower = any(_narrows(d) for d in full_diff) or any(c.lost for c in every)
    changes = _kept_rows(every)
    gaining = {c.user_id for c in changes if c.gained}
    losing = {c.user_id for c in changes if c.lost}
    if wider != (any(_widens(d) for d in diff) or bool(gaining)) or narrower != (
        any(_narrows(d) for d in diff) or bool(losing)
    ):
        raise ImpactTooLargeError("direction")
    totals = ImpactTotals(
        people_gaining=len(gaining),
        people_losing=len(losing),
        largest_read_change=None if reads is None else _largest(every),
    )
    fields: dict[str, object] = {
        "id": impact_id,
        "domain": domain.value,
        "version": version,
        "againstVersion": against_version,
        "directorySyncedAt": directory_synced_at.isoformat(),
        "computedAt": now.isoformat(),
        "diff": [d.model_dump(mode="json", by_alias=True) for d in diff],
        "people": [c.model_dump(mode="json", by_alias=True) for c in changes],
        "totals": totals.model_dump(mode="json", by_alias=True),
        "wider": wider,
        "narrower": narrower,
    }
    fields["reportSha256"] = report_sha256(fields)
    return AccessImpact.model_validate(fields)


def without_read_counts(report: AccessImpact) -> AccessImpact:
    """The report as a platform admin reads it (ADR 0017 section 5: admins without read
    counts): no ``readChanges``, no ``largestReadChange``, and nobody listed for read
    counts alone. ``reportSha256`` stays the hash of the stored report, which is what the
    promoter confirms."""
    people = [
        p.model_copy(update={"read_changes": None}) for p in report.people if p.gained or p.lost
    ]
    totals = report.totals.model_copy(update={"largest_read_change": None})
    return report.model_copy(update={"people": people, "totals": totals})


def gainers(report: AccessImpact) -> frozenset[str]:
    """Who gains a permission or reads more work items anywhere (G5)."""
    return frozenset(
        p.user_id
        for p in report.people
        if p.gained or any(c.after > c.before for c in p.read_changes or ())
    )


def losers(report: AccessImpact) -> frozenset[str]:
    """Who loses a permission or reads fewer work items anywhere."""
    return frozenset(
        p.user_id
        for p in report.people
        if p.lost or any(c.after < c.before for c in p.read_changes or ())
    )


TICKET_ACTIONS: tuple[Action, ...] = tuple(
    a for a in Action if ResourceKind.TICKET in ACTION_KINDS.get(a, frozenset())
)
"""The actions on work items (the resource kinds per action are code, G14)."""

DECIDE_ACTION: Mapping[ApprovalStepKind, Action] = {
    ApprovalStepKind.ACTION_RUN: Action.ACTION_RUN_DECIDE,
    ApprovalStepKind.REQUEST: Action.TICKET_DECIDE,
    ApprovalStepKind.ROUTED: Action.TICKET_DECIDE,
    ApprovalStepKind.ACCESS_SESSION: Action.ACCESS_SESSION_DECIDE,
    ApprovalStepKind.RECLASSIFY_DOWNGRADE: Action.TICKET_RECLASSIFY_DECIDE,
}
"""The decision a step's approver makes: a role fills a step only with that rule too."""


@dataclass(frozen=True)
class SimulationSide:
    """One version of a simulation: its compiled value, the role sets simulated under it,
    and the read counts the API took for each of them."""

    version: int
    compiled: CompiledRbac
    role_sets: tuple[RoleSet, ...]
    readable: Mapping[RoleSet, ReadTally]


def _action_grants(
    policy: PolicySet, roles: Iterable[RoleSet], ticket_type: TicketType
) -> list[ActionGrant]:
    scopes: dict[Action, set[Scope]] = {}
    if ticket_type in PER_TYPE_ONLY_TYPES:
        return _per_type_grants(policy, roles, ticket_type)
    for role in {r for s in roles for r in s}:
        row = policy.rules.get(role, {})
        for action in TICKET_ACTIONS:
            scope = row.get(action)
            if scope is None:
                continue
            if action is Action.PORTAL_CREATE and ticket_type not in policy.portal_types:
                continue
            scopes.setdefault(action, set()).add(scope)
            by_type = policy.type_read_rules.get(role, {}).get(ticket_type)
            if action is Action.TICKET_READ and by_type is not None:
                scopes[action].add(by_type)
    grants: list[ActionGrant] = []
    for action in TICKET_ACTIONS:
        found = scopes.get(action, set())
        kept = [s for s in found if not any(o != s and contains(o, s) for o in found)]
        grants += [
            ActionGrant(action=action.value, scope=AccessScope(s.value))
            for s in sorted(kept, key=lambda s: s.value)
        ]
    return grants[:MAX_LIST]


def _per_type_grants(
    policy: PolicySet, roles: Iterable[RoleSet], ticket_type: TicketType
) -> list[ActionGrant]:
    """A per-type-only type (``data_breach``): only the per-type rules reach it (the read
    involvement of business roles comes on top, item by item)."""
    found: set[tuple[Action, Scope]] = set()
    own = TYPE_OWN_ACTIONS.get(ticket_type, frozenset()) | TYPE_ROLE_ACTIONS.get(
        ticket_type, frozenset()
    )
    for role in {r for s in roles for r in s}:
        work = policy.work_type_rules.get(role, {}).get(ticket_type)
        read = policy.type_read_rules.get(role, {}).get(ticket_type)
        if work is not None:
            found |= {(a, work) for a in work_by_type_actions(ticket_type)}
        if read is not None and Action.TICKET_READ in policy.rules.get(role, {}):
            found.add((Action.TICKET_READ, read))
        found |= {(a, s) for a, s in policy.rules.get(role, {}).items() if a in own}
    grants = [
        ActionGrant(action=action.value, scope=AccessScope(scope.value))
        for action, scope in sorted(found, key=lambda f: (f[0].value, f[1].value))
        if not any(o != scope and a == action and contains(o, scope) for a, o in found)
    ]
    return grants[:MAX_LIST]


def _fills(policy: PolicySet, roles: RoleSet, step: ApprovalStep, kind: ApprovalStepKind) -> bool:
    decide = DECIDE_ACTION[kind]
    return any(role in step.roles and decide in policy.rules.get(role, {}) for role in roles)


def _requirement_steps(
    policy: PolicySet,
    roles: RoleSet,
    requirement: ApprovalRequirement | None,
    kind: ApprovalStepKind,
    *,
    risk_class: RiskClass | None = None,
    ticket_type: TicketType | None = None,
) -> list[ApprovalStepRef]:
    if requirement is None:
        return []
    return [
        ApprovalStepRef(kind=kind, risk_class=risk_class, ticket_type=ticket_type, step=number)
        for number, step in enumerate(requirement.steps, start=1)
        if _fills(policy, roles, step, kind)
    ]


def fillable_steps(
    policy: PolicySet, roles: RoleSet, ticket_type: TicketType
) -> list[ApprovalStepRef]:
    """The approval steps one role set could fill on a work item of ``ticket_type``: the
    request and routed steps of that type, and the steps of every work item (action runs
    per risk class, JIT access and classification downgrades). Whether a person fills a
    step on one item also depends on the item (its team, data owner or routing), which a
    probe decides."""
    found: list[ApprovalStepRef] = []
    for risk in RISK_ORDER:
        found += _requirement_steps(
            policy,
            roles,
            policy.action_requirements.get(risk),
            ApprovalStepKind.ACTION_RUN,
            risk_class=risk,
        )
    found += _requirement_steps(
        policy,
        roles,
        policy.request_requirements.get(ticket_type),
        ApprovalStepKind.REQUEST,
        ticket_type=ticket_type,
    )
    found += _requirement_steps(
        policy,
        roles,
        policy.routed_requirements.get(ticket_type),
        ApprovalStepKind.ROUTED,
        ticket_type=ticket_type,
    )
    found += _requirement_steps(
        policy, roles, policy.access_session_requirement, ApprovalStepKind.ACCESS_SESSION
    )
    found += _requirement_steps(
        policy,
        roles,
        policy.reclassify_downgrade_requirement,
        ApprovalStepKind.RECLASSIFY_DOWNGRADE,
    )
    return found


def _readable(side: SimulationSide, ticket_type: TicketType) -> ReadableCounts:
    """The most a person reads of ``ticket_type`` with any of the side's role sets, per
    read class."""

    def most(read: ReadClass) -> int:
        return max(
            (side.readable.get(s, {}).get((ticket_type, read), 0) for s in side.role_sets),
            default=0,
        )

    return ReadableCounts(
        internal=most(ReadClass.INTERNAL),
        confidential=most(ReadClass.CONFIDENTIAL),
        cid_masked=most(ReadClass.CID_MASKED),
        cid_revealed=most(ReadClass.CID_REVEALED),
    )


def simulated_access(side: SimulationSide, ticket_type: TicketType) -> SimulatedAccess:
    """What a person reads and may do on ``ticket_type`` under one version, with any of
    the role sets simulated (the widest of them)."""
    policy = side.compiled.policy
    steps: list[ApprovalStepRef] = []
    for roles in side.role_sets:
        steps += [s for s in fillable_steps(policy, roles, ticket_type) if s not in steps]
    return SimulatedAccess(
        readable=_readable(side, ticket_type),
        actions=_action_grants(policy, side.role_sets, ticket_type),
        approval_steps=steps[:MAX_LIST],
    )


def probe(
    *,
    ticket_id: str,
    resource: Resource,
    user_id: str,
    group_ids: frozenset[str],
    clearance: Classification,
    prod: SimulationSide,
    other: SimulationSide,
) -> TicketProbe:
    """The decision and reason code of every work item action on one item, under both
    versions. With several role sets, an action is allowed if one of them allows it (the
    reason is that set's); otherwise the reason is the first set's. No grants: the
    person's explicit per-ticket grants are not directory facts."""

    def decide(side: SimulationSide, action: Action) -> tuple[bool, str]:
        reasons: list[str] = []
        with use_policy(side.compiled.policy):
            for roles in side.role_sets:
                actor = Actor(
                    user_id=user_id,
                    roles=roles,
                    group_ids=group_ids,
                    max_classification=clearance,
                )
                decision = can(actor, action, resource)
                if decision.allowed:
                    return True, decision.reason.value
                reasons.append(decision.reason.value)
        return False, reasons[0] if reasons else "no_rule"

    decisions: list[ProbeDecision] = []
    for action in TICKET_ACTIONS:
        prod_allowed, prod_reason = decide(prod, action)
        other_allowed, other_reason = decide(other, action)
        decisions.append(
            ProbeDecision(
                action=action.value,
                prod_allowed=prod_allowed,
                prod_reason=prod_reason,
                other_allowed=other_allowed,
                other_reason=other_reason,
            )
        )
    return TicketProbe(ticket_id=ticket_id, decisions=decisions[:MAX_LIST])


def _conflicts(compiled: CompiledRbac, eligible: frozenset[Role]) -> list[RoleConflict]:
    with use_policy(compiled.policy):
        found = eligible_conflicts(eligible)
    return [
        RoleConflict(role=c.role, rule=c.rule, conflicts_with=_ordered(c.conflicts_with, compiled))
        for c in found
    ][:50]


def simulate(
    *,
    user_id: str,
    eligible: frozenset[Role],
    prod: SimulationSide,
    other: SimulationSide,
    ticket_probe: TicketProbe | None = None,
    counts_only: bool = False,
) -> AccessSimulation:
    """One person under PROD and another version, every ticket type side by side.

    The role sets, conflicts and step-ups are the other version's (what the person
    could activate under it)."""
    compiled = other.compiled
    types = []
    for ticket_type in TicketType:
        before, after = simulated_access(prod, ticket_type), simulated_access(other, ticket_type)
        types.append(
            SimulatedType(
                ticket_type=ticket_type, prod=before, other=after, differs=before != after
            )
        )
    return AccessSimulation(
        user_id=user_id,
        prod_version=prod.version,
        other_version=other.version,
        eligible_roles=_ordered(eligible, compiled),
        role_sets=[_ordered(s, compiled) for s in other.role_sets][:MAX_ROLE_SETS],
        conflicts=_conflicts(compiled, eligible),
        step_up_roles=_ordered(eligible & compiled.policy.step_up_roles, compiled),
        types=types,
        ticket_probe=None if counts_only else ticket_probe,
        counts_only=counts_only,
    )
