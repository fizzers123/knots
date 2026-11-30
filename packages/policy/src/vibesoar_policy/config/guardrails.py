"""The guardrails G1 to G17 (ADR 0017 section 3): one function each, in code.

Each function takes a compiled ``rbac`` value and returns its refusals, each with the
schema path of the document line that breaks it. The compiler calls every one of them
(``check_compiled``), and so does the loader for a stored value (G16): a value that
breaks one is never used. No document can switch one off, and they are an allowlist of
what a document may express, not a second copy of the rules.

What ``can()`` applies itself stays where it is, and these functions only read the same
constants: the classification cap (``classification.clearance``, G2), CID masking and
reveal (``engine.masked_cid_read`` and the ``cid.reveal`` clearance check, G3), canary
items (``engine._test_item`` with ``testing.TEST_ITEM_READERS``, G8), watches and
mentions (``engine._watch``, ``engine.read_involvement``, G11) and the resource kinds
(``engine.ACTION_KINDS``, G14). The guardrail suite (``sweep.py``) asserts all of them
over every reachable role set, action and synthetic resource.

The vocabulary, floors and ceilings are in ``vocabulary.py``.
"""

from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType

from vibesoar_contracts.enums import RiskClass, Role, TicketType
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.refusals import (
    Guardrail,
    Refusal,
    RefusalReason,
    sorted_refusals,
)
from vibesoar_policy.config.vocabulary import (
    ACCESS_SESSION_FLOOR,
    ACTION_RUN_FLOORS,
    AUTO_APPROVABLE_PAM_ROLES,
    AUTO_APPROVABLE_PRIORITIES,
    BREACH_PARENT_TYPES,
    BUSINESS_DATA_ACTIONS,
    CASE_ROLE_CEILING,
    CASE_ROLE_SCOPES,
    CASE_ROLES,
    DATA_OWNER_REQUIRED,
    DURATION_CEILINGS,
    DURATION_MINIMUM,
    INSIDER_TOPIC,
    INSIDER_TOPIC_CEILING,
    LAST_CRITICAL_STEP_ROLES,
    LATE_ROLES,
    NEED_TO_KNOW_CEILING,
    OPEN_INCIDENT_STATES_IN_CODE,
    PER_TYPE_ONLY_TYPES,
    PIPELINE_ACTION_PREFIX,
    PLATFORM_STEPS,
    PORTAL_CEILING,
    PORTAL_IMPLEMENTED_TYPES,
    PORTAL_SCOPES,
    READ_ACTIONS,
    RECLASSIFY_DOWNGRADE_FLOOR,
    REQUEST_FLOORS,
    RESERVED_CLAIMS,
    REVEAL_BY_TYPE_SCOPES,
    REVEAL_BY_TYPE_TYPES,
    REVEAL_SCOPES,
    ROLE_KINDS,
    ROUTABLE_TYPES,
    RULE_HOLDERS,
    SCOPE_ACTIONS,
    STANDING_ROLES_CEILING,
    STANDING_ROLES_MINIMUM,
    STEP_UP_FLOOR,
    SYSTEM_TEAMS,
    TYPE_READ_SCOPES,
    WORK_BY_TYPE_SCOPES,
    RoleKind,
    base_conflicts,
    contains,
)
from vibesoar_policy.model import Action
from vibesoar_policy.policy_set import (
    ApprovalRequirement,
    ApprovalStep,
    ApproverScope,
    InsiderStep,
    Scope,
)

type Check = Callable[[CompiledRbac], list[Refusal]]

R = RefusalReason
REVEAL_STEPS_FLOOR = 2
"""A reveal is HR, then Legal (ADR 0029 IR5): at least two steps."""
REQUIRED_INSIDER_STEPS = frozenset(InsiderStep) - {InsiderStep.START}
"""The steps a version that enables ``insider_case`` must have. ``start`` (AN-044) may be
left out, so a version written before it stays valid: it then decides no start (fail
closed, ``insider_steps_missing``); when present it is held to the Legal floor."""


def _action_path(role: Role, action: Action) -> str:
    return f"roles.{role.value}.actions.{action.value}"


def _role_path(role: Role, key: str) -> str:
    return f"roles.{role.value}.{key}"


def _of_kind(kind: RoleKind) -> frozenset[Role]:
    return frozenset(role for role, k in ROLE_KINDS.items() if k is kind)


def _configured(compiled: CompiledRbac) -> frozenset[Role]:
    """The late roles this version configures (in ``defaultOrder``)."""
    return frozenset(compiled.policy.role_order) & LATE_ROLES


def _insider_enabled(compiled: CompiledRbac) -> bool:
    policy = compiled.policy
    return any(TicketType.INSIDER_CASE in row for row in policy.type_read_rules.values()) or any(
        TicketType.INSIDER_CASE in row for row in policy.work_type_rules.values()
    )


def _steps(compiled: CompiledRbac) -> Iterable[tuple[str, ApprovalStep, bool]]:
    """Every approval step with its schema path and whether routing assigns it."""
    yield from _general_steps(compiled)
    for path, step in _breach_steps(compiled):
        yield path, step, False
    for path, step in _case_steps(compiled):
        yield path, step, False


def _case_steps(compiled: CompiledRbac) -> Iterable[tuple[str, ApprovalStep]]:
    """The insider steps and the legal hold release step (ADR 0029): the only steps a case
    role fills."""
    policy = compiled.policy
    for kind, requirement in policy.insider_requirements.items():
        for number, step in enumerate(requirement.steps):
            yield f"approvals.insider.{kind.value}[{number}]", step
    release = policy.legal_hold_release_requirement
    if release is not None:
        for number, step in enumerate(release.steps):
            yield f"approvals.legalHolds.release[{number}]", step


def _breach_steps(compiled: CompiledRbac) -> Iterable[tuple[str, ApprovalStep]]:
    """The breach steps per controller (``approvals.breaches``, ADR 0028 PD7)."""
    for controller, requirements in compiled.policy.breach_requirements.items():
        for kind, requirement in requirements.items():
            for number, step in enumerate(requirement.steps):
                yield f"approvals.breaches.{controller}.{kind.value}[{number}]", step


def _general_steps(compiled: CompiledRbac) -> Iterable[tuple[str, ApprovalStep, bool]]:
    """The steps of the general tables: action runs, the blast radius, requests, routed
    approvals, JIT access and downgrades. The guard denies a bound group's members here."""
    policy = compiled.policy
    for risk, requirement in policy.action_requirements.items():
        for number, step in enumerate(requirement.steps):
            yield f"approvals.actionRuns.{risk.value}[{number}]", step, False
    yield "approvals.actionRuns.blastRadiusStep", policy.blast_radius_step, False
    for ticket_type, requirement in policy.request_requirements.items():
        for number, step in enumerate(requirement.steps):
            yield f"approvals.requests.{ticket_type.value}[{number}]", step, False
    for ticket_type, requirement in policy.routed_requirements.items():
        for number, step in enumerate(requirement.steps):
            yield f"approvals.routed.{ticket_type.value}[{number}]", step, True
    for number, step in enumerate(policy.access_session_requirement.steps):
        yield f"approvals.accessSession[{number}]", step, False
    for number, step in enumerate(policy.reclassify_downgrade_requirement.steps):
        yield f"approvals.reclassifyDowngrade[{number}]", step, False


def _refuse_role(
    compiled: CompiledRbac, roles: frozenset[Role], guardrail: Guardrail
) -> list[Refusal]:
    """A risk ceiling, per-type read or need-to-know holding for a kind that has none."""
    policy = compiled.policy
    found = [
        Refusal(_role_path(role, "maxActionRisk"), R.NOT_FOR_KIND, guardrail)
        for role in roles
        if role in policy.role_max_risk
    ]
    found += [
        Refusal(_role_path(role, f"readByTicketType.{t.value}"), R.NOT_FOR_KIND, guardrail)
        for role in roles
        for t in policy.type_read_rules.get(role, {})
    ]
    found += [
        Refusal(f"attributes.needToKnow.{topic}.roles", R.NEED_TO_KNOW_CEILING, guardrail)
        for topic, holder in compiled.attributes.need_to_know.items()
        if holder.roles & roles
    ]
    return found + _work_by_type_for(compiled, roles, guardrail)


def _work_by_type_for(
    compiled: CompiledRbac, roles: frozenset[Role], guardrail: Guardrail
) -> list[Refusal]:
    """A per-type work or reveal rule for a kind that never works a ticket."""
    policy = compiled.policy
    return [
        Refusal(_role_path(role, f"{table}.{t.value}"), R.NOT_FOR_KIND, guardrail)
        for role in roles
        for table, rows in (
            ("workByTicketType", policy.work_type_rules),
            ("revealByTicketType", policy.reveal_type_rules),
        )
        for t in rows.get(role, {})
    ]


def _fixed_conflict(compiled: CompiledRbac, role: Role, guardrail: Guardrail) -> list[Refusal]:
    expected = next(e for e in base_conflicts(_configured(compiled)) if e.role is role)
    if expected in compiled.policy.conflict_matrix:
        return []
    return [Refusal("compiled.conflictMatrix", R.FIXED_IN_CODE, guardrail)]


def g1_deny_by_default(compiled: CompiledRbac) -> list[Refusal]:
    """Only grants: every role has a row (an empty one denies everything), every approval
    step names at least one role. Unknown keys and values are refused by the schema with
    this guardrail; whatever is missing is denied."""
    policy = compiled.policy
    found = [
        Refusal(f"roles.{r.value}", R.ROLE_MISSING, Guardrail.G1)
        for r in Role
        if r not in policy.rules
    ]
    found += [
        Refusal(path, R.EMPTY_ROLE_SET, Guardrail.G1)
        for path, step, _ in _steps(compiled)
        if not step.roles
    ]
    return found


def g2_classification_cap(compiled: CompiledRbac) -> list[Refusal]:
    """The document only names the clearance claim, never one that means something else.
    The cap itself (``clearance()``, the ``vibesoar.max_classification`` setting and the
    masked read) is code and the database's."""
    if compiled.attributes.clearance_claim in RESERVED_CLAIMS:
        return [Refusal("attributes.clearance.claim", R.RESERVED_CLAIM, Guardrail.G2)]
    return []


def g3_cid_reveal(compiled: CompiledRbac) -> list[Refusal]:
    """``cid.reveal`` only for business roles and at most ``involved``. It still needs
    ``cid`` clearance in scope or a ``reveal:ticket:<id>`` grant (code)."""
    found: list[Refusal] = []
    for role, row in compiled.policy.rules.items():
        scope = row.get(Action.CID_REVEAL)
        if scope is None:
            continue
        if ROLE_KINDS[role] is not RoleKind.BUSINESS:
            found.append(
                Refusal(
                    _action_path(role, Action.CID_REVEAL),
                    R.REVEAL_WITHOUT_BUSINESS_ROLE,
                    Guardrail.G3,
                )
            )
        elif scope not in REVEAL_SCOPES:
            found.append(
                Refusal(
                    _action_path(role, Action.CID_REVEAL), R.REVEAL_SCOPE_TOO_WIDE, Guardrail.G3
                )
            )
    return found + _reveal_by_type(compiled)


def _reveal_by_type(compiled: CompiledRbac) -> list[Refusal]:
    """``revealByTicketType`` (AN-046): a business role only, ``data_breach`` only, at most
    ``work``, and only for a type the role works (``workByTicketType``), so an
    ``approver``'s reveal comes only with the floor of its per-type work (a bound group)."""
    policy = compiled.policy
    found: list[Refusal] = []
    for role, row in policy.reveal_type_rules.items():
        for ticket_type, scope in row.items():
            path = _role_path(role, f"revealByTicketType.{ticket_type.value}")
            if ROLE_KINDS[role] is not RoleKind.BUSINESS:
                found.append(Refusal(path, R.REVEAL_WITHOUT_BUSINESS_ROLE, Guardrail.G3))
            if ticket_type not in REVEAL_BY_TYPE_TYPES:
                found.append(Refusal(path, R.REVEAL_BY_TYPE_NOT_ALLOWED, Guardrail.G3))
            elif ticket_type not in policy.work_type_rules.get(role, {}):
                found.append(Refusal(path, R.REVEAL_BY_TYPE_WITHOUT_WORK, Guardrail.G3))
            if scope not in REVEAL_BY_TYPE_SCOPES:
                found.append(Refusal(path, R.REVEAL_SCOPE_TOO_WIDE, Guardrail.G3))
    return found


def _floor(path: str, requirement: ApprovalRequirement, floor: int) -> list[Refusal]:
    if requirement.approvals_needed < floor:
        return [Refusal(path, R.BELOW_FLOOR, Guardrail.G4)]
    return []


def _has_owner_step(requirement: ApprovalRequirement) -> bool:
    return any(step.scope is ApproverScope.DATA_OWNER for step in requirement.steps)


def g4_four_eyes(compiled: CompiledRbac) -> list[Refusal]:
    """The floors of four-eyes: per risk class (medium 1, high 1, critical 2 with the last
    an ``approver``), per request type (firewall request and change 2 with the data owner,
    access request 2, every other approvable type 1, leaver 0), the blast-radius step, a
    JIT approval and the data owner for a downgrade. Steps are filled by business roles,
    and by ``employee`` only where routing assigned the step by name. Who may never
    approve (requester, creator, the person it is for, the same person twice) is code.
    Who else fills a step is refused by the guardrail of their kind: G6, G7 and G9."""
    policy = compiled.policy
    found: list[Refusal] = []
    for risk, floor in ACTION_RUN_FLOORS.items():
        requirement = policy.action_requirements.get(risk)
        path = f"approvals.actionRuns.{risk.value}"
        if requirement is None:
            found.append(Refusal(path, R.MISSING_KEY, Guardrail.G4))
            continue
        found += _floor(path, requirement, floor)
    critical = policy.action_requirements.get(RiskClass.CRITICAL)
    if (
        critical is not None
        and critical.steps
        and critical.steps[-1].roles != LAST_CRITICAL_STEP_ROLES
    ):
        last = len(critical.steps) - 1
        found.append(
            Refusal(
                f"approvals.actionRuns.critical[{last}]", R.LAST_STEP_NOT_APPROVER, Guardrail.G4
            )
        )
    for ticket_type, floor in REQUEST_FLOORS.items():
        requirement = policy.request_requirements.get(ticket_type)
        path = f"approvals.requests.{ticket_type.value}"
        if requirement is None:
            found.append(Refusal(path, R.MISSING_KEY, Guardrail.G4))
            continue
        found += _floor(path, requirement, floor)
        if ticket_type in DATA_OWNER_REQUIRED and not _has_owner_step(requirement):
            found.append(Refusal(path, R.DATA_OWNER_STEP_MISSING, Guardrail.G4))
    found += [
        Refusal(f"approvals.requests.{t.value}", R.NOT_APPROVABLE_TYPE, Guardrail.G4)
        for t in policy.request_requirements
        if t not in REQUEST_FLOORS
    ]
    for ticket_type, requirement in policy.routed_requirements.items():
        path = f"approvals.routed.{ticket_type.value}"
        if ticket_type not in ROUTABLE_TYPES:
            found.append(Refusal(path, R.NOT_ROUTABLE_TYPE, Guardrail.G4))
            continue
        found += _floor(path, requirement, REQUEST_FLOORS[ticket_type])
    found += _floor(
        "approvals.accessSession", policy.access_session_requirement, ACCESS_SESSION_FLOOR
    )
    downgrade = policy.reclassify_downgrade_requirement
    found += _floor("approvals.reclassifyDowngrade", downgrade, RECLASSIFY_DOWNGRADE_FLOOR)
    if downgrade.steps and not _has_owner_step(downgrade):
        found.append(
            Refusal("approvals.reclassifyDowngrade", R.DATA_OWNER_STEP_MISSING, Guardrail.G4)
        )
    for path, step, routed in _steps(compiled):
        if routed and step.scope is not ApproverScope.ASSIGNED:
            found.append(Refusal(path, R.ROUTED_STEP_NOT_ASSIGNED, Guardrail.G4))
        if not routed and step.scope is ApproverScope.ASSIGNED:
            found.append(Refusal(path, R.ASSIGNED_OUTSIDE_ROUTED, Guardrail.G4))
    return found + _group_steps(compiled) + _breach_floors(compiled) + _case_floors(compiled)


def _case_floors(compiled: CompiledRbac) -> list[Refusal]:
    """ADR 0029 IR5, IRG6, IR6, IR7: a version that enables ``insider_case`` has every
    insider step but the optional ``start`` (AN-044); a reveal is at least two ``group``
    steps with an HR one and a Legal one; a collection request, an extension and a
    whistleblowing case's start at least one Legal ``group`` step; a hold's release at
    least one ``group`` step of ``legal_counsel`` or of a bound group's ``approver``. Case
    roles fill no other step."""
    policy = compiled.policy
    found: list[Refusal] = []
    steps = policy.insider_requirements
    if _insider_enabled(compiled) and not set(steps) >= REQUIRED_INSIDER_STEPS:
        found.append(Refusal("approvals.insider", R.INSIDER_STEPS_MISSING, Guardrail.G4))
    hr, legal = frozenset({Role.HR_CASE_OFFICER}), frozenset({Role.LEGAL_COUNSEL})
    for kind, requirement in steps.items():
        items = requirement.steps
        grouped = all(s.scope is ApproverScope.GROUP for s in items)
        if kind is InsiderStep.REVEAL:
            fits = (
                len(items) >= REVEAL_STEPS_FLOOR
                and all(s.roles <= CASE_ROLES for s in items)
                and any(s.roles == hr for s in items)
                and any(s.roles == legal for s in items)
            )
        else:
            fits = len(items) >= 1 and all(s.roles == legal for s in items)
        if not (fits and grouped):
            path = f"approvals.insider.{kind.value}"
            found.append(Refusal(path, R.INSIDER_STEP_BELOW_FLOOR, Guardrail.G4))
    release = policy.legal_hold_release_requirement
    if release is not None and not (
        release.steps
        and all(
            s.scope is ApproverScope.GROUP and s.roles <= {Role.LEGAL_COUNSEL, Role.APPROVER}
            for s in release.steps
        )
    ):
        found.append(
            Refusal("approvals.legalHolds.release", R.INSIDER_STEP_BELOW_FLOOR, Guardrail.G4)
        )
    case_paths = {path for path, _ in _case_steps(compiled)}
    found += [
        Refusal(f"{path}.roles", R.CASE_ROLE_STEP_NOT_ALLOWED, Guardrail.G4)
        for path, step, _ in _steps(compiled)
        if step.roles & CASE_ROLES and path not in case_paths
    ]
    return found


def _group_steps(compiled: CompiledRbac) -> list[Refusal]:
    """The ``group`` scope and the group-bound guard (ADR 0028 PD7): a group step names a
    listed team; one whose roles include ``approver`` names a bound group
    (``group_step_not_bound``: never a DPO step with global ``approver`` rights); a bound
    group's step stands only outside the general tables, where the guard lets its members
    decide; the bound groups are listed teams."""
    policy = compiled.policy
    teams = set(compiled.attributes.teams)
    bound = policy.group_bound_approvers
    found = [
        Refusal("approvals.groupBoundApprovers", R.UNKNOWN_TEAM, Guardrail.G4)
        for team in sorted(bound)
        if team not in teams
    ]
    general = {path for path, _, _ in _general_steps(compiled)}
    for path, step, _ in _steps(compiled):
        if step.scope is not ApproverScope.GROUP or step.group is None:
            continue
        if step.group not in teams:
            found.append(Refusal(f"{path}.group", R.UNKNOWN_TEAM, Guardrail.G4))
        if Role.APPROVER in step.roles and step.group not in bound:
            found.append(Refusal(f"{path}.group", R.GROUP_STEP_NOT_BOUND, Guardrail.G4))
        if path in general and step.group in bound:
            found.append(Refusal(f"{path}.group", R.BOUND_GROUP_STEP_NOT_ALLOWED, Guardrail.G4))
    return found


def _breach_floors(compiled: CompiledRbac) -> list[Refusal]:
    """Each breach step of a controller has at least one step, and every one is a ``group``
    step (the controller's DPO team; ``breach_steps_mismatch`` checks the team at the
    decision, against ``privacy``)."""
    found: list[Refusal] = []
    for controller, requirements in compiled.policy.breach_requirements.items():
        for kind, requirement in requirements.items():
            path = f"approvals.breaches.{controller}.{kind.value}"
            found += _floor(path, requirement, 1)
            found += [
                Refusal(f"{path}[{n}]", R.BREACH_STEP_NOT_GROUP, Guardrail.G4)
                for n, step in enumerate(requirement.steps)
                if step.scope is not ApproverScope.GROUP
            ]
    return found


def g5_no_self_approval(compiled: CompiledRbac) -> list[Refusal]:
    """A platform change needs a second admin, as code says; promotions of configuration
    follow the gate (``gate.config_promotion_allowed``), never a document."""
    if compiled.policy.platform_requirement != PLATFORM_STEPS:
        return [Refusal("compiled.platformRequirement", R.FIXED_IN_CODE, Guardrail.G5)]
    return []


def g6_admin_no_business_data(compiled: CompiledRbac) -> list[Refusal]:
    """``platform_admin``: no ticket, signal, handover, inventory or raw item action, no
    risk ceiling, no per-type read, no approval step, no need-to-know, never active with a
    business role. Only the audited ``reveal:ticket:<id>`` grant shows it one ticket."""
    admins = _of_kind(RoleKind.ADMIN)
    policy = compiled.policy
    found = [
        Refusal(_action_path(role, action), R.BUSINESS_DATA_FOR_ADMIN, Guardrail.G6)
        for role in admins
        for action in policy.rules.get(role, {})
        if action in BUSINESS_DATA_ACTIONS
    ]
    found += _refuse_role(compiled, admins, Guardrail.G6)
    found += [
        Refusal(f"{path}.roles", R.NOT_AN_APPROVING_ROLE, Guardrail.G6)
        for path, step, _ in _steps(compiled)
        if step.roles & admins
    ]
    return found + _fixed_conflict(compiled, Role.PLATFORM_ADMIN, Guardrail.G6)


def g7_auditor_read_only(compiled: CompiledRbac) -> list[Refusal]:
    """``auditor``: read actions only, no risk ceiling, no approval step, no need-to-know,
    and never active with another role but ``employee``."""
    auditors = _of_kind(RoleKind.AUDITOR)
    policy = compiled.policy
    found = [
        Refusal(_action_path(role, action), R.MUTATING_FOR_AUDITOR, Guardrail.G7)
        for role in auditors
        for action in policy.rules.get(role, {})
        if action not in READ_ACTIONS
    ]
    found += [
        Refusal(_role_path(role, "maxActionRisk"), R.NOT_FOR_KIND, Guardrail.G7)
        for role in auditors
        if role in policy.role_max_risk
    ]
    found += [
        Refusal(f"attributes.needToKnow.{topic}.roles", R.NEED_TO_KNOW_CEILING, Guardrail.G7)
        for topic, holder in compiled.attributes.need_to_know.items()
        if holder.roles & auditors
    ]
    found += [
        Refusal(f"{path}.roles", R.NOT_AN_APPROVING_ROLE, Guardrail.G7)
        for path, step, _ in _steps(compiled)
        if step.roles & auditors
    ]
    found += _work_by_type_for(compiled, auditors, Guardrail.G7)
    return found + _fixed_conflict(compiled, Role.AUDITOR, Guardrail.G7)


def g8_canary_items(compiled: CompiledRbac) -> list[Refusal]:
    """``knots-canary`` is a system team in code: never listed, never mapped to an IdP
    group, never granted a topic, so nobody is ever in it. Who reads canary items, read
    only, is code (``testing.TEST_ITEM_READERS``)."""
    attributes = compiled.attributes
    found = [
        Refusal(f"attributes.teams.{team_id}", R.SYSTEM_TEAM, Guardrail.G8)
        for team_id in attributes.teams
        if team_id in SYSTEM_TEAMS
    ]
    found += [
        Refusal(f"attributes.teams.{team_id}.idpGroups", R.SYSTEM_TEAM, Guardrail.G8)
        for team_id, team in attributes.teams.items()
        if team.idp_groups & SYSTEM_TEAMS
    ]
    found += [
        Refusal(f"attributes.needToKnow.{topic}.grantedToTeams", R.SYSTEM_TEAM, Guardrail.G8)
        for topic, holder in attributes.need_to_know.items()
        if holder.granted_to_teams & SYSTEM_TEAMS
    ]
    return found


def g9_portal_only(compiled: CompiledRbac) -> list[Refusal]:
    """``employee``: the portal ceiling only (``named`` and ``raised`` reads and comments,
    raising a portal type, deciding a step routing assigned by name), no risk ceiling, no
    per-type read, no need-to-know; portal types within what the portal implements."""
    portal = _of_kind(RoleKind.PORTAL)
    policy = compiled.policy
    found: list[Refusal] = []
    for role in portal:
        for action, scope in policy.rules.get(role, {}).items():
            if scope not in PORTAL_CEILING.get(action, frozenset()):
                found.append(
                    Refusal(_action_path(role, action), R.OUTSIDE_PORTAL_CEILING, Guardrail.G9)
                )
    found += _refuse_role(compiled, portal, Guardrail.G9)
    if policy.portal_types - PORTAL_IMPLEMENTED_TYPES:
        path = f"roles.{Role.EMPLOYEE.value}.portalTypes"
        found.append(Refusal(path, R.PORTAL_TYPE_NOT_IMPLEMENTED, Guardrail.G9))
    found += [
        Refusal(f"{path}.roles", R.NOT_AN_APPROVING_ROLE, Guardrail.G9)
        for path, step, routed in _steps(compiled)
        if step.roles & portal and not routed
    ]
    for role, row in policy.rules.items():
        if ROLE_KINDS[role] is RoleKind.PORTAL:
            continue
        found += [
            Refusal(_action_path(role, action), R.SCOPE_NOT_FOR_ACTION, Guardrail.G9)
            for action, scope in row.items()
            if scope in PORTAL_SCOPES
        ]
    return found


def g10_audit(compiled: CompiledRbac) -> list[Refusal]:
    """Nothing in a document changes what is audited: every write, every read of
    sensitive data, ``policyVersion`` on every record, the hash chain. The compiled value
    has no field for it, so there is nothing to refuse."""
    del compiled
    return []


def g11_watches_never_grant(compiled: CompiledRbac) -> list[Refusal]:
    """A watch needs a current read and never gives one (``engine._watch``): a role holds
    ``ticket.watch`` only with ``ticket.read``, never wider. Mentions grant nothing."""
    found: list[Refusal] = []
    for role, row in compiled.policy.rules.items():
        watch = row.get(Action.TICKET_WATCH)
        if watch is None:
            continue
        read = row.get(Action.TICKET_READ)
        if read is None:
            found.append(
                Refusal(
                    _action_path(role, Action.TICKET_WATCH), R.WATCH_WITHOUT_READ, Guardrail.G11
                )
            )
        elif not contains(read, watch):
            found.append(
                Refusal(
                    _action_path(role, Action.TICKET_WATCH), R.WATCH_WIDER_THAN_READ, Guardrail.G11
                )
            )
    return found


def _duration_refusals(compiled: CompiledRbac) -> list[Refusal]:
    policy = compiled.policy
    found: list[Refusal] = []
    if set(policy.max_duration) - LATE_ROLES != set(Role) - LATE_ROLES:
        found.append(Refusal("activation.maxDuration", R.ROLE_MISSING, Guardrail.G12))
    for role, duration in policy.max_duration.items():
        path = f"activation.maxDuration.{role.value}"
        if duration > DURATION_CEILINGS[role]:
            found.append(Refusal(path, R.DURATION_ABOVE_CEILING, Guardrail.G12))
        elif duration < DURATION_MINIMUM:
            found.append(Refusal(path, R.DURATION_BELOW_MINIMUM, Guardrail.G12))
    standing = policy.standing_roles_max_unconfirmed
    if standing > STANDING_ROLES_CEILING:
        found.append(
            Refusal(
                "activation.standingRolesMaxUnconfirmed", R.DURATION_ABOVE_CEILING, Guardrail.G12
            )
        )
    elif standing < STANDING_ROLES_MINIMUM:
        found.append(
            Refusal(
                "activation.standingRolesMaxUnconfirmed", R.DURATION_BELOW_MINIMUM, Guardrail.G12
            )
        )
    return found


def _late_roles(compiled: CompiledRbac, configured: frozenset[Role]) -> list[Refusal]:
    """A late role (``LATE_ROLES``) is configured completely or not at all: its row, its
    place in ``defaultOrder``, its duration; a configured case role needs step-up."""
    policy = compiled.policy
    found: list[Refusal] = []
    for role in sorted(LATE_ROLES):
        held = role in configured
        if (role in policy.role_order) != held:
            path = "activation.defaultOrder"
            found.append(Refusal(path, R.LATE_ROLE_INCOMPLETE, Guardrail.G12))
        if (role in policy.max_duration) != held:
            path = f"activation.maxDuration.{role.value}"
            found.append(Refusal(path, R.LATE_ROLE_INCOMPLETE, Guardrail.G12))
        if held and role in CASE_ROLES and role not in policy.step_up_roles:
            found.append(Refusal("activation.stepUp", R.STEP_UP_FLOOR, Guardrail.G12))
        if not held and role in policy.step_up_roles:
            found.append(Refusal("activation.stepUp", R.LATE_ROLE_INCOMPLETE, Guardrail.G12))
    return found


def g12_activation_floors(compiled: CompiledRbac) -> list[Refusal]:
    """Step-up for at least ``approver``, ``incident_responder``, ``soc_lead``, ``auditor``
    and ``platform_admin``; at most 8 h (4 h for ``platform_admin``) and at least 15 min
    per activation; standing roles at most 30 days unconfirmed; every role once in the
    default order; JIT auto-approval only for the PAM roles the catalog marks
    auto-approvable (never tier 0) and only for high and critical incidents; the base
    conflicts and the open incident states as code says."""
    policy = compiled.policy
    found: list[Refusal] = []
    if not STEP_UP_FLOOR.issubset(policy.step_up_roles):
        found.append(Refusal("activation.stepUp", R.STEP_UP_FLOOR, Guardrail.G12))
    order = policy.role_order
    if len(order) != len(set(order)):
        found.append(Refusal("activation.defaultOrder", R.DUPLICATE_VALUE, Guardrail.G12))
    configured = _configured(compiled)
    if set(order) - LATE_ROLES != set(Role) - LATE_ROLES:
        found.append(Refusal("activation.defaultOrder", R.ROLE_MISSING, Guardrail.G12))
    found += _late_roles(compiled, configured)
    found += _duration_refusals(compiled)
    if policy.auto_approve_roles - AUTO_APPROVABLE_PAM_ROLES:
        found.append(
            Refusal(
                "activation.jit.autoApprovePamRoles", R.PAM_ROLE_NOT_AUTO_APPROVABLE, Guardrail.G12
            )
        )
    if policy.auto_approve_priorities - AUTO_APPROVABLE_PRIORITIES:
        found.append(
            Refusal(
                "activation.jit.autoApprovePriorities",
                R.PRIORITY_NOT_AUTO_APPROVABLE,
                Guardrail.G12,
            )
        )
    if policy.conflict_matrix != base_conflicts(configured):
        found.append(Refusal("compiled.conflictMatrix", R.FIXED_IN_CODE, Guardrail.G12))
    if policy.open_incident_states != OPEN_INCIDENT_STATES_IN_CODE:
        found.append(Refusal("compiled.openIncidentStates", R.FIXED_IN_CODE, Guardrail.G12))
    return found


def g13_need_to_know(compiled: CompiledRbac) -> list[Refusal]:
    """Holders of a topic within the ceiling (never ``auditor``, ``platform_admin`` or
    ``employee``); topics are granted to listed teams only. ``ALWAYS_RESTRICTED``
    (``uebaHr``) is code (``need_to_know``)."""
    attributes = compiled.attributes
    found: list[Refusal] = []
    for topic, holder in attributes.need_to_know.items():
        if holder.roles - NEED_TO_KNOW_CEILING:
            found.append(
                Refusal(
                    f"attributes.needToKnow.{topic}.roles", R.NEED_TO_KNOW_CEILING, Guardrail.G13
                )
            )
        if holder.granted_to_teams - set(attributes.teams):
            found.append(
                Refusal(
                    f"attributes.needToKnow.{topic}.grantedToTeams", R.UNKNOWN_TEAM, Guardrail.G13
                )
            )
    union = frozenset(r for holder in attributes.need_to_know.values() for r in holder.roles)
    if compiled.policy.roles_with_need_to_know != union:
        found.append(Refusal("attributes.needToKnow", R.FIXED_IN_CODE, Guardrail.G13))
    return found + _insider_need_to_know(compiled) + _case_role_ceiling(compiled)


def _insider_need_to_know(compiled: CompiledRbac) -> list[Refusal]:
    """The topic ``insider`` (ADR 0029 IR3): held only by the investigating team's SOC
    roles, and only those work insider cases; nobody reads one by type but ``auditor``."""
    found: list[Refusal] = []
    holder = compiled.attributes.need_to_know.get(INSIDER_TOPIC)
    if holder is not None and holder.roles - INSIDER_TOPIC_CEILING:
        path = f"attributes.needToKnow.{INSIDER_TOPIC}.roles"
        found.append(Refusal(path, R.NEED_TO_KNOW_CEILING, Guardrail.G13))
    policy = compiled.policy
    found += [
        Refusal(
            _role_path(role, f"workByTicketType.{TicketType.INSIDER_CASE.value}"),
            R.INSIDER_WORK_NOT_ALLOWED,
            Guardrail.G13,
        )
        for role, row in policy.work_type_rules.items()
        if TicketType.INSIDER_CASE in row and role not in INSIDER_TOPIC_CEILING
    ]
    found += [
        Refusal(
            _role_path(role, f"readByTicketType.{TicketType.INSIDER_CASE.value}"),
            R.INSIDER_READ_NOT_ALLOWED,
            Guardrail.G13,
        )
        for role, row in policy.type_read_rules.items()
        if TicketType.INSIDER_CASE in row and ROLE_KINDS[role] is not RoleKind.AUDITOR
    ]
    return found


def _case_role_ceiling(compiled: CompiledRbac) -> list[Refusal]:
    """Case roles (ADR 0029 IR3) hold only their ceiling, with its one scope, and no risk
    ceiling, per-type rule or need-to-know; the insider and legal hold actions are held as
    own rules only by the roles code names (``RULE_HOLDERS``)."""
    policy = compiled.policy
    found: list[Refusal] = []
    for role, row in policy.rules.items():
        ceiling = CASE_ROLE_CEILING.get(role)
        for action, scope in row.items():
            path = _action_path(role, action)
            holders = RULE_HOLDERS.get(action)
            if (ceiling is not None and action not in ceiling) or (
                holders is not None and role not in holders
            ):
                found.append(Refusal(path, R.CASE_ROLE_CEILING, Guardrail.G13))
            elif action in CASE_ROLE_SCOPES and scope is not CASE_ROLE_SCOPES[action]:
                found.append(Refusal(path, R.CASE_ROLE_SCOPE_FIXED, Guardrail.G14))
    cases = frozenset(role for role in policy.rules if role in CASE_ROLES)
    return found + [
        Refusal(r.path, R.CASE_ROLE_CEILING, Guardrail.G13)
        for r in _refuse_role(compiled, cases, Guardrail.G13)
    ]


def g14_scope_semantics(compiled: CompiledRbac) -> list[Refusal]:
    """The scopes mean what code says (``engine._in_scope``, and ``reader_scope`` built from
    the enums): ``linked`` only for ``signal.read``, ``provenance`` only for reading and
    watching tickets; a per-type read only widens a role's ``ticket.read`` and never with a
    portal or linked scope."""
    policy = compiled.policy
    found: list[Refusal] = []
    for role, row in policy.rules.items():
        found += [
            Refusal(_action_path(role, action), R.SCOPE_NOT_FOR_ACTION, Guardrail.G14)
            for action, scope in row.items()
            if scope in SCOPE_ACTIONS and action not in SCOPE_ACTIONS[scope]
        ]
    for role, reads in policy.type_read_rules.items():
        if reads and Action.TICKET_READ not in policy.rules.get(role, {}):
            found.append(
                Refusal(
                    _role_path(role, "readByTicketType"), R.READ_BY_TYPE_WITHOUT_READ, Guardrail.G14
                )
            )
        found += [
            Refusal(
                _role_path(role, f"readByTicketType.{t.value}"),
                R.SCOPE_NOT_FOR_ACTION,
                Guardrail.G14,
            )
            for t, scope in reads.items()
            if scope not in TYPE_READ_SCOPES
            or (scope is Scope.BREACH_PARENT and not _breach_parent_allowed(compiled, role, t))
        ]
    for role, work in policy.work_type_rules.items():
        for t, scope in work.items():
            path = _role_path(role, f"workByTicketType.{t.value}")
            if t not in PER_TYPE_ONLY_TYPES:
                found.append(Refusal(path, R.WORK_BY_TYPE_NOT_ALLOWED, Guardrail.G14))
            if scope not in WORK_BY_TYPE_SCOPES:
                found.append(Refusal(path, R.WORK_BY_TYPE_TOO_WIDE, Guardrail.G14))
    return found


def _breach_parent_allowed(compiled: CompiledRbac, role: Role, ticket_type: TicketType) -> bool:
    """``breach_parent`` reads only the parent incident, and only for a role that works
    breaches (ADR 0028 PD7)."""
    return ticket_type in BREACH_PARENT_TYPES and TicketType.DATA_BREACH in (
        compiled.policy.work_type_rules.get(role, {})
    )


def g15_session_limits(compiled: CompiledRbac) -> list[Refusal]:
    """Idle and absolute session limits and the ``acr`` and ``amr`` values are deployment
    settings with bounds (NFR-03); the compiled value has no field for them."""
    del compiled
    return []


def g16_fail_closed(compiled: CompiledRbac) -> list[Refusal]:
    """The value can be verified: its canonical JSON loads back to the same value with the
    same hash. A value that cannot is never loaded (``/readyz`` fails without one)."""
    try:
        again = CompiledRbac.from_snapshot(
            type(compiled.snapshot()).model_validate_json(compiled.to_json())
        )
    except ValueError:
        return [Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]
    if again != compiled or again.sha256() != compiled.sha256():
        return [Refusal("compiled", R.NOT_ROUND_TRIP, Guardrail.G16)]
    return []


def g17_pipeline_rights(compiled: CompiledRbac) -> list[Refusal]:
    """The pipeline's own rights (``config.*``: who syncs, deploys, approves as owner,
    promotes, rolls back) are code. The compiler refuses every ``config.*`` key of a
    document before the schema; this refuses one in a compiled value."""
    return [
        Refusal(_action_path(role, action), R.PIPELINE_RIGHTS_IN_CODE, Guardrail.G17)
        for role, row in compiled.policy.rules.items()
        for action in row
        if action.value.startswith(PIPELINE_ACTION_PREFIX)
    ]


GUARDRAILS: Mapping[Guardrail, Check] = MappingProxyType(
    {
        Guardrail.G1: g1_deny_by_default,
        Guardrail.G2: g2_classification_cap,
        Guardrail.G3: g3_cid_reveal,
        Guardrail.G4: g4_four_eyes,
        Guardrail.G5: g5_no_self_approval,
        Guardrail.G6: g6_admin_no_business_data,
        Guardrail.G7: g7_auditor_read_only,
        Guardrail.G8: g8_canary_items,
        Guardrail.G9: g9_portal_only,
        Guardrail.G10: g10_audit,
        Guardrail.G11: g11_watches_never_grant,
        Guardrail.G12: g12_activation_floors,
        Guardrail.G13: g13_need_to_know,
        Guardrail.G14: g14_scope_semantics,
        Guardrail.G15: g15_session_limits,
        Guardrail.G16: g16_fail_closed,
        Guardrail.G17: g17_pipeline_rights,
    }
)
"""One function per guardrail, in order."""


def check_compiled(compiled: CompiledRbac) -> tuple[Refusal, ...]:
    """Every guardrail on ``compiled``: the refusals in path order, empty when it passes."""
    return sorted_refusals(r for check in GUARDRAILS.values() for r in check(compiled))
