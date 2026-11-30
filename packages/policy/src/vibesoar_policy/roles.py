"""Role activation (LV-040): eligible and active roles, time boxes, the conflict matrix.

- **Eligible** roles come from the identity provider (realm roles). **Active** roles are
  what a person works in now. The principal of a request holds the active roles that are
  still eligible (:func:`effective_roles`), so a role removed in the IdP drops at once.
- A session starts with ``employee`` (when eligible) plus the **default** role
  (:func:`default_role`). A role that needs step-up is never the default (AN-045): a
  person whose eligible roles all need step-up starts with no business role active and
  activates one, with its step-up.
- Activating a role needs eligibility, a time box within the role's maximum duration,
  no conflict with the roles already active (the conflict matrix) and, for the step-up
  roles, a recent step-up (:func:`check_activation`). The three tables are fields of the
  active ``PolicySet`` (``active_policy()``, CF-010).
- Segregation of duties is **per person**, never per role: every four-eyes rule in
  ``four_eyes`` and ``engine`` compares user ids, so switching roles never lets anyone
  approve, promote, enable or acknowledge their own work. ``tests/test_roles.py`` proves
  it for every path.
- Background authority (an automation's enabler, a flow's promoter, routed approvers)
  is checked against eligibility in the directory, not against activations (R5), and
  bounded by the IdP's last confirmation (review RR-3, :func:`standing_roles`).

The tables live in ``baseline.BASELINE`` (CF-010). The module's table names are its
aliases, for the tests that iterate them; decision code reads ``active_policy()`` instead
(``make lint-bans``).
"""

from collections.abc import Iterable, Set
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from itertools import combinations

from vibesoar_contracts.enums import Role
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_policy.active import active_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.baseline import SOD_BUSINESS_ROLES as SOD_BUSINESS_ROLES
from vibesoar_policy.config.vocabulary import STEP_UP_FLOOR
from vibesoar_policy.policy_set import ALWAYS_ACTIVE as ALWAYS_ACTIVE
from vibesoar_policy.policy_set import LATE_ROLES
from vibesoar_policy.policy_set import Exclusion as Exclusion

ROLE_ORDER = BASELINE.role_order
"""Alias of ``BASELINE.role_order``: least privileged first (R1); the default role, when
the IdP names none, is the first eligible role of this order that needs no step-up."""

STEP_UP_ROLES = BASELINE.step_up_roles
"""Alias of ``BASELINE.step_up_roles``: activating these needs a fresh step-up MFA (R2)."""

NEVER_DEFAULT: frozenset[Role] = STEP_UP_FLOOR | LATE_ROLES
"""Never a session's default role, whatever the active version says (AN-045): the step-up
floor and the case roles (ADR 0029 IR3). With the active version's ``stepUp`` this is
code, so no content can make a step-up role open at sign-in without a second MFA."""

STEP_UP_MAX_AGE = timedelta(minutes=5)
"""How recent the step-up must be for an activation (the JIT access window)."""

DEFAULT_DURATION = timedelta(hours=8)
MIN_DURATION = timedelta(minutes=15)
MAX_DURATION = BASELINE.max_duration
"""Alias of ``BASELINE.max_duration``: the longest time box per role (R2). Every
activation, the default role's too, also ends with the session."""

CONFLICT_MATRIX = BASELINE.conflict_matrix
"""Alias of ``BASELINE.conflict_matrix``: the roles never active together (R3).
Symmetric: see :func:`conflict`. Everything not listed combines."""


def conflict(a: Role, b: Role) -> RoleConflictRule | None:
    """The rule that keeps ``a`` and ``b`` apart, or ``None`` when they combine. A late
    role the active version does not configure (``LATE_ROLES``) combines with nothing but
    the always-active roles (deny by default; it cannot be activated anyway)."""
    policy = active_policy()
    for exclusion in policy.conflict_matrix:
        if (exclusion.role is a and b in exclusion.excludes) or (
            exclusion.role is b and a in exclusion.excludes
        ):
            return exclusion.rule
    pair = {a, b}
    if a is b or pair & ALWAYS_ACTIVE or not pair & (LATE_ROLES - set(policy.role_order)):
        return None
    if Role.AUDITOR in pair:
        return RoleConflictRule.AUDITOR_ALONE
    if Role.PLATFORM_ADMIN in pair:
        return RoleConflictRule.PLATFORM_ADMIN_SEPARATE
    return RoleConflictRule.CASE_ROLE_ALONE


def conflicts_with(role: Role, active: Iterable[Role]) -> frozenset[Role]:
    """The roles of ``active`` that ``role`` cannot be active with."""
    return frozenset(other for other in active if other is not role and conflict(role, other))


def conflict_free(roles: Set[Role]) -> bool:
    return all(conflict(a, b) is None for a, b in combinations(sorted(roles), 2))


@dataclass(frozen=True)
class EligibleConflict:
    role: Role
    rule: RoleConflictRule
    conflicts_with: frozenset[Role]


def eligible_conflicts(eligible: Set[Role]) -> tuple[EligibleConflict, ...]:
    """Per eligible role and rule, the other eligible roles it cannot be active with."""
    found: list[EligibleConflict] = []
    order = active_policy().role_order
    for role in sorted((r for r in eligible if r in order), key=order.index):
        by_rule: dict[RoleConflictRule, set[Role]] = {}
        for other in eligible:
            rule = conflict(role, other) if other is not role else None
            if rule is not None:
                by_rule.setdefault(rule, set()).add(other)
        for rule, others in sorted(by_rule.items()):
            found.append(EligibleConflict(role, rule, frozenset(others)))
    return tuple(found)


def may_be_default(role: Role) -> bool:
    """Whether ``role`` may open at sign-in (AN-045): configured, and it needs no step-up
    (neither the active version's ``stepUp`` nor :data:`NEVER_DEFAULT`)."""
    policy = active_policy()
    return (
        role in policy.role_order and role not in policy.step_up_roles and role not in NEVER_DEFAULT
    )


def default_role(eligible: Set[Role], preferred: str | None = None) -> Role | None:
    """The role a session starts with (R1): the IdP's ``knots_default_role`` when it is
    eligible, else the least privileged eligible role. Either way only a role that needs
    no step-up (:func:`may_be_default`, AN-045). ``None`` when no eligible role qualifies:
    the session starts with no business role active."""
    known = {r.value: r for r in Role}
    chosen = known.get(preferred or "")
    if chosen is not None and chosen in eligible and may_be_default(chosen):
        return chosen
    order = active_policy().role_order
    return next((r for r in order if r in eligible and may_be_default(r)), None)


def requires_step_up(role: Role) -> bool:
    return role in active_policy().step_up_roles


def max_duration(role: Role) -> timedelta:
    return active_policy().max_duration[role]


def default_duration(role: Role) -> timedelta:
    return min(DEFAULT_DURATION, max_duration(role))


@dataclass(frozen=True)
class Activation:
    """An open activation as the policy sees it."""

    role: Role
    started_at: datetime
    expires_at: datetime


def effective_roles(
    eligible: Set[Role], activations: Iterable[Activation], now: datetime
) -> frozenset[Role]:
    """The roles a request works with: ``employee`` when eligible, plus every unexpired
    activation whose role is still eligible (R6). Deny by default: an activation that
    would conflict with an earlier one is ignored, so even a conflicting pair that slipped
    past :func:`check_activation` never grants both roles."""
    roles = set(eligible & ALWAYS_ACTIVE)
    order = active_policy().role_order
    configured = [a for a in activations if a.role in order]
    ordered = sorted(configured, key=lambda a: (a.started_at, order.index(a.role)))
    for activation in ordered:
        role = activation.role
        if activation.expires_at <= now or role not in eligible or role in roles:
            continue
        if conflicts_with(role, roles):
            continue
        roles.add(role)
    return frozenset(roles)


class ActivationRefusal(StrEnum):
    """Why an activation is refused. The API returns the value as ``details.reason``."""

    NOT_ELIGIBLE = "not_eligible"
    ALWAYS_ACTIVE = "always_active"
    ALREADY_ACTIVE = "already_active"
    DURATION_TOO_LONG = "duration_too_long"
    DURATION_TOO_SHORT = "duration_too_short"
    ROLE_CONFLICT = "role_conflict"
    STEP_UP_REQUIRED = "step_up_required"


@dataclass(frozen=True)
class ActivationCheck:
    refusal: ActivationRefusal | None
    conflicts: frozenset[Role] = frozenset()

    def __bool__(self) -> bool:
        return self.refusal is None


def step_up_fresh(step_up_at: datetime | None, now: datetime) -> bool:
    return step_up_at is not None and step_up_at <= now and now - step_up_at <= STEP_UP_MAX_AGE


def check_activation(
    role: Role,
    *,
    eligible: Set[Role],
    active: Set[Role],
    duration: timedelta,
    step_up_at: datetime | None,
    now: datetime,
    elsewhere: Set[Role] = frozenset(),
) -> ActivationCheck:
    """May the person activate ``role`` now? ``active`` are their effective roles in this
    session, ``elsewhere`` the roles they hold in their other live sessions: conflicts are
    per **person** (R3), so a second browser cannot be the auditor while the first one is
    the approver.

    Checked in this order, so the person learns first what no step-up can fix. A late
    role the active version does not configure (``vocabulary.LATE_ROLES``) is held by
    nobody: deny by default.
    """
    if role not in eligible or role not in active_policy().role_order:
        return ActivationCheck(ActivationRefusal.NOT_ELIGIBLE)
    if role in ALWAYS_ACTIVE:
        return ActivationCheck(ActivationRefusal.ALWAYS_ACTIVE)
    if role in active:
        return ActivationCheck(ActivationRefusal.ALREADY_ACTIVE)
    if duration > max_duration(role):
        return ActivationCheck(ActivationRefusal.DURATION_TOO_LONG)
    if duration < MIN_DURATION:
        return ActivationCheck(ActivationRefusal.DURATION_TOO_SHORT)
    blocking = conflicts_with(role, set(active) | set(elsewhere))
    if blocking:
        return ActivationCheck(ActivationRefusal.ROLE_CONFLICT, blocking)
    if requires_step_up(role) and not step_up_fresh(step_up_at, now):
        return ActivationCheck(ActivationRefusal.STEP_UP_REQUIRED)
    return ActivationCheck(None)


def reachable_role_sets(eligible: Set[Role]) -> tuple[frozenset[Role], ...]:
    """Every set of roles a person eligible for ``eligible`` can hold at once: the
    always-active ones plus any conflict-free subset of the rest. For tests and reviews."""
    base = frozenset(eligible & ALWAYS_ACTIVE)
    order = active_policy().role_order
    rest = sorted((r for r in eligible - ALWAYS_ACTIVE if r in order), key=order.index)
    found: list[frozenset[Role]] = []
    for size in range(len(rest) + 1):
        for subset in combinations(rest, size):
            roles = base | frozenset(subset)
            if conflict_free(roles):
                found.append(roles)
    return tuple(found)


STANDING_ROLES_MAX_UNCONFIRMED = BASELINE.standing_roles_max_unconfirmed
"""Alias of ``BASELINE.standing_roles_max_unconfirmed``: how long a role the IdP last
confirmed (``users.roles_synced_at``) keeps carrying background authority without a new
confirmation. KNOTS learns about a role removed in the IdP at the person's next sign-in,
step-up or refresh; for someone who never signs in again, this bound ends the authority
anyway."""


def standing_roles(
    roles: Iterable[str],
    synced_at: datetime | None,
    now: datetime,
    *,
    max_unconfirmed: timedelta | None = None,
) -> frozenset[str]:
    """The directory roles that background authority (an automation's enabler, routed
    approvers) may rely on now.

    ``synced_at`` is when a validated ID token last set the roles. When it is older than
    ``max_unconfirmed`` only ``employee`` remains: a removed role that KNOTS never saw
    does not keep authorising. ``None`` means the directory or the demo seed wrote the
    roles, never the IdP; they count as written (a deployment's directory feed is then
    the authority). ``max_unconfirmed`` defaults to the active policy's
    ``standing_roles_max_unconfirmed``.
    """
    held = frozenset(roles)
    if max_unconfirmed is None:
        max_unconfirmed = active_policy().standing_roles_max_unconfirmed
    if synced_at is not None and now - synced_at > max_unconfirmed:
        return held & {r.value for r in ALWAYS_ACTIVE}
    return held
