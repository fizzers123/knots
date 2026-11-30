"""The ``Session`` contract (``getMe``, ``activateRole``, ``deactivateRole``)."""

from collections.abc import Sequence
from datetime import datetime

from vibesoar_api.auth.activations import OpenActivation, roles_of
from vibesoar_api.auth.runtime import AuthRuntime
from vibesoar_api.auth.sessions import AuthSession
from vibesoar_contracts.org import Session, User, UserSummary
from vibesoar_contracts.roles import (
    ActiveRole,
    ActiveRoleSource,
    RoleActivationPolicy,
    RoleActivationReason,
    RoleConflict,
)
from vibesoar_policy import active_policy
from vibesoar_policy.roles import (
    ALWAYS_ACTIVE,
    STEP_UP_MAX_AGE,
    default_duration,
    eligible_conflicts,
    max_duration,
    requires_step_up,
)


def _minutes(seconds: float) -> int:
    return int(seconds // 60)


def role_rules(session: AuthSession) -> list[RoleActivationPolicy]:
    """The activation rules of the session's eligible roles. A role the active rbac
    version does not configure (a late role, AN-020) has no rule."""
    rules: list[RoleActivationPolicy] = []
    order = active_policy().role_order
    configured = (r for r in session.eligible_roles if r in order)
    for role in sorted(configured, key=order.index):
        step_up = requires_step_up(role)
        rules.append(
            RoleActivationPolicy(
                role=role,
                always_active=role in ALWAYS_ACTIVE,
                step_up_required=step_up,
                step_up_max_age_seconds=int(STEP_UP_MAX_AGE.total_seconds()) if step_up else None,
                default_duration_minutes=_minutes(default_duration(role).total_seconds()),
                max_duration_minutes=_minutes(max_duration(role).total_seconds()),
            )
        )
    return rules


def active_roles(
    runtime: AuthRuntime,
    session: AuthSession,
    activations: Sequence[OpenActivation],
    now: datetime,
) -> list[ActiveRole]:
    effective = roles_of(session, activations, now)
    session_end = session.expires_at(runtime.absolute)
    found = [
        ActiveRole(
            role=role,
            source=ActiveRoleSource.ALWAYS,
            since=session.created_at,
            expires_at=session_end,
        )
        for role in sorted(effective & ALWAYS_ACTIVE)
    ]
    for activation in sorted(activations, key=lambda a: a.started_at):
        if activation.role not in effective or activation.role in ALWAYS_ACTIVE:
            continue
        source = (
            ActiveRoleSource.DEFAULT
            if activation.reason is RoleActivationReason.DEFAULT
            else ActiveRoleSource.REQUESTED
        )
        found.append(
            ActiveRole(
                role=activation.role,
                source=source,
                since=activation.started_at,
                expires_at=activation.expires_at,
                activation_id=str(activation.id),
                ticket_id=activation.ticket_id,
            )
        )
    return found


def session_view(
    runtime: AuthRuntime,
    session: AuthSession,
    activations: Sequence[OpenActivation],
    now: datetime,
    direct_reports: list[UserSummary],
) -> Session:
    """The session as the web app sees it. ``demoPasswordOnly`` comes from the settings,
    for every session (RR-2): a person who did use a second factor still sees that the
    stack accepts password-only sign-ins and step-ups."""
    effective = roles_of(session, activations, now)
    return Session(
        user=User(
            id=session.user_id,
            display_name=session.display_name,
            roles=sorted(effective),
            group_ids=sorted(session.group_ids),
        ),
        expires_at=session.expires_at(runtime.absolute),
        idle_expires_at=session.idle_expires_at(runtime.idle, runtime.absolute),
        step_up_at=session.step_up_at,
        direct_reports=direct_reports,
        eligible_roles=sorted(session.eligible_roles),
        active_roles=active_roles(runtime, session, activations, now),
        default_role=session.default_role,
        conflicts=[
            RoleConflict(role=c.role, rule=c.rule, conflicts_with=sorted(c.conflicts_with))
            for c in eligible_conflicts(session.eligible_roles)
        ],
        role_rules=role_rules(session),
        demo_password_only=True if runtime.settings.auth_demo_password_only else None,
    )
