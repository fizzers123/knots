"""The rights of the configuration pipeline itself: code, never content (G17).

A document that names a ``config.*`` action is invalid (``vibesoar_policy.config``,
``pipeline_rights_in_code``), so no version can change who syncs, deploys, approves as
owner, promotes or rolls back. These are the rules of ADR 0017 section 5:

- ``platform_admin`` reads, syncs, runs the suites, deploys to TEST, promotes (another
  one: the gate) and rolls back;
- ``soc_lead`` reads versions, diffs, the impact and the gate, and marks a version
  degraded;
- ``auditor`` reads everything (read only, G7);
- an ``approver`` of the owner team (``VIBESOAR_CONFIG_OWNER_GROUP``) reads what they
  approve and approves wider changes (C1). Whether they gain from the change is the gate's
  check, with the impact report.

Deny by default: an action without a row, or a caller without one of its roles, is 403.
"""

from collections.abc import Set
from enum import StrEnum
from types import MappingProxyType

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode, Role


class ConfigAction(StrEnum):
    READ = "config.read"
    SYNC = "config.sync"
    DEPLOY = "config.deploy"
    TEST_RUN = "config.test_run"
    APPROVE_OWNER = "config.approve_owner"
    PROMOTE = "config.promote"
    ROLLBACK = "config.rollback"
    MARK_DEGRADED = "config.mark_degraded"


ADMIN = frozenset({Role.PLATFORM_ADMIN})

PIPELINE_RULES: MappingProxyType[ConfigAction, frozenset[Role]] = MappingProxyType(
    {
        ConfigAction.READ: frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD, Role.AUDITOR}),
        ConfigAction.SYNC: ADMIN,
        ConfigAction.DEPLOY: ADMIN,
        ConfigAction.TEST_RUN: ADMIN,
        ConfigAction.PROMOTE: ADMIN,
        ConfigAction.ROLLBACK: ADMIN,
        ConfigAction.MARK_DEGRADED: frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD}),
        ConfigAction.APPROVE_OWNER: frozenset(),
    }
)
"""Role rules of the pipeline. ``APPROVE_OWNER`` has no plain role row: it needs the
``approver`` role **and** the owner team (:func:`owner_approver`)."""

OWNER_ACTIONS = frozenset({ConfigAction.READ, ConfigAction.APPROVE_OWNER})
"""What the owner team's approvers may do: read the version they approve, and approve."""


def owner_approver(principal: Principal, owner_group: str, role: Role = Role.APPROVER) -> bool:
    """An active holder of the owner's approving ``role`` (``approver``; ``soc_lead`` for
    ``detection``, FT-030, and ``response``, FT-031) who is a member of the owner team
    (from the IdP, C12)."""
    return role in principal.roles and owner_group in principal.group_ids


def allowed(principal: Principal, action: ConfigAction, owner_group: str) -> bool:
    roles: Set[Role] = PIPELINE_RULES.get(action, frozenset())
    if principal.roles & roles:
        return True
    return action in OWNER_ACTIONS and owner_approver(principal, owner_group)


def require(principal: Principal, action: ConfigAction, owner_group: str) -> None:
    """403 ``forbidden`` unless the pipeline's rules allow ``action``."""
    if not allowed(principal, action, owner_group):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})
