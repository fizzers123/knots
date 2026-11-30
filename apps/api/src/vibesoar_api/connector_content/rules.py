"""Who may call which connector route: the ``connector.*`` rows of the active policy
(``vibesoar_policy.connectors.CONNECTOR_ROUTE_ACTIONS``), asked through
``vibesoar_policy.engine.can``. Deny by default: 403 ``no_rule``.

- ``connector.read``: ``platform_admin``, ``soc_lead``, ``auditor``;
- ``connector.sync``, ``.deploy``, ``.test_run``, ``.promote``, ``.rollback``:
  ``platform_admin``;
- ``connector.mark_degraded``, ``.emergency_stop``: ``platform_admin``, ``soc_lead``;
- ``connector.approve_owner``: an ``approver``; the owner team is checked here and in the
  policy (K5);
- ``connector.evidence_read``: ``auditor``, ``platform_admin``.

**The owner review's read path** (CN-001's open point). ADR 0018 section 8 gives
``approver`` no ``connector.read``, but the owner team is asked to approve a diff it must
be able to read. :func:`owner_reviewer` opens exactly that, and nothing wider: an
``approver`` who holds ``connector.approve_owner`` and is a member of the owner team reads
the **version under approval** (the version in TEST that needs the owner approval), its
diff and its test, scenario and shadow runs. No list, no other version, no evidence, no
gate. The policy tables are unchanged.
"""

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.connector_content import ConnectorVersionStatus
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_db import models as db
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, ResourceKind


def allowed(principal: Principal, action: Action, kind: ResourceKind) -> bool:
    return bool(can(principal, action, Resource(kind=kind)))


def require(principal: Principal, action: Action, kind: ResourceKind) -> None:
    """403 ``forbidden`` unless the policy allows ``action``."""
    if not allowed(principal, action, kind):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def reader(principal: Principal) -> bool:
    return allowed(principal, Action.CONNECTOR_READ, ResourceKind.CONNECTOR_VERSION)


def owner_approver(principal: Principal, owner_group: str) -> bool:
    """An active ``approver`` of the owner team who holds ``connector.approve_owner``."""
    return (
        Role.APPROVER in principal.roles
        and owner_group in principal.group_ids
        and allowed(principal, Action.CONNECTOR_APPROVE_OWNER, ResourceKind.CONNECTOR_VERSION)
    )


def under_owner_review(row: db.ConnectorVersion) -> bool:
    """The version waits for the owner team: in TEST, and its change needs the owner."""
    return row.status is ConnectorVersionStatus.IN_TEST and bool(row.owner_approval_required)


def owner_reviewer(principal: Principal, owner_group: str, row: db.ConnectorVersion) -> bool:
    return owner_approver(principal, owner_group) and under_owner_review(row)


def require_version_read(principal: Principal, owner_group: str, row: db.ConnectorVersion) -> None:
    """``connector.read``, or the owner review of exactly this version. Anybody else gets
    the same 404 as for a version that does not exist, so the answer never tells an
    approver which versions exist."""
    if reader(principal) or owner_reviewer(principal, owner_group, row):
        return
    if owner_approver(principal, owner_group):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Connector version not found")
    raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def may_read_version_or_review(principal: Principal, owner_group: str) -> bool:
    """Before the row is loaded: a reader, or an owner approver (checked per version)."""
    return reader(principal) or owner_approver(principal, owner_group)


def require_version_route(principal: Principal, owner_group: str) -> None:
    if not may_read_version_or_review(principal, owner_group):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


__all__ = [
    "allowed",
    "may_read_version_or_review",
    "owner_approver",
    "owner_reviewer",
    "reader",
    "require",
    "require_version_read",
    "require_version_route",
    "under_owner_review",
]
