"""Who may call which notebook route: the ``notebook.*`` and ``capability.*`` rows of the
active policy (``vibesoar_policy.notebooks.NOTEBOOK_ROUTE_ACTIONS``), asked through
``vibesoar_policy.engine.can``. Deny by default: 403 ``no_rule``.

- ``notebook.read``: ``platform_admin``, ``soc_lead``, ``auditor``;
- ``notebook.sync``, ``.deploy``, ``.promote``, ``.rollback``, ``capability.equivalence_run``,
  ``capability.switch``: ``platform_admin``;
- ``notebook.mark_degraded``, ``.source_stop``: ``platform_admin``, ``soc_lead``;
- ``notebook.approve_owner``: an ``approver``; the owner team, the owner in force of the
  notebook's capability (ADR 0024), is checked per version and in the policy (K5);
- ``notebook.evidence_read``: ``auditor``, ``platform_admin``.

**The owner review's read path**, as for connectors (CN-020): an ``approver`` who holds
``notebook.approve_owner`` and is a member of the owner team in force of the notebook's
capability reads exactly the version under approval (in TEST, its change needs the
owner). Any other version answers 404 for them; the notebook, the gate and the evidence
answer 403. The policy tables are unchanged.
"""

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, ResourceKind


def allowed(
    principal: Principal, action: Action, kind: ResourceKind, resource_id: str = ""
) -> bool:
    return bool(can(principal, action, Resource(kind=kind, id=resource_id)))


def require(
    principal: Principal, action: Action, kind: ResourceKind, resource_id: str = ""
) -> None:
    """403 ``forbidden`` unless the policy allows ``action``."""
    if not allowed(principal, action, kind, resource_id):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def reader(principal: Principal) -> bool:
    return allowed(principal, Action.NOTEBOOK_READ, ResourceKind.NOTEBOOK)


def owner_approver(principal: Principal, owner_group: str) -> bool:
    """An active ``approver`` of the owner team who holds ``notebook.approve_owner``."""
    return (
        Role.APPROVER in principal.roles
        and owner_group in principal.group_ids
        and allowed(principal, Action.NOTEBOOK_APPROVE_OWNER, ResourceKind.NOTEBOOK_VERSION)
    )


def owner_reviewer(principal: Principal) -> bool:
    """An active ``approver`` who holds ``notebook.approve_owner``, of any team: the team
    is the owner in force of the version's capability (ADR 0024), checked per version."""
    return Role.APPROVER in principal.roles and allowed(
        principal, Action.NOTEBOOK_APPROVE_OWNER, ResourceKind.NOTEBOOK_VERSION
    )


def require_reader(principal: Principal) -> None:
    require(principal, Action.NOTEBOOK_READ, ResourceKind.NOTEBOOK)


def require_version_route(principal: Principal, owner_in_team: str | None) -> None:
    """Before the version is loaded: a reader, or an owner reviewer in the owner team in
    force of the capability (``owner_in_team``, ADR 0024; checked per version next)."""
    if not (reader(principal) or (owner_reviewer(principal) and owner_in_team is not None)):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def require_version_read(principal: Principal, reviewing: bool) -> None:
    """``notebook.read``, or the owner review of exactly this version by the owner in force
    of its capability (``reviewing``). The owner team's reviewer gets the same 404 for any
    other version as for a version that does not exist."""
    if reader(principal) or reviewing:
        return
    if owner_reviewer(principal):
        raise ApiError(404, ErrorCode.NOT_FOUND, "Notebook version not found")
    raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


__all__ = [
    "allowed",
    "owner_approver",
    "owner_reviewer",
    "reader",
    "require",
    "require_reader",
    "require_version_read",
    "require_version_route",
]
