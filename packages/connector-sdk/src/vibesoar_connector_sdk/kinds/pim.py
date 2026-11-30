"""Privileged identity kinds (today Microsoft Entra PIM): activate and deactivate an
eligible role; eligible roles and active assignments. **Tier 0** (K3, CG19): only a code
connector implements them, the JIT path of ADR 0005. Params models moved verbatim from
``vibesoar_connectors_mock.entra_pim``.
"""

from pydantic import Field

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import (
    ActionKind,
    QueryKind,
    QueryParams,
    ResultItem,
    user_entity,
)
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import TicketId, UserId

DIRECTORY_SCOPE = r"^/(devices/[A-Za-z0-9-]{1,64})?$"
"""``/`` (tenant-wide) or one device's administrative unit, ``/devices/<machine id>``."""


class ActivateRoleParams(ActionParams):
    user_id: UserId
    role: str = Field(pattern=r"^[a-z][a-z-]{2,63}$")
    ticket_id: TicketId
    justification: str = Field(min_length=10, max_length=500)
    duration_minutes: int = Field(default=60, ge=15, le=480)
    directory_scope_id: str | None = Field(default=None, pattern=DIRECTORY_SCOPE)
    """Omitted: tenant-wide (``/``). JIT access asks for the device scope (VS-026)."""

    def targets(self) -> list[str]:
        return [user_entity(self.user_id)]


class DeactivateRoleParams(ActionParams):
    user_id: UserId
    role: str = Field(pattern=r"^[a-z][a-z-]{2,63}$")
    directory_scope_id: str | None = Field(default=None, pattern=DIRECTORY_SCOPE)
    """Set: only an assignment with this scope (or a tenant-wide one) is removed."""

    def targets(self) -> list[str]:
        return [user_entity(self.user_id)]


class UserQuery(QueryParams):
    user_id: UserId


class OptionalUserQuery(QueryParams):
    user_id: UserId | None = None


class EligibleRole(ResultItem):
    """``eligible_roles``: JIT (the role check)."""

    role: str
    role_definition_id: str


class ActiveAssignment(ResultItem):
    """``active_assignments``: JIT (the role check)."""

    role_definition_id: str
    directory_scope_id: str | None = None


ACTIVATE_ROLE = ActionKind(
    id="pim.activate_role",
    capability=Capability.IDENTITY,
    title="Activate eligible role",
    params_model=ActivateRoleParams,
    risk_floor=RiskClass.HIGH,
    tier0=True,
)
DEACTIVATE_ROLE = ActionKind(
    id="pim.deactivate_role",
    capability=Capability.IDENTITY,
    title="Deactivate role",
    params_model=DeactivateRoleParams,
    risk_floor=RiskClass.LOW,
    tier0=True,
)

ELIGIBLE_ROLES = QueryKind(
    namespace="pim",
    name="eligible_roles",
    params_model=UserQuery,
    result_model=EligibleRole,
    tier0=True,
)
ACTIVE_ASSIGNMENTS = QueryKind(
    namespace="pim",
    name="active_assignments",
    params_model=OptionalUserQuery,
    result_model=ActiveAssignment,
    tier0=True,
)

ACTIONS = (ACTIVATE_ROLE, DEACTIVATE_ROLE)
QUERIES = (ELIGIBLE_ROLES, ACTIVE_ASSIGNMENTS)
