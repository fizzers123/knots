"""Who may simulate a person's access (``config.simulate``): code, never content (G17).

ADR 0017 section 3, "What would this person see and do":

- ``platform_admin``: any person, **counts only**, never a work item probe (G6: no
  business data);
- ``auditor``: any person (read only, G7);
- an ``approver`` of the owner team (``VIBESOAR_CONFIG_OWNER_GROUP``, the same test as
  the owner approval of ``vibesoar_api.config.rules``): any person;
- ``soc_lead``: the people of their own teams only (a team the caller and the person
  are both in, by the IdP groups the PROD version maps to KNOTS teams).

Everyone else gets 403 (deny by default); "what can I do?" for every user is later (C11).
A simulation reads a person's access profile, so every one is audited
(``access.simulated``).
"""

from enum import StrEnum

from vibesoar_api.config.rules import owner_approver
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode, Role


class SimulationBasis(StrEnum):
    """Why the caller may simulate (recorded in the audit record)."""

    PLATFORM_ADMIN = "platform_admin"
    AUDITOR = "auditor"
    OWNER_TEAM = "owner_team"
    SOC_LEAD = "soc_lead"


def basis(principal: Principal, owner_group: str) -> SimulationBasis | None:
    """The rule that lets ``principal`` simulate, the widest first; ``None``: no rule."""
    if Role.PLATFORM_ADMIN in principal.roles:
        return SimulationBasis.PLATFORM_ADMIN
    if Role.AUDITOR in principal.roles:
        return SimulationBasis.AUDITOR
    if owner_approver(principal, owner_group):
        return SimulationBasis.OWNER_TEAM
    if Role.SOC_LEAD in principal.roles:
        return SimulationBasis.SOC_LEAD
    return None


def require(principal: Principal, owner_group: str) -> SimulationBasis:
    """403 ``forbidden`` unless a rule lets the caller simulate."""
    found = basis(principal, owner_group)
    if found is None:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})
    return found


def counts_only(found: SimulationBasis) -> bool:
    """A platform admin sees counts only, never a probe of a work item."""
    return found is SimulationBasis.PLATFORM_ADMIN
