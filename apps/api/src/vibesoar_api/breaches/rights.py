"""Who holds any right on breaches at all (AN-040): the module's closed door.

A caller with none of these finds nothing (404 on every breach route and on the register,
the answer a ticket id that does not exist gets); a caller with one of them is answered by
the route's own check (403 for the action, 404 for a breach they do not read).

Per-type work on ``data_breach`` counts only as the engine applies it: through
``PolicySet.work_scope`` with the caller's teams, the floor of ADR 0028 PD7 (AN-015). An
``approver`` works breaches only as a member of a bound group (``groupBoundApprovers``,
the DPO teams), so an approver of another team (``ciso-office``) holds no right here.
Never ``work_type_rules`` directly: that is the role's row, not what the person may do.
"""

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import TicketType
from vibesoar_policy import Action, active_policy


def works_breaches(principal: Principal) -> bool:
    """Whether a role of the caller works ``data_breach`` tickets, after the floor."""
    policy = active_policy()
    return any(
        policy.work_scope(role, TicketType.DATA_BREACH, principal.group_ids) is not None
        for role in principal.roles
    )


def reads_register(principal: Principal) -> bool:
    """``breach.register_read`` held at all: directly (``auditor``) or through the per-type
    work on ``data_breach`` (the DPO teams), after the floor."""
    rules = active_policy().rules
    return works_breaches(principal) or any(
        Action.BREACH_REGISTER_READ in rules.get(role, {}) for role in principal.roles
    )


def has_breach_rights(principal: Principal) -> bool:
    """Any right that names breaches: a per-type read of ``data_breach``, its per-type work
    after the floor, or the register."""
    policy = active_policy()
    return reads_register(principal) or any(
        TicketType.DATA_BREACH in policy.type_read_rules.get(role, {}) for role in principal.roles
    )
