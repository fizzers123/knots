"""The vulnerability remediation SLA by environment and criticality (ADR 0013).

Pure functions, so every place that creates a vulnerability uses the same table: the
ticket API (``createTicket``, advisory children), the worker's enrichment and playbook
child tasks. PROD tier 0 is due in 7 days, anything on DEV in 90 days. With several affected
hosts the strictest one decides.

Once an ``sla`` version is loaded in the process (``active_sla()``, FT-040), its
``vulnerability.hostDays`` decide; ``VULNERABILITY_SLA_DAYS`` is what decided before, and
the shipped baseline's values byte for byte.
"""

from collections.abc import Iterable
from datetime import datetime, timedelta

from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_policy.config.sla.active import active_sla

C = ServiceCriticality

VULNERABILITY_SLA_DAYS: dict[Environment, dict[ServiceCriticality, int]] = {
    Environment.PROD: {C.TIER0: 7, C.TIER1: 14, C.TIER2: 30, C.TIER3: 60},
    Environment.TEST: {C.TIER0: 30, C.TIER1: 45, C.TIER2: 60, C.TIER3: 90},
    Environment.DEV: {C.TIER0: 90, C.TIER1: 90, C.TIER2: 90, C.TIER3: 90},
}


def vulnerability_sla_days(environment: Environment, criticality: ServiceCriticality) -> int:
    """Days to remediate a vulnerability on one host of this environment and criticality."""
    loaded = active_sla()
    if loaded is not None:
        return loaded.host_days(environment, criticality)
    return VULNERABILITY_SLA_DAYS[environment][criticality]


def strictest(
    hosts: Iterable[tuple[Environment, ServiceCriticality]],
) -> tuple[Environment, ServiceCriticality, int] | None:
    """The (environment, criticality, days) with the shortest SLA, ``None`` without hosts.

    Ties keep the first host given."""
    best: tuple[Environment, ServiceCriticality, int] | None = None
    for environment, criticality in hosts:
        days = vulnerability_sla_days(environment, criticality)
        if best is None or days < best[2]:
            best = (environment, criticality, days)
    return best


def vulnerability_due_at(
    start: datetime, hosts: Iterable[tuple[Environment, ServiceCriticality]]
) -> datetime | None:
    """When a vulnerability opened at ``start`` is due, from its affected hosts."""
    found = strictest(hosts)
    return None if found is None else start + timedelta(days=found[2])
