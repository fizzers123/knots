"""The vulnerability remediation SLA (ADR 0013): the strictest affected host decides."""

from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_policy.sla import (
    VULNERABILITY_SLA_DAYS,
    strictest,
    vulnerability_due_at,
    vulnerability_sla_days,
)

E = Environment
C = ServiceCriticality
START = datetime(2026, 10, 30, 9, tzinfo=UTC)


def test_every_environment_and_criticality_has_a_target() -> None:
    for environment in Environment:
        for criticality in ServiceCriticality:
            assert vulnerability_sla_days(environment, criticality) > 0
    assert VULNERABILITY_SLA_DAYS[E.PROD][C.TIER0] == 7
    assert set(VULNERABILITY_SLA_DAYS[E.DEV].values()) == {90}


@pytest.mark.parametrize(
    ("hosts", "days"),
    [
        ([(E.DEV, C.TIER0), (E.PROD, C.TIER1)], 14),
        ([(E.TEST, C.TIER0), (E.PROD, C.TIER3)], 30),
        ([(E.PROD, C.TIER0), (E.PROD, C.TIER0)], 7),
    ],
)
def test_the_strictest_host_decides(
    hosts: list[tuple[Environment, ServiceCriticality]], days: int
) -> None:
    found = strictest(hosts)
    assert found is not None
    assert found[2] == days
    assert vulnerability_due_at(START, hosts) == START + timedelta(days=days)


def test_without_hosts_there_is_no_due_date() -> None:
    assert strictest([]) is None
    assert vulnerability_due_at(START, []) is None
