"""Pure parts: the vulnerability SLA, the CMDB boundary models, task registration."""

from datetime import UTC, datetime, timedelta

import pytest

import vibesoar_worker
from vibesoar_connectors_mock import ServiceNowCmdbMock
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.inventory import (
    PERIODIC_TASK_NAME,
    QUEUE,
    TASK_NAME,
    normalise,
    strictest,
    sync_inventory,
    tasks,
    vulnerability_due_at,
    vulnerability_sla_days,
)

E = Environment
C = ServiceCriticality


@pytest.mark.parametrize(
    ("environment", "criticality", "days"),
    [
        (E.PROD, C.TIER0, 7),
        (E.PROD, C.TIER1, 14),
        (E.PROD, C.TIER2, 30),
        (E.PROD, C.TIER3, 60),
        (E.TEST, C.TIER0, 30),
        (E.TEST, C.TIER3, 90),
        (E.DEV, C.TIER0, 90),
        (E.DEV, C.TIER3, 90),
    ],
)
def test_vulnerability_sla(
    environment: Environment, criticality: ServiceCriticality, days: int
) -> None:
    assert vulnerability_sla_days(environment, criticality) == days


def test_the_strictest_host_decides() -> None:
    """The SLA never gets longer than DEV and never shorter than PROD tier 0."""
    start = datetime(2026, 10, 30, 9, tzinfo=UTC)
    hosts = [(E.DEV, C.TIER0), (E.PROD, C.TIER2), (E.PROD, C.TIER0), (E.TEST, C.TIER1)]
    assert strictest(hosts) == (E.PROD, C.TIER0, 7)
    assert vulnerability_due_at(start, hosts) == start + timedelta(days=7)
    assert vulnerability_due_at(start, []) is None
    every = [(e, c) for e in E for c in C]
    assert {vulnerability_sla_days(e, c) for e, c in every} <= set(range(7, 91))


def _cmdb_tables() -> tuple[list[dict[str, JsonValue]], ...]:
    cmdb = ServiceNowCmdbMock()
    return cmdb.services, cmdb.instances, cmdb.hosts


def test_normalise_maps_servicenow_choices() -> None:
    snapshot = normalise(*_cmdb_tables())
    assert snapshot.rejected == 0
    payments = snapshot.services["AA-1301"]
    assert payments.criticality is C.TIER0
    assert payments.data_classification is Classification.CID
    assert snapshot.services["AA-1580"].criticality is C.TIER3
    assert snapshot.instances["AT-1302"].environment is E.PROD
    assert snapshot.instances["AT-1045"].environment is E.DEV
    laptop = snapshot.hosts["device:laptop-zh-0412"]
    assert laptop.instance_id == "AT-1043"
    assert laptop.fqdn == "laptop-zh-0412.corp.privatbank.example"


@pytest.mark.parametrize(
    "broken",
    [
        {"number": "AA-12"},
        {"busines_criticality": "0 - apocalyptic"},
        {"u_data_classification": "secret"},
        {"owned_by": {"user_name": "Robert'); DROP TABLE users;--", "name": "x"}},
        {"name": ""},
    ],
)
def test_malformed_services_are_rejected_with_their_tree(broken: dict[str, JsonValue]) -> None:
    services, instances, hosts = _cmdb_tables()
    target = next(s for s in services if s["number"] == "AA-1107")
    target.update(broken)
    snapshot = normalise(services, instances, hosts)
    assert "AA-1107" not in snapshot.services
    assert "AT-1108" not in snapshot.instances
    assert "device:fs-zh01" not in snapshot.hosts
    assert snapshot.rejected == 1 + 3 + 6


def test_hosts_with_bad_fields_or_duplicates_are_rejected() -> None:
    services, instances, hosts = _cmdb_tables()
    hosts.append(dict(hosts[0]))
    hosts.append({**hosts[1], "name": "bad name with spaces"})
    hosts.append({**hosts[2], "name": "NEW-HOST-01", "ip_address": "999.1.1.1"})
    hosts.append({**hosts[3], "name": "NEW-HOST-02", "u_service_instance": "AT-9999"})
    snapshot = normalise(services, instances, hosts)
    assert snapshot.rejected == 4
    assert len(snapshot.hosts) == len(hosts) - 4


def test_tasks_are_registered_and_periodic() -> None:
    assert "vibesoar_worker.inventory" in discover_task_modules(vibesoar_worker)
    assert app.tasks[TASK_NAME] is sync_inventory
    assert sync_inventory.queue == QUEUE
    assert app.tasks[PERIODIC_TASK_NAME].queueing_lock == tasks.LOCK
    periodic = app.periodic_registry.periodic_tasks[(PERIODIC_TASK_NAME, tasks.PERIODIC_ID)]
    assert periodic.cron == "*/15 * * * *"
