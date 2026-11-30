"""KNOTS Simple Vulnerability Prioritisation: synthetic work items and hosts only."""

from collections.abc import Mapping, Sequence
from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, Lookups, decision_item

FLOW = Flow.load(Path(__file__).with_name("flow.ipynb"))
POINT = "vulnerability_priority"


def host(
    device: str, environment: str = "PROD", criticality: str = "tier0", zone: str | None = None
) -> dict[str, object]:
    return {
        "deviceId": device,
        "environment": environment,
        "criticality": criticality,
        "zoneId": zone,
    }


def item(
    subject: str,
    hosts: Sequence[object],
    *,
    cvss: object = 9.1,
    kev: bool = True,
    number: int = 1,
) -> JsonObject:
    context = {"cves": ["CVE-2026-0101"], "cvss": cvss, "knownExploited": kev, "hosts": list(hosts)}
    return decision_item(subject, context, point=POINT, number=number)


def kinds(record: Mapping[str, object]) -> list[str]:
    findings = record["findings"]
    assert isinstance(findings, list)
    return [str(f["kind"]) for f in findings if isinstance(f, dict)]


def fields(record: Mapping[str, object], kind: str) -> dict[str, object]:
    findings = record["findings"]
    assert isinstance(findings, list)
    for found in findings:
        if isinstance(found, dict) and found["kind"] == kind:
            values = found["fields"]
            assert isinstance(values, dict)
            return dict(values)
    raise AssertionError(kind)


def test_known_exploited_on_internet_facing_tier0_prod_is_critical_in_7_days() -> None:
    batch = [item("ticket:SEC-VUL-90001", [host("device:web01", zone="zone:dmz-portal")])]
    record = FLOW.run(batch).decision_for("ticket:SEC-VUL-90001")
    assert record is not None
    assert (record["verdict"], record["riskClass"]) == ("acceptable", "critical")
    assert kinds(record) == [
        "cvss",
        "known_exploited",
        "internet_exposure",
        "environment",
        "service_criticality",
        "sla",
    ]
    assert fields(record, "sla") == {"priority": "critical", "slaDays": 7}
    assert fields(record, "cvss") == {"cvss": 9.1}
    assert fields(record, "internet_exposure") == {"internetFacing": True, "hosts": 1}
    assert fields(record, "environment") == {"environment": "PROD", "hosts": 1}


def test_the_same_cve_on_dev_is_low_in_90_days() -> None:
    batch = [item("ticket:SEC-VUL-90002", [host("device:dev01", "DEV")])]
    record = FLOW.run(batch).decision_for("ticket:SEC-VUL-90002")
    assert record is not None
    assert record["riskClass"] == "low"
    assert fields(record, "sla") == {"priority": "low", "slaDays": 90}
    assert fields(record, "internet_exposure") == {"internetFacing": False, "hosts": 0}


def test_the_strictest_host_decides() -> None:
    hosts = [host("device:dev01", "DEV"), host("device:app01", "PROD", "tier2")]
    record = FLOW.run([item("ticket:SEC-VUL-90003", hosts, cvss=7.5, kev=False)]).decision_for(
        "ticket:SEC-VUL-90003"
    )
    assert record is not None
    # CVSS 7.5 is high, tier 2 lowers it by one: medium on PROD, 30 days.
    assert record["riskClass"] == "medium"
    assert fields(record, "sla") == {"priority": "medium", "slaDays": 30}
    assert fields(record, "service_criticality") == {"criticality": "tier2"}
    assert fields(record, "known_exploited") == {"knownExploited": False}


def test_the_inventory_wins_over_the_context() -> None:
    lookups = Lookups(
        hosts={
            "device:web01": {
                "hostId": "device:web01",
                "serviceId": "AA-9001",
                "serviceName": "Synthetic Portal",
                "environment": "PROD",
                "criticality": "tier0",
            }
        }
    )
    batch = [item("ticket:SEC-VUL-90004", [host("device:web01", "DEV", "tier3")])]
    record = FLOW.run(batch, lookups=lookups).decision_for("ticket:SEC-VUL-90004")
    assert record is not None
    assert record["riskClass"] == "critical"
    assert fields(record, "service_criticality") == {"criticality": "tier0"}


def test_a_host_outside_the_inventory_is_left_out_and_reviewed() -> None:
    hosts = [host("device:web01", "TEST", "tier1"), {"deviceId": "device:unknown01"}, "junk"]
    record = FLOW.run([item("ticket:SEC-VUL-90005", hosts, cvss=4.0, kev=False)]).decision_for(
        "ticket:SEC-VUL-90005"
    )
    assert record is not None
    assert (record["verdict"], record["riskClass"]) == ("review", "medium")
    assert fields(record, "host_not_in_inventory") == {"hosts": 1}
    assert fields(record, "sla") == {"priority": "medium", "slaDays": 30}


def test_without_a_cvss_the_flow_declines_and_knots_decides() -> None:
    batch = [
        item("ticket:SEC-VUL-90006", [host("device:web01")], cvss=None, number=1),
        item("ticket:SEC-VUL-90007", [host("device:web01")], cvss="9.1", number=2),
        item("ticket:SEC-VUL-90008", [host("device:web01")], cvss=True, number=3),
        item("ticket:SEC-VUL-90009", [host("device:web01")], cvss=11, number=4),
        {**item("ticket:SEC-VUL-90010", [], number=5), "context": "not an object"},
    ]
    result = FLOW.run(batch)
    assert result.assessments == []
    assert sorted(result.rejected.values()) == ["schema"] * 5


def test_without_a_usable_host_the_flow_declines() -> None:
    no_list = item("ticket:SEC-VUL-90011", [], number=1)
    context = no_list["context"]
    assert isinstance(context, dict)
    batch = [
        {**no_list, "context": {**context, "hosts": "device:web01"}},
        item("ticket:SEC-VUL-90012", [host("device:web01", "STAGING")], number=2),
    ]
    result = FLOW.run(batch)
    assert result.assessments == []
    assert len(result.rejected) == 2


def test_the_bands_and_tables_are_parameters() -> None:
    parameters = {
        "cvss_bands": [[9.0, "critical"]],
        "known_exploited_raise": 0,
        "environment_ceiling": {"PROD": "critical", "TEST": "high", "DEV": "medium"},
    }
    batch = [item("ticket:SEC-VUL-90013", [host("device:dev01", "DEV")], cvss=5.0)]
    record = FLOW.run(batch, parameters=parameters).decision_for("ticket:SEC-VUL-90013")
    assert record is not None
    # Below every band: low, and DEV keeps the SLA table's 90 days.
    assert record["riskClass"] == "low"
    assert fields(record, "cvss") == {"cvss": 5.0}
    assert fields(record, "sla") == {"priority": "low", "slaDays": 90}
