"""CMDB service context flow: a synthetic work item and a fake inventory."""

from pathlib import Path

from knots.testing import Flow, Lookups

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "enrich-service-context.ipynb")

INVENTORY = Lookups(
    hosts={
        "device:srv-pay-01": {
            "hostId": "device:srv-pay-01",
            "serviceId": "AA-1001",
            "serviceName": "Payments Hub",
            "environment": "PROD",
            "criticality": "tier0",
        },
        "device:srv-pay-t01": {
            "hostId": "device:srv-pay-t01",
            "serviceId": "AA-1001",
            "serviceName": "Payments Hub",
            "environment": "TEST",
            "criticality": "tier0",
        },
    }
)


def work_item(*devices: object) -> dict[str, object]:
    return {
        "id": "SEC-INC-48213",
        "kind": "ticket",
        "ticketId": "SEC-INC-48213",
        "deviceIds": list(devices),
    }


def test_hosts_known_to_the_inventory_are_affected() -> None:
    item = work_item("device:srv-pay-01", "device:laptop-zh-0412", "device:srv-pay-t01", 7)
    result = FLOW.run([item], lookups=INVENTORY)
    assert [e["id"] for e in result.entities] == ["device:srv-pay-01", "device:srv-pay-t01"]
    first = result.entities[0]
    assert first["displayName"] == "SRV-PAY-01"
    assert first["attributes"] == {
        "serviceId": "AA-1001",
        "environment": "PROD",
        "criticality": "tier0",
    }
    assert first["sources"] == ["servicenow-cmdb"]


def test_the_environments_parameter_limits_the_hosts() -> None:
    item = work_item("device:srv-pay-01", "device:srv-pay-t01")
    result = FLOW.run([item], lookups=INVENTORY, parameters={"environments": ["PROD"]})
    assert [e["id"] for e in result.entities] == ["device:srv-pay-01"]


def test_a_work_item_without_hosts_emits_nothing() -> None:
    assert FLOW.run([{"id": "SEC-INC-48214", "kind": "ticket"}], lookups=INVENTORY).entities == []
