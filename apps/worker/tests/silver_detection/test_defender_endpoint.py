"""NB-031: ``silver-defender-endpoint`` on the demo world equals today's reads and parsers.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.endpoint_alerts``: what the detection poll's parser makes of each alert
  (``detection.normalize.normalize``, the default provider ``defender-endpoint``), its
  rejects rejected; Silver is never stricter than that parser (NB-036): every alert it
  accepts, the widest ones included, is a Silver record;
- ``silver.endpoint_devices``: the machines both device readers accept (the device query
  kind's ``Machine`` and UEBA's ``DefenderMachine``), the others rejected.

Malformed items are added to the world's pages (synthetic, fictional), so both sides read
the same bytes.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from knots.testing import Flow, sealed_item
from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.kinds.endpoint import Machine
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_contracts.silver import DeviceRecord, EndpointAlertRecord
from vibesoar_worker.detection.models import Alert
from vibesoar_worker.detection.normalize import AlertRejectedError, normalize
from vibesoar_worker.ueba.payloads import DefenderMachine

from .support import (
    NOW,
    Extra,
    Silver,
    Today,
    assert_generic,
    assert_storable,
    notebook,
    read_today,
    run_silver,
)

SOURCE: Final = "defender-endpoint"
Json = dict[str, JsonValue]


def _event(event_id: str, kind: str, payload: Json, refs: list[JsonValue]) -> Json:
    return {
        **payload,
        "@knots.event": {
            "id": event_id,
            "kind": kind,
            "occurredAt": "2026-10-28T08:50:00Z",
            "entityIds": refs,
        },
    }


def _machine(name: str, attributes: Json) -> Json:
    return {
        **attributes,
        "@knots.entity": {
            "entityId": f"device:{name.lower()}",
            "kind": "device",
            "displayName": name,
        },
    }


ALERTS: Final = Extra(
    "/alerts",
    "value",
    after=(
        _event(
            "da-nb031-severity",
            "alert",
            {"id": "da-nb031-severity", "title": "Broken alert", "severity": "Severe"},
            ["device:laptop-zh-0412"],
        ),
        _event("da-nb031-title", "alert", {"id": "da-nb031-title", "severity": "low"}, []),
        _event(
            "da-nb031-medium",
            "alert",
            {
                "id": "da-nb031-medium",
                "title": "  Suspicious PowerShell  ",
                "severity": "MEDIUM",
                "category": "Execution",
                "computerDnsName": "laptop-zh-0388.corp.privatbank.example",
                "mitreTechniques": ["t1059.001", "bogus"],
            },
            ["device:LAPTOP-ZH-0388", "user:msteiner", "user:msteiner"],
        ),
        _event(
            "mde-nb031-evt",
            "device_event",
            {"actionType": "ProcessCreated"},
            ["device:LAPTOP-ZH-0388"],
        ),
    ),
)
MACHINES: Final = Extra(
    "/machines",
    "value",
    after=(
        _machine("NB031-NO-DNS", {"id": "nb031-no-dns-0001"}),
        _machine(
            "NB031-NO-ACCOUNT",
            {
                "id": "nb031-no-account-0001",
                "computerDnsName": "nb031-no-account.corp.privatbank.example",
                "loggedOnUsers": [{"domainName": "PRIVATBANK"}],
            },
        ),
    ),
)


def alert_record(alert: Alert) -> EndpointAlertRecord:
    """The Silver record of what the detection poll keeps: ``Alert``'s product fields."""
    return EndpointAlertRecord(
        source_id=SOURCE,
        external_id=alert.external_id,
        title=alert.title,
        severity=SignalSeverity(alert.severity.value),
        occurred_at=alert.occurred_at,
        entity_ids=alert.entity_ids,
        category=alert.category,
        techniques=alert.techniques,
    )


def expected_alerts(today: Today) -> tuple[list[EndpointAlertRecord], set[str]]:
    """What the detection poll keeps of each alert, and the ids of the alerts it rejects."""
    alerts: list[EndpointAlertRecord] = []
    rejected: set[str] = set()
    for event in today.events:
        try:
            alert: Alert | None = normalize(event, SOURCE)
        except AlertRejectedError:
            rejected.add(event.id)
            continue
        if alert is not None:
            alerts.append(alert_record(alert))
    return alerts, rejected


def expected_devices(today: Today) -> tuple[list[DeviceRecord], set[str]]:
    """The machines both device readers accept, and the entity ids of the others."""
    devices: list[DeviceRecord] = []
    rejected: set[str] = set()
    for item in today.inventory:
        if item.kind.value != "device":
            continue
        try:
            ueba = DefenderMachine.model_validate(item.attributes)
            machine = Machine.model_validate(item.attributes)
        except ValidationError:
            rejected.add(item.entity_id)
            continue
        devices.append(
            DeviceRecord(
                source_id=SOURCE,
                device_id=item.entity_id,
                machine_id=ueba.id,
                display_name=item.display_name,
                os_platform=machine.os_platform,
                health_status=_text(item.attributes.get("healthStatus")),
                risk_score=machine.risk_score,
                isolated=None
                if machine.isolation_state is None
                else machine.isolation_state == "Isolated",
                last_ip_id=f"ip:{machine.last_ip_address}" if machine.last_ip_address else None,
                logged_on_user_ids=list(
                    dict.fromkeys(f"user:{u.account_name.lower()}" for u in ueba.logged_on_users)
                ),
            )
        )
    return devices, rejected


def _text(value: JsonValue) -> str | None:
    return value if isinstance(value, str) else None


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    today = await read_today(SOURCE, tmp_path, [ALERTS, MACHINES])
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 10
    assert len(today.inventory) == 5
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_alerts_are_what_the_detection_poll_keeps(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    signals, rejected = expected_alerts(today)
    found = [EndpointAlertRecord.model_validate(r) for r in silver.records("endpoint_alerts")]
    assert found == signals
    assert {s.external_id for s in signals} == {
        "da638662145103912345_1827364591",
        "da-nb031-medium",
    }
    assert rejected == {"da-nb031-severity", "da-nb031-title"}
    rejects = {item for item, reason in silver.result.rejected.items() if reason == "schema"}
    assert rejects >= {silver.by_event[e] for e in rejected}
    assert silver.items_of("endpoint_alerts") == [silver.by_event[s.external_id] for s in signals]


async def test_devices_are_what_both_device_readers_accept(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    devices, rejected = expected_devices(today)
    assert [DeviceRecord.model_validate(r) for r in silver.records("endpoint_devices")] == devices
    assert [d.device_id for d in devices] == [
        "device:laptop-zh-0412",
        "device:laptop-zh-0388",
        "device:fs-zh01",
    ]
    assert rejected == {"device:nb031-no-dns", "device:nb031-no-account"}
    rejected_items = {i for e in rejected for i in silver.by_entity[e]}
    signal_rejects = {silver.by_event[e] for e in expected_alerts(today)[1]}
    assert set(silver.result.rejected) == rejected_items | signal_rejects
    assert silver.result.ignored == []


def _widest(event_id: str, **payload: JsonValue) -> ConnectorEvent:
    body: Json = {"id": event_id, "title": "T" * 500, "severity": "Critical", **payload}
    refs = [f"ip:192.0.2.{n}" for n in range(1, 101)]
    return ConnectorEvent(
        id=event_id,
        kind="alert",
        occurred_at=datetime(2026, 10, 28, 8, 50, tzinfo=UTC),
        entity_ids=refs,
        payload=body,
    )


WIDEST: Final = (
    _widest(
        "da-\u00fcml\u00e4ut-\u0001\u00e9", mitreTechniques=[f"T{1000 + n}" for n in range(50)]
    ),
    _widest("d" * 200, computerDnsName="h" * 255, category="Credential Access"),
)


def test_silver_is_never_stricter_than_the_detection_poll() -> None:
    """The widest alerts the detection poll accepts (an id outside ASCII, 50 techniques,
    100 entities, the longest title and host) are Silver records, through the contract and
    through the notebook."""
    flow = Flow.load(notebook(SOURCE, f"silver-{SOURCE}"))
    for event in WIDEST:
        alert = normalize(event, SOURCE)
        assert alert is not None
        expected = alert_record(alert)
        record = {
            "id": event.id,
            "kind": event.kind,
            "occurredAt": event.occurred_at.isoformat(),
            "entityIds": list(event.entity_ids),
            "payload": event.payload,
        }
        item = sealed_item({"n": event.id}, request="alerts", record=record, source=SOURCE)
        result = flow.run(
            inputs={f"bronze.{SOURCE}": [item]}, parameters={"observed_at": NOW.isoformat()}
        )
        assert result.rejected == {}
        [found] = result.records("silver.endpoint_alerts")
        assert EndpointAlertRecord.model_validate(found) == expected
