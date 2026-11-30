"""Microsoft Sentinel alerts flow: synthetic SecurityAlert rows end to end."""

import json
from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-sentinel.ipynb")

ENTITIES = [
    {"Type": "account", "Name": "rkeller", "UPNSuffix": "privatbank.example"},
    {"Type": "account", "Name": "svc-batch", "NTDomain": "PRIVATBANK"},
    {"Type": "account", "Name": "nobody"},
    {"Type": "account"},
    {"Type": "host", "HostName": "LAPTOP-ZH-0412"},
    {"Type": "host", "HostName": "SRV-FIN-02"},
    {"Type": "ip", "Address": "198.51.100.23"},
    {"Type": "url", "Url": "http://phish.example"},
]


def row(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "SystemAlertId": "c3f1a7d0-0000-4000-8000-000000000001",
        "AlertName": "Credential theft attempt",
        "AlertSeverity": "Medium",
        "StartTime": "2026-10-27T07:58:00Z",
        "Tactics": "CredentialAccess,Persistence",
        "Techniques": json.dumps(["T1003", "T1003.001", "nope"]),
        "Entities": json.dumps(ENTITIES),
    }
    body.update(payload)
    return {"id": event_id, "kind": "alert", "occurredAt": "2026-10-27T08:00:00Z", "payload": body}


def test_a_row_becomes_a_signal() -> None:
    [signal] = FLOW.run([row("s1")]).signals
    assert signal == {
        "externalId": "c3f1a7d0-0000-4000-8000-000000000001",
        "kind": "alert",
        "severity": "medium",
        "title": "Credential theft attempt on LAPTOP-ZH-0412",
        "observedAt": "2026-10-27T07:58:00+00:00",
        "entityRefs": [
            "user:rkeller",
            "user:svc-batch",
            "device:laptop-zh-0412",
            "device:srv-fin-02",
            "ip:198.51.100.23",
        ],
        "category": "credentialaccess",
        "techniques": ["T1003", "T1003.001"],
    }


def test_empty_embedded_json_is_nothing() -> None:
    [signal] = FLOW.run([row("s2", Entities="", Techniques=None, Tactics=None)]).signals
    assert signal["entityRefs"] == []
    assert signal["techniques"] == []
    assert signal["category"] is None
    assert signal["title"] == "Credential theft attempt"


def test_broken_embedded_json_rejects_the_item() -> None:
    result = FLOW.run([row("s3", Entities="[{"), row("s4", Techniques=json.dumps([1]))])
    assert result.rejected == {"s3": "schema", "s4": "schema"}
    assert result.signals == []
