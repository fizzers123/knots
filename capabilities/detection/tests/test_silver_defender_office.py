"""Defender for Office 365 flow: synthetic management activity records end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-defender-office.ipynb")


def record(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "AlertId": "0f9d2c4e-0000-4000-8000-00000000a001",
        "Name": "Email messages containing malicious file removed after delivery",
        "Severity": "High",
        "AlertTime": "2026-10-27T07:40:12",
        "Data": {
            "recipient": "rkeller@privatbank.example",
            "sender": "billing@invoices-portal.example",
            "networkMessageId": "4F1C8A2B-0000-4000-8000-000000000042",
        },
    }
    body.update(payload)
    return {"id": event_id, "kind": "alert", "occurredAt": "2026-10-27T07:45:00Z", "payload": body}


def test_a_naive_time_is_utc() -> None:
    [signal] = FLOW.run([record("o1")]).signals
    assert signal == {
        "externalId": "0f9d2c4e-0000-4000-8000-00000000a001",
        "kind": "alert",
        "severity": "high",
        "title": "Email messages containing malicious file removed after delivery",
        "observedAt": "2026-10-27T07:40:12+00:00",
        "entityRefs": [
            "user:rkeller",
            "mail:4f1c8a2b-0000-4000-8000-000000000042",
            "domain:invoices-portal.example",
        ],
        "category": "threatmanagement",
    }


def test_an_explicit_offset_is_kept_and_missing_data_is_fine() -> None:
    [signal] = FLOW.run([record("o2", AlertTime="2026-10-27T09:40:12+02:00", Data={})]).signals
    assert signal["observedAt"] == "2026-10-27T09:40:12+02:00"
    assert signal["entityRefs"] == []


def test_a_broken_record_is_rejected() -> None:
    assert FLOW.run([record("o3", Severity="Severe")]).rejected == {"o3": "schema"}
