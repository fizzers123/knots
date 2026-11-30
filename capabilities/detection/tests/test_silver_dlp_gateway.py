"""DLP gateway flow: synthetic incident export rows end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-dlp-gateway.ipynb")


def incident(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "incident_id": "DLP-2026-000001",
        "detected_at": "2026-10-27 08:12:33 +0100",
        "policy_name": "Client list leaving the bank",
        "action": "blocked",
        "severity": 4,
        "classification_tag": "client_data",
        "user": {"login": "PRIVATBANK\\afischer"},
        "device": "LAPTOP-ZH-0099",
    }
    body.update(payload)
    return {"id": event_id, "kind": "alert", "occurredAt": "2026-10-27T07:13:00Z", "payload": body}


def test_client_data_makes_the_signal_cid() -> None:
    [signal] = FLOW.run([incident("d1")]).signals
    assert signal == {
        "externalId": "DLP-2026-000001",
        "kind": "alert",
        "severity": "critical",
        "title": "DLP blocked: Client list leaving the bank",
        "observedAt": "2026-10-27T08:12:33+01:00",
        "entityRefs": ["user:afischer", "device:laptop-zh-0099"],
        "classification": "cid",
        "category": "data-loss",
    }


def test_other_data_is_confidential_and_the_user_is_optional() -> None:
    item = incident("d2", classification_tag="internal", user=None, device=None, severity=1)
    [signal] = FLOW.run([item]).signals
    assert signal["classification"] == "confidential"
    assert signal["entityRefs"] == []
    assert signal["severity"] == "low"


def test_a_time_without_offset_is_rejected() -> None:
    result = FLOW.run([incident("d3", detected_at="2026-10-27 08:12:33 CET")])
    assert result.rejected == {"d3": "bad_time"}
