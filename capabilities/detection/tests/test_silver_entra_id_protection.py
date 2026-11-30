"""Entra ID Protection flow: synthetic riskDetection records end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-entra-id-protection.ipynb")


def detection(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "id": "rd-000000000000000000001",
        "riskEventType": "unfamiliarFeatures",
        "riskLevel": "high",
        "detectedDateTime": "2026-10-27T06:02:00Z",
        "userPrincipalName": "mbrunner@privatbank.example",
        "ipAddress": "192.0.2.77",
    }
    body.update(payload)
    return {"id": event_id, "kind": "alert", "occurredAt": "2026-10-27T06:10:00Z", "payload": body}


def test_a_detection_becomes_a_signal() -> None:
    [signal] = FLOW.run([detection("r1")]).signals
    assert signal == {
        "externalId": "rd-000000000000000000001",
        "kind": "alert",
        "severity": "high",
        "title": "Risky sign-in: unfamiliar features for mbrunner",
        "observedAt": "2026-10-27T06:02:00+00:00",
        "entityRefs": ["user:mbrunner", "ip:192.0.2.77"],
        "category": "identity-risk",
    }


def test_a_hidden_level_is_medium_and_an_unverified_user_is_left_out() -> None:
    [signal] = FLOW.run([detection("r2", riskLevel="hidden", userPrincipalName="unknown")]).signals
    assert signal["severity"] == "medium"
    assert signal["title"] == "Risky sign-in: unfamiliar features"
    assert signal["entityRefs"] == ["ip:192.0.2.77"]
