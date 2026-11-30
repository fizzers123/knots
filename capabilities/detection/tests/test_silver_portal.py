"""Staff portal flow: synthetic security reports end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-portal.ipynb")


def report(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "reportId": "4b3c2d1e-0000-4000-8000-000000000007",
        "submittedAt": "2026-10-27T10:05:00Z",
        "submittedBy": "pfrei",
        "category": "lost_device",
        "deviceName": "LAPTOP-ZH-0233",
    }
    body.update(payload)
    return {
        "id": event_id,
        "kind": "portal_report",
        "occurredAt": "2026-10-27T10:05:01Z",
        "payload": body,
    }


def test_a_report_becomes_a_signal() -> None:
    [signal] = FLOW.run([report("p1")]).signals
    assert signal == {
        "externalId": "4b3c2d1e-0000-4000-8000-000000000007",
        "kind": "portal_report",
        "severity": "medium",
        "title": "Security report: lost or stolen device",
        "observedAt": "2026-10-27T10:05:00+00:00",
        "entityRefs": ["user:pfrei", "device:laptop-zh-0233"],
        "category": "portal-lost-device",
    }


def test_free_text_never_reaches_the_signal() -> None:
    item = report("p2", category="other", deviceName=None, description="my IBAN is ...")
    [signal] = FLOW.run([item]).signals
    assert "IBAN" not in str(signal)
    assert signal["entityRefs"] == ["user:pfrei"]


def test_an_unknown_category_is_rejected() -> None:
    assert FLOW.run([report("p3", category="gossip")]).rejected == {"p3": "schema"}
