"""Reported phishing mails flow: synthetic reports end to end."""

from pathlib import Path

from knots.testing import Flow

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "silver-report-phishing.ipynb")

DIGEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def report(event_id: str, **payload: object) -> dict[str, object]:
    body: dict[str, object] = {
        "messageId": "<20261027.4711@invoices-portal.example>",
        "reportedBy": "RKeller@privatbank.example",
        "reportedAt": "2026-10-27T08:31:00Z",
        "original": {
            "from": "billing@invoices-portal.example",
            "subject": "Invoice‮ overdue",
            "attachments": [{"name": "invoice.zip", "sha256": DIGEST}, {"name": "logo.png"}],
        },
        "verdictHint": "phish",
    }
    body.update(payload)
    return {
        "id": event_id,
        "kind": "reported_mail",
        "occurredAt": "2026-10-27T08:31:05Z",
        "payload": body,
    }


def test_a_report_becomes_a_signal_with_a_plain_title() -> None:
    [signal] = FLOW.run([report("m1")]).signals
    assert signal["kind"] == "reported_mail"
    assert signal["severity"] == "medium"
    assert signal["title"] == "Reported mail: Invoice overdue"
    assert str(signal["externalId"]).startswith("rpt-")
    assert signal["entityRefs"] == [
        "user:rkeller",
        "mail:20261027.4711@invoices-portal.example",
        "domain:invoices-portal.example",
        f"file:{DIGEST}",
    ]


def test_two_reporters_are_two_signals() -> None:
    other = report("m2", reportedBy="mbrunner@privatbank.example")
    first, second = FLOW.run([report("m1"), other]).signals
    assert first["externalId"] != second["externalId"]


def test_a_clean_verdict_is_only_a_hint() -> None:
    original = {"from": "news@bank-partner.example", "attachments": []}
    [signal] = FLOW.run([report("m3", verdictHint="clean", original=original)]).signals
    assert signal["title"] == "Reported mail (looks clean): (no subject)"
    assert signal["severity"] == "informational"
