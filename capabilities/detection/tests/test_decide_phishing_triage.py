"""KNOTS Simple Phishing Triage: synthetic reported mails only (``.example`` domains)."""

from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, Lookups, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-phishing-triage.ipynb")
POINT = "phishing_triage"
FAILED = {"spf": "fail", "dkim": "none", "dmarc": "fail"}
PASSED = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
KNOWN = Lookups(
    entities={
        "domain:newsletter.example": {
            "id": "domain:newsletter.example",
            "kind": "domain",
            "displayName": "newsletter.example",
        }
    }
)


def verdict_of(
    context: object, *, lookups: Lookups | None = None, **parameters: object
) -> JsonObject:
    item = {**decision_item("signal:test-report", point=POINT), "context": context}
    found = FLOW.run([item], lookups=lookups, parameters=parameters or None)
    verdict = found.decision_for("signal:test-report")
    assert verdict is not None
    return verdict


def kinds(verdict: JsonObject) -> list[str]:
    findings = verdict["findings"]
    assert isinstance(findings, list)
    return [str(f["kind"]) for f in findings if isinstance(f, dict)]


def test_the_rechnung_zip_campaign_is_malicious() -> None:
    verdict = verdict_of(
        {
            "authResults": FAILED,
            "sender": "domain:invoices-portal.example",
            "senderReputation": {"labels": ["phishing"], "confidence": 75},
            "attachments": [
                {"file": "file:" + "9e" * 32, "extension": "zip", "sandboxVerdict": "malicious"}
            ],
            "campaign": {"otherReports": 2, "otherReporters": 2},
        }
    )
    assert verdict["verdict"] == "malicious"
    assert kinds(verdict) == [
        "auth_failed",
        "sender_reputation",
        "risky_attachment",
        "sandbox_verdict",
        "campaign_match",
    ]
    findings = verdict["findings"]
    assert isinstance(findings, list)
    assert findings[-1] == {
        "kind": "campaign_match",
        "severity": "medium",
        "messageKey": "phishing.finding.campaign_match",
        "fields": {"reports": 3, "reporters": 3},
    }


def test_a_newsletter_from_a_known_sender_is_clean() -> None:
    verdict = verdict_of(
        {"authResults": PASSED, "sender": "domain:newsletter.example", "urls": []},
        lookups=KNOWN,
    )
    assert verdict["verdict"] == "clean"
    assert kinds(verdict) == ["auth_passed", "no_indicator"]


def test_missing_authentication_results_are_unknown_whatever_else_is_seen() -> None:
    verdict = verdict_of(
        {
            "authResults": {"spf": "pass", "dkim": "pass"},
            "sender": "domain:invoices-portal.example",
            "senderReputation": {"labels": ["phishing"], "confidence": 90},
        }
    )
    assert verdict["verdict"] == "unknown"
    assert kinds(verdict) == ["auth_results_missing", "sender_reputation"]


def test_a_broken_context_is_unknown() -> None:
    verdict = verdict_of("not an object")
    assert verdict["verdict"] == "unknown"
    assert kinds(verdict) == ["auth_results_missing", "sender_unknown"]


def test_bad_links_and_a_suspicious_sandbox_verdict_are_suspicious() -> None:
    context = {
        "authResults": PASSED,
        "sender": "domain:newsletter.example",
        "urls": [{"domain": "domain:secure-login.example", "labels": ["credential-phishing"]}],
        "attachments": [{"extension": "pdf", "sandboxVerdict": "suspicious"}, "odd"],
    }
    verdict = verdict_of(context, lookups=KNOWN)
    assert verdict["verdict"] == "suspicious"
    assert kinds(verdict) == ["auth_passed", "url_reputation", "sandbox_verdict"]
    assert verdict_of(context, lookups=KNOWN, malicious_from=50)["verdict"] == "malicious"


def test_dmarc_failing_alone_is_never_clean() -> None:
    verdict = verdict_of(
        {"authResults": {**PASSED, "dmarc": "fail"}, "sender": "domain:newsletter.example"},
        lookups=KNOWN,
    )
    assert verdict["verdict"] == "suspicious"
    assert kinds(verdict) == ["auth_failed"]


def test_weak_reputation_and_a_single_report_add_nothing() -> None:
    verdict = verdict_of(
        {
            "authResults": PASSED,
            "sender": "domain:newsletter.example",
            "senderReputation": {"labels": ["phishing", 7], "confidence": 20},
            "campaign": {"otherReports": 0, "otherReporters": True},
        },
        lookups=KNOWN,
    )
    assert verdict["verdict"] == "clean"


def test_an_unknown_sender_is_a_weak_finding_and_thresholds_are_parameters() -> None:
    context = {"authResults": PASSED, "sender": "domain:first-contact.example"}
    assert kinds(verdict_of(context)) == ["auth_passed", "sender_unknown"]
    assert verdict_of(context)["verdict"] == "clean"
    assert verdict_of(context, suspicious_from=5)["verdict"] == "suspicious"
