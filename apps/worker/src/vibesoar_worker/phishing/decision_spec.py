"""The catalog of KNOTS Simple Phishing Triage (decision point ``phishing_triage``).

What a phishing triage flow may say: its finding kinds and their message keys
(``phishing.finding.<kind>``, each with a text in the web catalog), and the synthetic
inputs and lookups of the TEST pipeline. The point is fail closed (``FallbackMode.
FAIL_CLOSED``): without a promoted flow, or when its run fails, the verdict is
``unknown`` and the analyst triages, so there is no Python default to register.

Kept light: the scenario child imports this module (``decisions.discover_specs``).
"""

from typing import Final

from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows.decisions import DecisionSpec, register
from vibesoar_worker.flows.lookups import StaticInventory
from vibesoar_worker.flows.records import JsonObject

FINDING_KINDS: Final = frozenset(
    {
        "auth_failed",
        "auth_passed",
        "auth_results_missing",
        "sender_reputation",
        "sender_unknown",
        "url_reputation",
        "risky_attachment",
        "sandbox_verdict",
        "campaign_match",
        "no_indicator",
    }
)
MESSAGE_KEYS: Final = frozenset(f"phishing.finding.{kind}" for kind in FINDING_KINDS)

_PASSED: Final[JsonObject] = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
_FAILED: Final[JsonObject] = {"spf": "fail", "dkim": "none", "dmarc": "fail"}

SYNTHETIC_INPUTS: Final[tuple[tuple[str, JsonObject], ...]] = (
    (
        "mail:synthetic-invoice.0001@phish.example",
        {
            "authResults": _FAILED,
            "sender": "domain:phish.example",
            "senderReputation": {"labels": ["phishing"], "confidence": 80},
            "attachments": [{"extension": "zip", "sandboxVerdict": "malicious"}],
            "campaign": {"otherReports": 1, "otherReporters": 1},
        },
    ),
    (
        "mail:synthetic-news.0001@news.example",
        {"authResults": _PASSED, "sender": "domain:news.example", "urls": []},
    ),
    ("mail:synthetic-bare.0001@unknown.example", {"sender": "domain:unknown.example"}),
)
"""A phish, a newsletter and a report without authentication results (unknown)."""

SYNTHETIC_LOOKUPS: Final = StaticInventory(
    entities={
        "domain:news.example": {
            "id": "domain:news.example",
            "kind": "domain",
            "displayName": "news.example",
        }
    }
)

SPEC: Final = DecisionSpec(
    point=DecisionPoint.PHISHING_TRIAGE,
    finding_kinds=FINDING_KINDS,
    message_keys=MESSAGE_KEYS,
    synthetic_inputs=SYNTHETIC_INPUTS,
    synthetic_lookups=SYNTHETIC_LOOKUPS,
)

register(SPEC)
