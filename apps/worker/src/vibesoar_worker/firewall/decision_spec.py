"""Decision specs of KNOTS Simple Firewall Rule Management (SM-011, ADR 0016).

- ``firewall_change_risk`` (fail closed): the catalog of the change risk check. The point
  has no Python default: without a promoted flow, or when its run fails, the assessment
  is ``unknown`` with risk ``high`` (S4). The reference logic of the shipped flow is
  ``vibesoar_api.firewall.risk`` (today's check); the API's tests prove the flow and it
  agree.
- ``firewall_recertification`` (KNOTS default): today's selection decides without a flow:
  an orphaned rule (no request ticket) or a rule whose yearly review is due is selected,
  every other rule is not.

Imported by ``vibesoar_worker.flows.decisions`` in every process (the scenario child
too), so this module imports only the contracts and the decision registry.
"""

from datetime import datetime
from typing import Final

from pydantic import JsonValue

from vibesoar_contracts.decisions import AssessmentRecord, DecisionInput, Finding, Verdict
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows.decisions import DecisionSpec, register
from vibesoar_worker.flows.lookups import StaticInventory
from vibesoar_worker.flows.records import JsonObject

CHANGE_PREFIX: Final = "firewall.change"
RECERT_PREFIX: Final = "firewall.recert"

CHANGE_FINDINGS: Final = frozenset(
    {
        "overlap",
        "conflict",
        "shadowed_by",
        "shadows",
        "unused",
        "blocks_traffic",
        "usage_unknown",
        "rulebase_unknown",
        "widens",
        "input_incomplete",
    }
)
"""What the change risk flow may find (``firewall.change.<kind>`` messages)."""
RECERT_FINDINGS: Final = frozenset(
    {"orphaned", "unused", "any_any", "owner_left", "review_due", "input_incomplete"}
)
"""Why a rule is selected for recertification (``firewall.recert.<kind>`` messages)."""


def _keys(prefix: str, kinds: frozenset[str]) -> frozenset[str]:
    return frozenset(f"{prefix}.{kind}" for kind in kinds)


_FIREWALL: Final = "device:synthetic-fw-01"
_RULE: Final = "firewall_rule:synthetic-fw-01-10"
_WIDE: Final[dict[str, JsonValue]] = {"name": "Synthetic-Clients", "network": "192.0.2.0/24"}
_NARROW: Final[dict[str, JsonValue]] = {"name": "Synthetic-Finance", "network": "192.0.2.128/28"}
_SERVER: Final[dict[str, JsonValue]] = {"name": "Synthetic-Server", "network": "198.51.100.20/32"}


def _policy(sources: dict[str, JsonValue]) -> JsonObject:
    return {
        "policyId": 10,
        "name": "Synthetic-Clients-to-Server",
        "sourceZoneId": "zone:synthetic-clients",
        "destinationZoneId": "zone:synthetic-servers",
        "sourceAddresses": [sources],
        "destinationAddresses": [_SERVER],
        "services": ["SMB"],
        "ports": [445],
        "action": "accept",
        "enabled": True,
    }


_USAGE: Final[JsonObject] = {
    "windowDays": 90,
    "complete": True,
    "hits": 4,
    "affectedFlows": 0,
    "affectedSources": 0,
}
CHANGE_SYNTHETIC: Final[tuple[tuple[str, JsonObject], ...]] = (
    (
        "ticket:synthetic-fw-chg-1",
        {
            "ruleId": _RULE,
            "firewallId": _FIREWALL,
            "kind": "narrow",
            "current": _policy(_WIDE),
            "proposed": _policy(_NARROW),
            "usage": _USAGE,
        },
    ),
    (
        "ticket:synthetic-fw-chg-2",
        {
            "ruleId": _RULE,
            "firewallId": _FIREWALL,
            "kind": "narrow",
            "current": _policy(_WIDE),
            "proposed": _policy(_NARROW),
            "usage": {**_USAGE, "complete": False, "hits": None, "affectedFlows": None},
        },
    ),
)
"""Synthetic data of the TEST pipeline, never a PROD subject."""
CHANGE_LOOKUPS: Final = StaticInventory(
    rulebase={_FIREWALL: [{"id": _RULE, "displayName": "Synthetic rule", "policy": _policy(_WIDE)}]}
)
_AT = "2026-10-27T09:00:00+00:00"
RECERT_SYNTHETIC: Final[tuple[tuple[str, JsonObject], ...]] = (
    (
        "firewall_rule:synthetic-fw-01-10",
        {
            "ruleId": _RULE,
            "policy": _policy(_WIDE),
            "orphaned": True,
            "businessOwnerId": None,
            "ownerActive": None,
            "hits90d": 4,
            "lastHitAt": _AT,
            "nextReviewAt": "2027-10-27T09:00:00+00:00",
            "assessedAt": _AT,
        },
    ),
    (
        "firewall_rule:synthetic-fw-01-11",
        {
            "ruleId": "firewall_rule:synthetic-fw-01-11",
            "policy": _policy(_NARROW),
            "orphaned": False,
            "businessOwnerId": "synthetic-owner",
            "ownerActive": True,
            "hits90d": 4,
            "lastHitAt": _AT,
            "nextReviewAt": "2027-10-27T09:00:00+00:00",
            "assessedAt": _AT,
        },
    ),
)


def _moment(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _finding(kind: str, severity: RiskClass, **fields: str) -> Finding:
    return Finding(
        kind=kind, severity=severity, message_key=f"{RECERT_PREFIX}.{kind}", fields=dict(fields)
    )


def recertification_default(item: DecisionInput) -> AssessmentRecord:
    """Today's selection: an orphaned rule or one whose review is due (at the request)
    is selected, any other is not. Same keys as the shipped flow's findings."""
    findings: list[Finding] = []
    if item.context.get("orphaned") is True:
        findings.append(_finding("orphaned", RiskClass.MEDIUM))
    due = _moment(item.context.get("nextReviewAt"))
    if due is not None and due <= item.requested_at:
        findings.append(_finding("review_due", RiskClass.LOW, nextReviewAt=due.date().isoformat()))
    risk = RiskClass.MEDIUM if any(f.kind == "orphaned" for f in findings) else RiskClass.LOW
    return AssessmentRecord(
        subject=item.subject,
        verdict=Verdict.SELECTED if findings else Verdict.NOT_SELECTED,
        risk_class=risk,
        findings=findings,
    )


register(
    DecisionSpec(
        point=DecisionPoint.FIREWALL_CHANGE_RISK,
        finding_kinds=CHANGE_FINDINGS,
        message_keys=_keys(CHANGE_PREFIX, CHANGE_FINDINGS),
        synthetic_inputs=CHANGE_SYNTHETIC,
        synthetic_lookups=CHANGE_LOOKUPS,
    )
)
register(
    DecisionSpec(
        point=DecisionPoint.FIREWALL_RECERTIFICATION,
        default=recertification_default,
        finding_kinds=RECERT_FINDINGS,
        message_keys=_keys(RECERT_PREFIX, RECERT_FINDINGS),
        synthetic_inputs=RECERT_SYNTHETIC,
    )
)
