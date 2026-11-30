"""Risk check of a proposed rule change: widening, overlap, shadowing and usage over 90
days.

The reference logic of the decision flow ``simple-firewall-risk`` (the shipped flow decides
like ``assess``, ``tests/firewall/test_simple.py``), and the logic of the preview a proposer
sees before submitting (FT-010). Pure functions. The usage comes from the firewall's
traffic log; when it cannot be read the impact is unknown and the risk is raised to
``high`` (fail closed).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from vibesoar_api.firewall.rulebase import (
    IpAddress,
    Rule,
    allows_flow,
    covers,
    intersects,
    nets_cover,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.firewall import (
    FindingSeverity,
    FirewallChangeKind,
    RiskAssessment,
    RiskFinding,
    RiskFindingKind,
    RuleAction,
    UsageSummary,
)

WINDOW_DAYS = 90
MAX_AFFECTED_SOURCES = 100

BASE_RISK: dict[FirewallChangeKind, RiskClass] = {
    FirewallChangeKind.NARROW: RiskClass.LOW,
    FirewallChangeKind.DISABLE: RiskClass.MEDIUM,
    FirewallChangeKind.MODIFY: RiskClass.HIGH,
}
"""Narrowing only removes access; disabling removes all of it; a modification may add
access (the flow's ``other_kind_risk``)."""

SEVERITY_RISK: dict[FindingSeverity, RiskClass] = {
    FindingSeverity.INFO: RiskClass.LOW,
    FindingSeverity.WARNING: RiskClass.MEDIUM,
    FindingSeverity.HIGH: RiskClass.HIGH,
}
_ORDER = (RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL)


@dataclass(frozen=True)
class Flow:
    at: datetime
    source: IpAddress
    destination: IpAddress
    port: int
    policy_id: int


def _label(rule: Rule) -> str:
    return f"rule #{rule.policy_id}"


def usage(
    current: Rule,
    proposed: Rule,
    flows: Sequence[Flow] | None,
    now: datetime,
    last_hit_at: datetime | None,
) -> UsageSummary:
    """Hits of ``current`` in the window and the flows ``proposed`` would no longer allow."""
    if flows is None:
        return UsageSummary(
            window_days=WINDOW_DAYS,
            complete=False,
            hits=None,
            last_hit_at=last_hit_at,
            affected_flows=None,
        )
    start = now - timedelta(days=WINDOW_DAYS)
    seen = [f for f in flows if f.policy_id == current.policy_id and start <= f.at <= now]
    lost = [f for f in seen if not allows_flow(proposed, f.source, f.destination, f.port)]
    sources = sorted({str(f.source) for f in lost})
    return UsageSummary(
        window_days=WINDOW_DAYS,
        complete=True,
        hits=len(seen),
        last_hit_at=max((f.at for f in seen), default=last_hit_at),
        affected_flows=len(lost),
        affected_sources=sources[:MAX_AFFECTED_SOURCES],
    )


WIDENED_TEXT: dict[str, str] = {
    "enabled": "it switches the rule on",
    "sourceZone": "more source zones",
    "destinationZone": "more destination zones",
    "sources": "more sources",
    "destinations": "more destinations",
    "services": "more services",
    "action": "it accepts traffic the rule denies",
}


def _zone_covers(outer: str | None, inner: str | None) -> bool:
    return outer is None or outer == inner


def _ports_cover(outer: frozenset[int] | None, inner: frozenset[int] | None) -> bool:
    if outer is None:
        return True
    return inner is not None and inner <= outer


def widened(current: Rule, proposed: Rule) -> list[str]:
    """What ``proposed`` would allow that ``current`` does not allow today, as the flow's
    dimensions (``sources``, ``services``, ...)."""
    if proposed.matches_nothing:
        return []
    found: list[str] = []
    if not current.enabled:
        found.append("enabled")
    if not _zone_covers(current.source_zone, proposed.source_zone):
        found.append("sourceZone")
    if not _zone_covers(current.destination_zone, proposed.destination_zone):
        found.append("destinationZone")
    if not nets_cover(current.sources, proposed.sources):
        found.append("sources")
    if not nets_cover(current.destinations, proposed.destinations):
        found.append("destinations")
    if not _ports_cover(current.ports, proposed.ports):
        found.append("services")
    if current.action is RuleAction.DENY and proposed.action is RuleAction.ACCEPT:
        found.append("action")
    return found


def widening_findings(current: Rule, proposed: Rule) -> list[RiskFinding]:
    return [
        RiskFinding(
            kind=RiskFindingKind.WIDENS,
            severity=FindingSeverity.HIGH,
            message=f"The change widens the rule: {WIDENED_TEXT[dimension]}.",
        )
        for dimension in widened(current, proposed)
    ]


def rule_findings(proposed: Rule, others: Sequence[Rule]) -> list[RiskFinding]:
    """Shadowing and overlap of ``proposed`` against every other enabled rule."""
    findings: list[RiskFinding] = []
    if proposed.matches_nothing:
        return findings
    for other in sorted(others, key=lambda r: (r.policy_id, r.rule_id)):
        if other.rule_id == proposed.rule_id or other.matches_nothing:
            continue
        earlier = other.policy_id < proposed.policy_id
        if earlier and covers(other, proposed):
            verb = "has no effect" if other.action is proposed.action else "never decides"
            findings.append(
                RiskFinding(
                    kind=RiskFindingKind.SHADOWED_BY,
                    severity=FindingSeverity.WARNING,
                    rule_id=other.rule_id,
                    message=f"{_label(other)} matches all of this traffic first: the rule {verb}.",
                )
            )
        elif not earlier and covers(proposed, other):
            findings.append(
                RiskFinding(
                    kind=RiskFindingKind.SHADOWS,
                    severity=FindingSeverity.WARNING,
                    rule_id=other.rule_id,
                    message=f"The rule matches all traffic of {_label(other)}, which never "
                    "matches again.",
                )
            )
        elif intersects(proposed, other):
            conflict = other.action is not proposed.action
            findings.append(
                RiskFinding(
                    kind=RiskFindingKind.CONFLICT if conflict else RiskFindingKind.OVERLAP,
                    severity=FindingSeverity.HIGH if conflict else FindingSeverity.INFO,
                    rule_id=other.rule_id,
                    message=(
                        f"{_label(other)} overlaps and decides {other.action.value}."
                        if conflict
                        else f"{_label(other)} matches part of the same traffic."
                    ),
                )
            )
    return findings


def usage_findings(summary: UsageSummary) -> list[RiskFinding]:
    if not summary.complete:
        return [
            RiskFinding(
                kind=RiskFindingKind.USAGE_UNKNOWN,
                severity=FindingSeverity.HIGH,
                message="The traffic log could not be read; the impact of the change is unknown.",
            )
        ]
    findings: list[RiskFinding] = []
    if summary.hits == 0:
        findings.append(
            RiskFinding(
                kind=RiskFindingKind.UNUSED,
                severity=FindingSeverity.INFO,
                message=f"No hits in {summary.window_days} days; consider removing the rule.",
            )
        )
    if summary.affected_flows:
        findings.append(
            RiskFinding(
                kind=RiskFindingKind.BLOCKS_TRAFFIC,
                severity=FindingSeverity.WARNING,
                message=f"{summary.affected_flows} flow(s) from {len(summary.affected_sources)} "
                f"source(s) in the last {summary.window_days} days would be denied.",
            )
        )
    return findings


def risk_class(kind: FirewallChangeKind, findings: Sequence[RiskFinding]) -> RiskClass:
    levels = [BASE_RISK[kind], *(SEVERITY_RISK[f.severity] for f in findings)]
    return max(levels, key=_ORDER.index)


def assess(
    kind: FirewallChangeKind,
    current: Rule,
    proposed: Rule,
    others: Sequence[Rule],
    flows: Sequence[Flow] | None,
    now: datetime,
    last_hit_at: datetime | None = None,
) -> RiskAssessment:
    summary = usage(current, proposed, flows, now, last_hit_at)
    findings = [
        *widening_findings(current, proposed),
        *rule_findings(proposed, others),
        *usage_findings(summary),
    ]
    return RiskAssessment(
        risk_class=risk_class(kind, findings), checked_at=now, findings=findings, usage=summary
    )
