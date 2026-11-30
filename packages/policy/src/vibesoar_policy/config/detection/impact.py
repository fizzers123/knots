"""What a ``detection`` version changes, as the structural diff of the impact report.

The diff compares the compiled guardrails and standing rules, never the text. A line is
``wider`` when the version **lets more be hidden** (ADR 0025 S1): a longer expiry, more
renewals or an earlier renewal window, a wider width or more entities or days for a role,
a role that may newly create, another peer role, a SOC lead step that applies less often,
higher limits, a later volume review, a shorter lookback, a new standing rule or a
criterion of one that covers more. The promotion gate then needs the owner approval (Q1:
the team ``soc-leads``). The opposite is ``narrower``; a change that does both (another
outcome, a reordered table) is ``both``, which counts as wider.

A standing rule's reason is shown as a short hash, never as text; nobody gains or loses a
permission, so the people list of the report is always empty.

Not in this diff yet (ADR 0025 S1, step 2b): the 30-day replay of the standing rules over
the stored signals, and the active suppressions a candidate would put outside its
guardrails. Both need the database and come with the suppressions' API.
"""

import hashlib
from collections.abc import Sequence
from enum import StrEnum

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.cti import TLP_RANK
from vibesoar_contracts.enums import Role
from vibesoar_contracts.suppressions import WIDTH_ORDER, SuppressionOutcome, SuppressionWidth
from vibesoar_policy.config.detection.compiled import (
    CompiledDetection,
    RoleWidth,
    StandingRule,
    SuppressionGuardrails,
)

W = ImpactDirection.WIDER
N = ImpactDirection.NARROWER
B = ImpactDirection.BOTH
G = "guardrails.suppressions"


def _hash(text: str) -> str:
    return "h:" + hashlib.sha256(text.encode()).hexdigest()[:8]


def _text(values: Sequence[object]) -> str:
    return ",".join(v.value if isinstance(v, StrEnum) else str(v) for v in values)[:200]


def _guardrail(
    path: str, before: str | None, after: str | None, d: ImpactDirection
) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=ImpactArea.SUPPRESSION_GUARDRAIL,
        path=f"{G}.{path}",
        before=before,
        after=after,
        direction=d,
    )


def _set_direction(before: set[object], after: set[object]) -> ImpactDirection:
    if after >= before:
        return W
    if after <= before:
        return N
    return B


def _fewer_widens(before: set[object], after: set[object]) -> ImpactDirection:
    """A shrinking set widens: fewer tiers needing the SOC lead let more through with one
    person."""
    return _set_direction(after, before)


def _number(
    lines: list[ImpactDiffLine], path: str, before: int | None, after: int | None, *, more: bool
) -> None:
    """``more``: a higher value lets more be hidden. ``None`` stands for "never applies":
    above every value (no SOC lead step on this criterion)."""
    if before == after:
        return
    if before is None or after is None:
        direction = W if (after is None) == more else N
    else:
        direction = W if (after > before) == more else N
    lines.append(
        _guardrail(
            path,
            None if before is None else str(before),
            None if after is None else str(after),
            direction,
        )
    )


def _width_lines(role: Role, was: RoleWidth | None, now: RoleWidth | None) -> list[ImpactDiffLine]:
    base = f"widths.{role.value}"
    if was is None and now is None:
        return []
    if was is None:
        return [_guardrail(base, None, now.width.value if now else None, W)]
    if now is None:
        return [_guardrail(base, was.width.value, None, N)]
    lines: list[ImpactDiffLine] = []
    if was.width != now.width:
        up = WIDTH_ORDER.index(now.width) > WIDTH_ORDER.index(was.width)
        lines.append(_guardrail(f"{base}.width", was.width.value, now.width.value, W if up else N))
    _number(lines, f"{base}.maxEntities", was.max_entities, now.max_entities, more=True)
    _number(lines, f"{base}.maxDays", was.max_days, now.max_days, more=True)
    return lines


def _width_index(width: SuppressionWidth | None) -> int | None:
    return None if width is None else WIDTH_ORDER.index(width)


def guardrail_diff(
    before: SuppressionGuardrails, after: SuppressionGuardrails
) -> list[ImpactDiffLine]:
    lines: list[ImpactDiffLine] = []
    if set(before.severities) != set(after.severities):
        lines.append(
            _guardrail(
                "severities",
                _text(before.severities),
                _text(after.severities),
                _set_direction(set(before.severities), set(after.severities)),
            )
        )
    for outcome in SuppressionOutcome:
        listed_before = set(before.outcomes.get(outcome, ()))
        listed_after = set(after.outcomes.get(outcome, ()))
        if listed_before != listed_after:
            lines.append(
                _guardrail(
                    f"outcomes.{outcome.value}",
                    _text(sorted(listed_before)) or None,
                    _text(sorted(listed_after)) or None,
                    _set_direction(set(listed_before), set(listed_after)),
                )
            )
    _number(lines, "expiry.maxDays", before.max_days, after.max_days, more=True)
    _number(
        lines,
        "expiry.renewal.windowDays",
        before.renewal_window_days,
        after.renewal_window_days,
        more=True,
    )
    _number(lines, "expiry.renewal.maxRenewals", before.max_renewals, after.max_renewals, more=True)
    for role in Role:
        lines.extend(_width_lines(role, before.widths.get(role), after.widths.get(role)))
    if set(before.peer_roles) != set(after.peer_roles):
        lines.append(
            _guardrail(
                "approvals.peer",
                _text(sorted(before.peer_roles)),
                _text(sorted(after.peer_roles)),
                _set_direction(set(before.peer_roles), set(after.peer_roles)),
            )
        )
    was, now = before.soc_lead, after.soc_lead
    _number(
        lines,
        "approvals.socLead.widthAtLeast",
        _width_index(was.width_at_least),
        _width_index(now.width_at_least),
        more=True,
    )
    _number(lines, "approvals.socLead.daysAbove", was.days_above, now.days_above, more=True)
    if set(was.service_tiers) != set(now.service_tiers):
        lines.append(
            _guardrail(
                "approvals.socLead.serviceTiers",
                _text(sorted(was.service_tiers)) or None,
                _text(sorted(now.service_tiers)) or None,
                _fewer_widens(set(was.service_tiers), set(now.service_tiers)),
            )
        )
    _number(
        lines,
        "approvals.socLead.previewAbovePerDay",
        was.preview_above_per_day,
        now.preview_above_per_day,
        more=True,
    )
    _number(lines, "limits.maxActive", before.max_active, after.max_active, more=True)
    _number(
        lines,
        "limits.maxActivePerSource",
        before.max_active_per_source,
        after.max_active_per_source,
        more=True,
    )
    _number(
        lines,
        "limits.requestLapseHours",
        before.request_lapse_hours,
        after.request_lapse_hours,
        more=True,
    )
    _number(
        lines,
        "limits.volumeReviewPerDay",
        before.volume_review_per_day,
        after.volume_review_per_day,
        more=True,
    )
    _number(lines, "review.lookbackDays", before.lookback_days, after.lookback_days, more=False)
    return lines


_CRITERIA = ("sources", "kinds", "severities", "categories", "entity_prefixes", "title_prefixes")


def _criterion_direction(before: tuple[object, ...], after: tuple[object, ...]) -> ImpactDirection:
    """An empty criterion matches anything."""
    if not after:
        return W
    if not before:
        return N
    return _set_direction(set(before), set(after))


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.capitalize() for part in rest)


def _standing(
    path: str, before: str | None, after: str | None, d: ImpactDirection
) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=ImpactArea.STANDING_SUPPRESSION,
        path=path,
        before=before,
        after=after,
        direction=d,
    )


def _rule_lines(was: StandingRule, now: StandingRule) -> list[ImpactDiffLine]:
    base = f"standing.rules.{now.id}"
    lines: list[ImpactDiffLine] = []
    for name in _CRITERIA:
        before: tuple[object, ...] = getattr(was, name)
        after: tuple[object, ...] = getattr(now, name)
        if set(before) == set(after):
            continue
        lines.append(
            _standing(
                f"{base}.{_camel(name)}",
                _hash(_text(before)) if name == "title_prefixes" else _text(before) or None,
                _hash(_text(after)) if name == "title_prefixes" else _text(after) or None,
                _criterion_direction(before, after),
            )
        )
    if was.outcome != now.outcome:
        lines.append(_standing(f"{base}.outcome", was.outcome, now.outcome, B))
    if was.reason != now.reason:
        lines.append(_standing(f"{base}.reason", _hash(was.reason), _hash(now.reason), N))
    return lines


def standing_diff(before: CompiledDetection, after: CompiledDetection) -> list[ImpactDiffLine]:
    """The lines of the standing rules. The first matching rule wins, so another order of
    the kept rules gives other outcomes: a line of both directions."""
    was = {r.id: r for r in before.standing.rules}
    now = {r.id: r for r in after.standing.rules}
    lines: list[ImpactDiffLine] = []
    for rule_id in sorted(set(was) | set(now)):
        if rule_id not in now:
            lines.append(_standing(f"standing.rules.{rule_id}", "present", None, N))
        elif rule_id not in was:
            lines.append(_standing(f"standing.rules.{rule_id}", None, "present", W))
        else:
            lines.extend(_rule_lines(was[rule_id], now[rule_id]))
    kept = [r for r in was if r in now]
    order_now = [r for r in now if r in was]
    if kept != order_now:
        lines.append(
            _standing("standing.rules", _hash(",".join(kept)), _hash(",".join(order_now)), B)
        )
    return lines


def _cti(path: str, before: str | None, after: str | None, d: ImpactDirection) -> ImpactDiffLine:
    return ImpactDiffLine(
        area=ImpactArea.SUPPRESSION_GUARDRAIL,
        path=f"cti.{path}",
        before=before,
        after=after,
        direction=d,
    )


def cti_diff(before: CompiledDetection, after: CompiledDetection) -> list[ImpactDiffLine]:
    """``cti.yaml`` (AN-032). A lower outgoing TLP shares more and is ``wider``; switching
    the CTI rule on or off, or another confidence for ``high``, changes what reaches a
    person and is ``both``; the TLP mapping can only raise (DET5), so another mapping is
    ``narrower``. Every one needs the owner approval but a narrower mapping."""
    was, now = before.cti_settings, after.cti_settings
    lines: list[ImpactDiffLine] = []
    if was.outgoing_tlp != now.outgoing_tlp:
        lower = TLP_RANK[now.outgoing_tlp] < TLP_RANK[was.outgoing_tlp]
        lines.append(
            _cti("tlp.outgoing", was.outgoing_tlp.value, now.outgoing_tlp.value, W if lower else N)
        )
    if was.rule_enabled != now.rule_enabled:
        lines.append(
            _cti("rule.enabled", str(was.rule_enabled).lower(), str(now.rule_enabled).lower(), B)
        )
    if was.high_from_confidence != now.high_from_confidence:
        lines.append(
            _cti(
                "rule.highFromConfidence",
                str(was.high_from_confidence),
                str(now.high_from_confidence),
                B,
            )
        )
    for tlp in sorted(set(was.tlp_mapping) | set(now.tlp_mapping)):
        old, new = was.tlp_mapping.get(tlp), now.tlp_mapping.get(tlp)
        if old != new:
            lines.append(
                _cti(
                    f"tlp.mapping.{tlp.value}",
                    None if old is None else old.value,
                    None if new is None else new.value,
                    N,
                )
            )
    return lines


def structural_diff(before: CompiledDetection, after: CompiledDetection) -> list[ImpactDiffLine]:
    """Every change of what may be hidden or shared, in a stable order."""
    return (
        guardrail_diff(before.guardrails, after.guardrails)
        + standing_diff(before, after)
        + cti_diff(before, after)
    )
