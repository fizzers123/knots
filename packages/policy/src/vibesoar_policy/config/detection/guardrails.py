"""The guardrails of the ``detection`` domain, DET1 to DET4, one function each (code).

Each returns the refusals it finds, with a schema path, a reason code and its guardrail;
never the value that broke it. :func:`check_compiled` runs all of them; the compiler, the
loader (``load_compiled``) and the sync call it, so no process ever uses a version that
breaks one (G16).

- **DET1 ceilings** (ADR 0025 SG13): ``expiry.maxDays`` and every role's ``maxDays`` at
  most 90 (and a role's at most the document's), at most 90 days in all with every
  renewal, a renewal window shorter than ``maxDays``, ``maxActive`` at most 1000,
  ``maxActivePerSource`` at most 100 and at most ``maxActive``, ``requestLapseHours`` at
  most a week, ``volumeReviewPerDay`` at most 50 000, ``previewAbovePerDay`` at most
  50 000, ``lookbackDays`` from 7 to 90 (``above_ceiling``, ``below_floor``);
- **DET2 who** (SG9, Q2): a width only for ``analyst_l1``, ``analyst_l2``,
  ``incident_responder`` and ``soc_lead`` (``width_for_non_business_role``); the ``peer``
  list names ``analyst_l2`` or ``soc_lead`` and nothing else
  (``peer_role_not_allowed``, ``peer_without_business_role``);
- **DET3 severities** (SG1): no list names ``high`` or ``critical``
  (``suppression_high_or_critical``); an outcome covers only severities the document
  allows (``outcome_wider_than_severities``); ``downgrade`` only ``medium``
  (``downgrade_without_lower_priority``);
- **DET4 standing rules** (KN-013, unchanged): every rule names its severities
  (``standing_without_severities``), never ``high`` or ``critical``
  (``standing_high_or_critical``); a ``false_positive`` rule names sources and kinds and
  covers ``informational`` and ``low`` only (``standing_false_positive_too_wide``); no rule
  covers a reported mail or a portal report, and every rule names its kinds
  (``standing_reported_mail``); rule ids are unique (``duplicate_value``);
- **DET5 CTI** (ADR 0030 CT4, AN-032): ``cti.yaml``'s TLP mapping never names RED
  (``cti_red_mapped``) and never maps a TLP below its floor (``cti_mapping_lowers``); the
  outgoing TLP is never AMBER+STRICT or RED (``cti_outgoing_never_leaves``).
"""

from collections.abc import Callable

from vibesoar_contracts.cti import NEVER_LEAVES, TLP_FLOOR, Tlp
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.suppressions import SuppressionOutcome
from vibesoar_policy.config.detection.compiled import CompiledDetection
from vibesoar_policy.config.detection.vocabulary import (
    CEILING_LOOKBACK_DAYS,
    CEILING_MAX_ACTIVE,
    CEILING_MAX_ACTIVE_PER_SOURCE,
    CEILING_MAX_DAYS,
    CEILING_PREVIEW_PER_DAY,
    CEILING_REQUEST_LAPSE_HOURS,
    CEILING_VOLUME_REVIEW_PER_DAY,
    CREATOR_ROLES,
    DOWNGRADABLE,
    FALSE_POSITIVE_SEVERITIES,
    FLOOR_LOOKBACK_DAYS,
    NEVER_KINDS,
    NEVER_SUPPRESSED,
    PEER_ROLES,
)
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason

R = RefusalReason
G = DomainGuardrail
S = "guardrails.suppressions"


def _refusal(path: str, reason: RefusalReason, guardrail: DomainGuardrail) -> Refusal:
    return Refusal(path, reason, domain_guardrail=guardrail)


def ceilings(compiled: CompiledDetection) -> list[Refusal]:
    """DET1."""
    g = compiled.guardrails
    found: list[Refusal] = []

    def above(path: str, value: int | None, ceiling: int) -> None:
        if value is not None and value > ceiling:
            found.append(_refusal(f"{S}.{path}", R.ABOVE_CEILING, G.DET1))

    above("expiry.maxDays", g.max_days, CEILING_MAX_DAYS)
    if g.max_days * (g.max_renewals + 1) > CEILING_MAX_DAYS:
        found.append(_refusal(f"{S}.expiry.renewal.maxRenewals", R.ABOVE_CEILING, G.DET1))
    above("expiry.renewal.windowDays", g.renewal_window_days, g.max_days - 1)
    for role, width in g.widths.items():
        above(f"widths.{role.value}.maxDays", width.max_days, min(g.max_days, CEILING_MAX_DAYS))
    above("limits.maxActive", g.max_active, CEILING_MAX_ACTIVE)
    above(
        "limits.maxActivePerSource",
        g.max_active_per_source,
        min(g.max_active, CEILING_MAX_ACTIVE_PER_SOURCE),
    )
    above("limits.requestLapseHours", g.request_lapse_hours, CEILING_REQUEST_LAPSE_HOURS)
    above("limits.volumeReviewPerDay", g.volume_review_per_day, CEILING_VOLUME_REVIEW_PER_DAY)
    above(
        "approvals.socLead.previewAbovePerDay",
        g.soc_lead.preview_above_per_day,
        CEILING_PREVIEW_PER_DAY,
    )
    above("review.lookbackDays", g.lookback_days, CEILING_LOOKBACK_DAYS)
    if g.lookback_days < FLOOR_LOOKBACK_DAYS:
        found.append(_refusal(f"{S}.review.lookbackDays", R.BELOW_FLOOR, G.DET1))
    return found


def who(compiled: CompiledDetection) -> list[Refusal]:
    """DET2."""
    g = compiled.guardrails
    found = [
        _refusal(f"{S}.widths.{role.value}", R.WIDTH_FOR_NON_BUSINESS_ROLE, G.DET2)
        for role in g.widths
        if role not in CREATOR_ROLES
    ]
    found += [
        _refusal(f"{S}.approvals.peer[{index}]", R.PEER_ROLE_NOT_ALLOWED, G.DET2)
        for index, role in enumerate(g.peer_roles)
        if role not in PEER_ROLES
    ]
    if not PEER_ROLES & set(g.peer_roles):
        found.append(_refusal(f"{S}.approvals.peer", R.PEER_WITHOUT_BUSINESS_ROLE, G.DET2))
    return found


def severities(compiled: CompiledDetection) -> list[Refusal]:
    """DET3."""
    g = compiled.guardrails
    found: list[Refusal] = []
    if NEVER_SUPPRESSED & set(g.severities):
        found.append(_refusal(f"{S}.severities", R.SUPPRESSION_HIGH_OR_CRITICAL, G.DET3))
    for outcome, listed in g.outcomes.items():
        path = f"{S}.outcomes.{outcome.value}"
        if NEVER_SUPPRESSED & set(listed):
            found.append(_refusal(path, R.SUPPRESSION_HIGH_OR_CRITICAL, G.DET3))
        elif not set(listed) <= set(g.severities):
            found.append(_refusal(path, R.OUTCOME_WIDER_THAN_SEVERITIES, G.DET3))
    if not set(g.outcomes.get(SuppressionOutcome.DOWNGRADE, ())) <= DOWNGRADABLE:
        found.append(
            _refusal(f"{S}.outcomes.downgrade", R.DOWNGRADE_WITHOUT_LOWER_PRIORITY, G.DET3)
        )
    return found


def standing_floors(compiled: CompiledDetection) -> list[Refusal]:
    """DET4."""
    found: list[Refusal] = []
    seen: set[str] = set()
    for index, rule in enumerate(compiled.standing.rules):
        path = f"standing.rules[{index}]"
        if rule.id in seen:
            found.append(_refusal(f"{path}.id", R.DUPLICATE_VALUE, G.DET4))
        seen.add(rule.id)
        if not rule.severities:
            found.append(_refusal(f"{path}.severities", R.STANDING_WITHOUT_SEVERITIES, G.DET4))
        elif NEVER_SUPPRESSED & set(rule.severities):
            found.append(_refusal(f"{path}.severities", R.STANDING_HIGH_OR_CRITICAL, G.DET4))
        if rule.outcome == "false_positive" and (
            not set(rule.severities) <= FALSE_POSITIVE_SEVERITIES
            or not rule.sources
            or not rule.kinds
        ):
            found.append(_refusal(path, R.STANDING_FALSE_POSITIVE_TOO_WIDE, G.DET4))
        if not rule.kinds or NEVER_KINDS & set(rule.kinds):
            found.append(_refusal(f"{path}.kinds", R.STANDING_REPORTED_MAIL, G.DET4))
    return found


def cti(compiled: CompiledDetection) -> list[Refusal]:
    """DET5 (ADR 0030 CT4, AN-032): the floors in code win over ``cti.yaml``. The mapping
    never names RED (it is never accepted) and never maps a TLP below its floor (it can only
    raise); the outgoing TLP is never AMBER+STRICT or RED (they never leave the bank)."""
    settings = compiled.cti
    if settings is None:
        return []
    found: list[Refusal] = []
    for tlp, classification in sorted(settings.tlp_mapping.items()):
        path = f"cti.tlp.mapping.{tlp.value}"
        if tlp is Tlp.RED:
            found.append(_refusal(path, R.CTI_RED_MAPPED, G.DET5))
        elif _RANK[classification] < _RANK[TLP_FLOOR[tlp]]:
            found.append(_refusal(path, R.CTI_MAPPING_LOWERS, G.DET5))
    if settings.outgoing_tlp in NEVER_LEAVES:
        found.append(_refusal("cti.tlp.outgoing", R.CTI_OUTGOING_NEVER_LEAVES, G.DET5))
    return found


_RANK = {c: n for n, c in enumerate(Classification)}

GUARDRAILS: tuple[Callable[[CompiledDetection], list[Refusal]], ...] = (
    ceilings,
    who,
    severities,
    standing_floors,
    cti,
)


def check_compiled(compiled: CompiledDetection) -> list[Refusal]:
    """Every refusal of DET1 to DET5, in path order."""
    found = [r for check in GUARDRAILS for r in check(compiled)]
    return sorted(found, key=lambda r: (r.path, r.reason.value))
