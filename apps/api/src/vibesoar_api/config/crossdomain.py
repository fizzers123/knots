"""The guardrail across two domains: the SLA never allows more time than reporting (FT-093).

SLA3 (``vibesoar_policy.config.sla.guardrails``) holds an SLA version alone to a constant:
the assessment of a critical or high incident runs around the clock, within 24 h, the
earliest initial report of FINMA, ISG and DORA in the shipped data. A ``compliance``
version may shorten a reporting clock (CMP3 bounds an offset only from above), and an SLA
version may give the assessment up to the 24 h. Both are valid alone; together the SLA
would let the analyst assess after the report was due.

So the pair is checked whenever one of the two is **activated** (a promotion, a rollback,
an adoption, a break-glass), against the version the other domain runs in PROD: the SLA's
``analyst-review`` target of every regulatory type and priority (SLA3's scope) is never
longer than the shortest offset from ``discovered`` of any deadline of a regime that
applies to that type (CMP2: every first report has one). Whichever domain is activated
second is refused, ``sla_exceeds_reporting_clock``, with the paths of both sides. Before
the other domain's first activation its sources of before decide, and the pair is checked
at that activation. Pure functions; reason codes and paths only, never a value.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import store
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import DeadlineAnchor, DurationUnit
from vibesoar_db import models as db
from vibesoar_policy.config.domains import CompiledValue
from vibesoar_policy.config.sla.compiled import CompiledSla
from vibesoar_policy.config.sla.vocabulary import (
    ASSESSMENT_TARGET,
    REGULATORY_PRIORITIES,
    REGULATORY_TYPES,
    at_most,
)

SLA_EXCEEDS_REPORTING_CLOCK: Final = "sla_exceeds_reporting_clock"
PAIRED: Final = frozenset({ConfigDomainId.SLA, ConfigDomainId.COMPLIANCE})
MINUTES: Final = {
    DurationUnit.HOURS: 60,
    DurationUnit.DAYS: 24 * 60,
    DurationUnit.MONTHS: 28 * 24 * 60,
}
"""The shortest length of one unit: a month counts as 28 days, so a clock is never longer
here than in the calendar."""


@dataclass(frozen=True)
class Conflict:
    sla_path: str
    """``assignments.ticketTypes.incident.high.analyst-review``."""
    compliance_path: str
    """``regime-finma.regime.deadlines.initial``."""


def shortest_clock(compliance: CompiledCompliance, ticket_type: str) -> tuple[int, str] | None:
    """The shortest offset from ``discovered`` (minutes) of any deadline of a regime that
    applies to ``ticket_type``, with its path; ``None`` without one."""
    found: tuple[int, str] | None = None
    for key in sorted(compliance.regimes):
        document = compliance.regimes[key]
        if not any(t.value == ticket_type for t in document.ticket_types):
            continue
        for rule in document.regime.deadlines:
            for offset in rule.offsets:
                if offset.anchor is not DeadlineAnchor.DISCOVERED:
                    continue
                minutes = offset.amount * MINUTES[offset.unit]
                if found is None or minutes < found[0]:
                    found = (minutes, f"regime-{key}.regime.deadlines.{rule.id}")
    return found


def conflicts(sla: CompiledSla, compliance: CompiledCompliance) -> list[Conflict]:
    """Every regulatory assessment target the SLA allows beyond the shortest reporting
    clock of the same type (an absent target is SLA3's own refusal)."""
    found: list[Conflict] = []
    for ticket_type in sorted(REGULATORY_TYPES):
        clock = shortest_clock(compliance, ticket_type.value)
        if clock is None:
            continue
        ceiling, compliance_path = clock
        for priority in sorted(REGULATORY_PRIORITIES):
            policy = sla.policy_for(ticket_type, priority)
            target = None if policy is None else policy.target(ASSESSMENT_TARGET)
            if target is None:
                continue
            if not at_most(target.minutes, target.business_hours, ceiling, False):
                found.append(
                    Conflict(
                        f"assignments.ticketTypes.{ticket_type.value}.{priority.value}"
                        f".{ASSESSMENT_TARGET}",
                        compliance_path,
                    )
                )
    return found


def pair_conflicts(
    domain: ConfigDomainId, value: CompiledValue, other: CompiledValue
) -> list[Conflict]:
    """``value`` of ``domain`` against ``other`` of the paired domain (empty: no pair)."""
    if domain is ConfigDomainId.SLA:
        sla, compliance = value, other
    elif domain is ConfigDomainId.COMPLIANCE:
        sla, compliance = other, value
    else:
        return []
    if not isinstance(sla, CompiledSla) or not isinstance(compliance, CompiledCompliance):
        return []
    return conflicts(sla, compliance)


async def conflicts_in_prod(
    session: AsyncSession, domain: ConfigDomainId, value: CompiledValue
) -> list[Conflict]:
    """``value`` of ``domain`` (about to be activated) against the PROD version of the
    paired domain; empty for every other domain or while the other has no PROD version."""
    if domain not in PAIRED:
        return []
    other_domain = next(d for d in PAIRED if d is not domain)
    other: db.ConfigVersion | None = await store.prod_row(session, other_domain)
    if other is None:
        return []
    return pair_conflicts(domain, value, store.value_of(other))


def details(found: Sequence[Conflict]) -> dict[str, list[str]]:
    """The paths of a refusal: ``slaPaths`` and ``compliancePaths``, sorted, at most 20."""
    return {
        "slaPaths": sorted({c.sla_path for c in found})[:20],
        "compliancePaths": sorted({c.compliance_path for c in found})[:20],
    }


async def refuse_conflicts(
    session: AsyncSession, domain: ConfigDomainId, value: CompiledValue
) -> None:
    """409 ``sla_exceeds_reporting_clock`` when ``value`` and the paired PROD version
    conflict (``store.conflict``: nothing is changed or written)."""
    found = await conflicts_in_prod(session, domain, value)
    if found:
        paths = details(found)
        sla_paths: list[JsonValue] = [*paths["slaPaths"]]
        compliance_paths: list[JsonValue] = [*paths["compliancePaths"]]
        raise store.conflict(
            "The SLA would allow more time than a reporting clock",
            SLA_EXCEEDS_REPORTING_CLOCK,
            slaPaths=sla_paths,
            compliancePaths=compliance_paths,
        )


__all__ = [
    "PAIRED",
    "SLA_EXCEEDS_REPORTING_CLOCK",
    "Conflict",
    "conflicts",
    "conflicts_in_prod",
    "details",
    "pair_conflicts",
    "refuse_conflicts",
    "shortest_clock",
]
