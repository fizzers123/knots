"""The guardrails of the ``insider`` domain (AN-021, ADR 0029 IR8), in code.

They run on every compile and on every load (``load_compiled``, G16), whatever the owner
approved: the owner (``dpo-ch``, ADR 0029 Q4) approves the values, and these hold whatever
it approves. Each refusal names a schema path and a reason code, never a value.

- **IRG1** never from UEBA: no trigger kind names a UEBA score, band, verdict or factor,
  enabled or not (``trigger_ueba_not_allowed``), and every kind is one of code's
  (``trigger_kind_unknown``);
- **IRG6** the collection window within its ceiling, 365 days (``above_ceiling``);
- **IRG8** every legal entity has a country code (``legal_entity_without_country``), and
  one outside Switzerland under the Swiss rules carries its warning in ``notes``
  (``legal_entity_warning_missing``, ADR 0029 Q5);
- **INS1** the ceilings of IR6 (``above_ceiling``): review period 90 days; an extension at
  most the review period; the case at most 365 days, and never shorter than its first
  review period; retention 90 days after ``no_finding`` and 10 years after ``referred_hr``;
- **INS2** the ceilings of IR5 (``above_ceiling``): a reveal at most 30 days and its
  default at most its maximum, at most 4 named readers;
- **INS3** the DPIA (FADP Art. 22) and the employee notice (SECO; ArGV 3 Art. 5 and 6)
  references, both set (``dpia_reference_missing``,
  ``employee_notice_reference_missing``).

The floors that decide a case (IRG1 to IRG8 at opening, collection, reveal, extension and
deletion) are ``floors``; these keep a version from lifting them.
"""

from collections.abc import Callable

from vibesoar_contracts.breaches import Jurisdiction
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.vocabulary import (
    CASE_DURATION_CEILING_DAYS,
    COLLECTION_WINDOW_CEILING_DAYS,
    DOCUMENT,
    KNOWN_TRIGGER_KINDS,
    NO_FINDING_RETENTION_CEILING_DAYS,
    READERS_CEILING,
    REFERRED_HR_RETENTION_CEILING_YEARS,
    REVEAL_CEILING_DAYS,
    REVIEW_PERIOD_CEILING_DAYS,
    SWISS,
    InsiderRules,
    names_ueba,
)
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason, path_of

G = DomainGuardrail
R = RefusalReason


def _at(*parts: str) -> str:
    return path_of(DOCUMENT, list(parts))


def _above(guardrail: DomainGuardrail, *parts: str) -> Refusal:
    return Refusal(_at(*parts), R.ABOVE_CEILING, None, guardrail)


def irg1_trigger_kinds(compiled: CompiledInsider) -> list[Refusal]:
    found: list[Refusal] = []
    for kind in sorted(compiled.guardrails.trigger_kinds):
        if names_ueba(kind):
            found.append(
                Refusal(_at("triggerKinds", kind), R.TRIGGER_UEBA_NOT_ALLOWED, None, G.IRG1)
            )
        elif kind not in KNOWN_TRIGGER_KINDS:
            found.append(Refusal(_at("triggerKinds", kind), R.TRIGGER_KIND_UNKNOWN, None, G.IRG1))
    return found


def irg6_collection_window(compiled: CompiledInsider) -> list[Refusal]:
    if compiled.guardrails.collection.max_window_days <= COLLECTION_WINDOW_CEILING_DAYS:
        return []
    return [_above(G.IRG6, "collection", "maxWindowDays")]


def irg8_legal_entities(compiled: CompiledInsider) -> list[Refusal]:
    found: list[Refusal] = []
    for entity_id, entity in sorted(compiled.guardrails.legal_entities.items()):
        if entity.country is None or entity.country is Jurisdiction.OTHER:
            found.append(
                Refusal(
                    _at("legalEntities", entity_id, "country"),
                    R.LEGAL_ENTITY_WITHOUT_COUNTRY,
                    None,
                    G.IRG8,
                )
            )
        elif (
            entity.country.value != SWISS
            and entity.rules is InsiderRules.CH
            and not (entity.notes or "").strip()
        ):
            found.append(
                Refusal(
                    _at("legalEntities", entity_id, "notes"),
                    R.LEGAL_ENTITY_WARNING_MISSING,
                    None,
                    G.IRG8,
                )
            )
    return found


def ins1_time_limits(compiled: CompiledInsider) -> list[Refusal]:
    g = compiled.guardrails
    found: list[Refusal] = []
    if g.review.period_days > REVIEW_PERIOD_CEILING_DAYS:
        found.append(_above(G.INS1, "review", "periodDays"))
    if g.review.max_extension_days > min(g.review.period_days, REVIEW_PERIOD_CEILING_DAYS):
        found.append(_above(G.INS1, "review", "maxExtensionDays"))
    if g.review.max_case_days > CASE_DURATION_CEILING_DAYS:
        found.append(_above(G.INS1, "review", "maxCaseDays"))
    first_review_after_longest_case = g.review.period_days > g.review.max_case_days
    if first_review_after_longest_case:
        found.append(_above(G.INS1, "review", "periodDays"))
    if g.retention.no_finding_days > NO_FINDING_RETENTION_CEILING_DAYS:
        found.append(_above(G.INS1, "retention", "noFindingDays"))
    if g.retention.referred_hr_years > REFERRED_HR_RETENTION_CEILING_YEARS:
        found.append(_above(G.INS1, "retention", "referredHrYears"))
    return found


def ins2_reveal(compiled: CompiledInsider) -> list[Refusal]:
    reveal = compiled.guardrails.reveal
    found: list[Refusal] = []
    if reveal.max_days > REVEAL_CEILING_DAYS:
        found.append(_above(G.INS2, "reveal", "maxDays"))
    if reveal.default_days > min(reveal.max_days, REVEAL_CEILING_DAYS):
        found.append(_above(G.INS2, "reveal", "defaultDays"))
    if reveal.max_readers > READERS_CEILING:
        found.append(_above(G.INS2, "reveal", "maxReaders"))
    return found


def ins3_references(compiled: CompiledInsider) -> list[Refusal]:
    g = compiled.guardrails
    found: list[Refusal] = []
    if not (g.dpia_reference or "").strip():
        found.append(Refusal(_at("dpiaReference"), R.DPIA_REFERENCE_MISSING, None, G.INS3))
    if not (g.employee_notice_reference or "").strip():
        found.append(
            Refusal(
                _at("employeeNoticeReference"), R.EMPLOYEE_NOTICE_REFERENCE_MISSING, None, G.INS3
            )
        )
    return found


GUARDRAILS: tuple[tuple[DomainGuardrail, Callable[[CompiledInsider], list[Refusal]]], ...] = (
    (G.IRG1, irg1_trigger_kinds),
    (G.IRG6, irg6_collection_window),
    (G.IRG8, irg8_legal_entities),
    (G.INS1, ins1_time_limits),
    (G.INS2, ins2_reveal),
    (G.INS3, ins3_references),
)


def check_compiled(compiled: CompiledInsider) -> list[Refusal]:
    """Every refusal of IRG1, IRG6, IRG8 and INS1 to INS3, in guardrail order."""
    return [refusal for _, check in GUARDRAILS for refusal in check(compiled)]
