"""The guardrails of the ``privacy`` domain, PRV1 to PRV6 (AN-012, ADR 0028 PD6), in code.

They run on every compile and on every load (``load_compiled``, G16), whatever the owner
approved: the owner (``ciso-office``, ADR 0028 Q6) approves the method and the templates,
and these hold whatever it approves. Each refusal names a schema path and a reason code,
never a value.

- **PRV1** every controller names a DPO team and a jurisdiction (``CH`` or an EU member
  state); the DPO team is never a system team (``knots-canary``);
- **PRV2** the risk matrix covers every ``likelihood`` x ``severity`` pair;
- **PRV3** the floors only raise: a floor names a severity above ``low`` and only
  categories of the vocabulary, and the matrix never gives a lower rating for a higher
  severity or likelihood (so a floor, which raises the severity, never lowers a rating);
- **PRV4** every notice template has the four required sections (DSV Art. 15(3), GDPR
  Art. 34(2): the type of breach, the likely consequences, the measures, a contact);
- **PRV5** retention at least two years (DSV Art. 15(4));
- **PRV6** the vocabularies keep ``client_identifying``, ``special_category``,
  ``criminal_proceedings`` and ``credentials``, with their marks.
"""

from collections.abc import Callable

from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.vocabulary import (
    DOCUMENT,
    KEPT_CATEGORIES,
    KEPT_CLIENT_IDENTIFYING,
    KEPT_SENSITIVE,
    LEVELS,
    MIN_RETENTION_YEARS,
    level_rank,
    rating_rank,
)
from vibesoar_contracts.breaches import EU_MEMBER_STATES, Jurisdiction, NoticeSection, RiskLevel
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason, path_of
from vibesoar_policy.config.vocabulary import SYSTEM_TEAMS

G = DomainGuardrail
R = RefusalReason


def _at(*parts: str | int) -> str:
    return path_of(DOCUMENT, list(parts))


def prv1_controllers(compiled: CompiledPrivacy) -> list[Refusal]:
    found: list[Refusal] = []
    for cid, c in sorted(compiled.breach.controllers.items()):
        if not c.dpo_team:
            found.append(
                Refusal(
                    _at("controllers", cid, "dpoTeam"), R.CONTROLLER_WITHOUT_DPO_TEAM, None, G.PRV1
                )
            )
        elif c.dpo_team in SYSTEM_TEAMS:
            found.append(Refusal(_at("controllers", cid, "dpoTeam"), R.SYSTEM_TEAM, None, G.PRV1))
        if c.jurisdiction is not Jurisdiction.CH and c.jurisdiction not in EU_MEMBER_STATES:
            found.append(
                Refusal(
                    _at("controllers", cid, "jurisdiction"),
                    R.CONTROLLER_JURISDICTION_INVALID,
                    None,
                    G.PRV1,
                )
            )
    return found


def prv2_matrix_complete(compiled: CompiledPrivacy) -> list[Refusal]:
    matrix = compiled.breach.risk_method.matrix
    return [
        Refusal(
            _at("riskMethod", "matrix", likelihood.value, severity.value),
            R.RISK_MATRIX_INCOMPLETE,
            None,
            G.PRV2,
        )
        for likelihood in LEVELS
        for severity in LEVELS
        if severity not in matrix.get(likelihood, {})
    ]


def prv3_floors_only_raise(compiled: CompiledPrivacy) -> list[Refusal]:
    """PRV3; a cell missing from the matrix is left to PRV2."""
    method = compiled.breach.risk_method
    vocabulary = compiled.breach.data_categories
    found: list[Refusal] = []
    for floor_id, floor in sorted(method.floors.items()):
        if floor.severity is RiskLevel.LOW:
            found.append(
                Refusal(
                    _at("riskMethod", "floors", floor_id, "severity"),
                    R.FLOOR_RAISES_NOTHING,
                    None,
                    G.PRV3,
                )
            )
        for index, category in enumerate(floor.categories):
            if category not in vocabulary:
                found.append(
                    Refusal(
                        _at("riskMethod", "floors", floor_id, "categories", index),
                        R.FLOOR_RAISES_NOTHING,
                        None,
                        G.PRV3,
                    )
                )
    matrix = method.matrix
    for likelihood in LEVELS:
        for severity in LEVELS:
            rating = matrix.get(likelihood, {}).get(severity)
            if rating is None:
                continue
            below = [
                matrix.get(lower_l, {}).get(lower_s)
                for lower_l in LEVELS[: level_rank(likelihood) + 1]
                for lower_s in LEVELS[: level_rank(severity) + 1]
            ]
            if any(b is not None and rating_rank(b) > rating_rank(rating) for b in below):
                found.append(
                    Refusal(
                        _at("riskMethod", "matrix", likelihood.value, severity.value),
                        R.FLOOR_LOWERS_RATING,
                        None,
                        G.PRV3,
                    )
                )
    return found


def prv4_templates_complete(compiled: CompiledPrivacy) -> list[Refusal]:
    return [
        Refusal(
            _at("noticeTemplates", tid, "sections", section.value),
            R.NOTICE_SECTION_MISSING,
            None,
            G.PRV4,
        )
        for tid, template in sorted(compiled.breach.notice_templates.items())
        for section in NoticeSection
        if section not in template.sections
    ]


def prv5_retention(compiled: CompiledPrivacy) -> list[Refusal]:
    if compiled.breach.retention.years >= MIN_RETENTION_YEARS:
        return []
    return [Refusal(_at("retention", "years"), R.RETENTION_TOO_SHORT, None, G.PRV5)]


def prv6_kept_entries(compiled: CompiledPrivacy) -> list[Refusal]:
    vocabulary = compiled.breach.data_categories
    found: list[Refusal] = []
    for category in KEPT_CATEGORIES:
        entry = vocabulary.get(category)
        path = _at("dataCategories", category)
        if entry is None:
            found.append(Refusal(path, R.REQUIRED_ENTRY_MISSING, None, G.PRV6))
            continue
        if category in KEPT_SENSITIVE and not entry.sensitive:
            found.append(Refusal(f"{path}.sensitive", R.REQUIRED_MARK_MISSING, None, G.PRV6))
        if category in KEPT_CLIENT_IDENTIFYING and not entry.client_identifying:
            found.append(
                Refusal(f"{path}.clientIdentifying", R.REQUIRED_MARK_MISSING, None, G.PRV6)
            )
    return found


GUARDRAILS: tuple[tuple[DomainGuardrail, Callable[[CompiledPrivacy], list[Refusal]]], ...] = (
    (G.PRV1, prv1_controllers),
    (G.PRV2, prv2_matrix_complete),
    (G.PRV3, prv3_floors_only_raise),
    (G.PRV4, prv4_templates_complete),
    (G.PRV5, prv5_retention),
    (G.PRV6, prv6_kept_entries),
)


def check_compiled(compiled: CompiledPrivacy) -> list[Refusal]:
    """Every refusal of PRV1 to PRV6, in guardrail order."""
    return [refusal for _, check in GUARDRAILS for refusal in check(compiled)]
