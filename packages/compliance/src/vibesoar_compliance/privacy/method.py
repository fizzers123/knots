"""What a ``privacy`` version decides, as pure functions over a ``CompiledPrivacy``.

The API module of the breaches (``vibesoar_api.breaches``, AN-013) and the signals of the
compliance regimes (AN-011) read the active version through these, never the document:

- :func:`controller` and :func:`dpo_team_ids`: the controllers and their DPO teams (PD1,
  PD7); ``vibesoar_policy.breaches`` compares the ``rbac`` steps with them
  (``breach_steps_mismatch``);
- :func:`suggest_rating`: the bank's risk method (PD2): the floors raise the severity, then
  the matrix gives the rating; the inputs name the cell and the floors applied
  (``suggestionInputs``);
- :func:`breach_signals`: the compliance signals an assessment gives (PD2, PD5);
- :func:`classification_for`: ``cid`` when a category is ``clientIdentifying`` (PD1);
- :func:`missing_sections`: the sections a notice lacks against its template (PD3,
  ``notice_section_missing``);
- :func:`unknown_entries`: the categories or harms that are not in the vocabularies.

> **Decision support, not legal advice.** The suggestion is a hint; a person sets the
> rating, and a rating below the suggestion is part of what the DPO signs off (PD2, PD3).
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_compliance.privacy.schema import ControllerDocument
from vibesoar_compliance.privacy.vocabulary import level_rank
from vibesoar_compliance.signals import assessment_signals
from vibesoar_contracts.breaches import (
    BreachController,
    BreachRiskRating,
    BreachSignal,
    NoticeSection,
    RiskLevel,
    SubjectInformation,
)
from vibesoar_contracts.enums import Classification

S = BreachSignal


def controller(compiled: CompiledPrivacy, controller_id: str) -> ControllerDocument | None:
    return compiled.breach.controllers.get(controller_id)


def as_contract(compiled: CompiledPrivacy, controller_id: str) -> BreachController | None:
    """The controller as the contract's ``BreachController``; ``None`` when this version
    has none of that id, or (never after the guardrails) one without team or jurisdiction."""
    found = controller(compiled, controller_id)
    if found is None or found.dpo_team is None or found.jurisdiction is None:
        return None
    return BreachController(
        id=controller_id,
        name=found.name,
        jurisdiction=found.jurisdiction,
        dpo_team_id=found.dpo_team,
    )


def dpo_team_ids(compiled: CompiledPrivacy) -> frozenset[str]:
    """Every DPO team the version names (``may_open_breach``'s ``dpo_team_ids``)."""
    return frozenset(
        c.dpo_team for c in compiled.breach.controllers.values() if c.dpo_team is not None
    )


@dataclass(frozen=True)
class Suggestion:
    rating: BreachRiskRating
    severity: RiskLevel
    """The severity after the floors."""
    inputs: tuple[str, ...]
    """``matrix_<likelihood>_<severity>`` and ``floor_<id>`` for each floor that raised."""


def suggest_rating(
    compiled: CompiledPrivacy,
    likelihood: RiskLevel,
    severity: RiskLevel,
    categories: Iterable[str],
) -> Suggestion | None:
    """The rating the method suggests, or ``None`` when the matrix has no cell (never after
    PRV2)."""
    method = compiled.breach.risk_method
    named = set(categories)
    raised = severity
    applied: list[str] = []
    for floor_id, floor in sorted(method.floors.items()):
        if named & set(floor.categories) and level_rank(floor.severity) > level_rank(severity):
            applied.append(f"floor_{floor_id}")
            if level_rank(floor.severity) > level_rank(raised):
                raised = floor.severity
    rating = method.matrix.get(likelihood, {}).get(raised)
    if rating is None:
        return None
    cell = f"matrix_{likelihood.value}_{raised.value}"
    return Suggestion(rating, raised, (cell, *applied))


def breach_signals(
    compiled: CompiledPrivacy,
    controller_id: str,
    *,
    data_categories: Sequence[str],
    risk_rating: BreachRiskRating | None,
    subject_information: SubjectInformation | None,
) -> frozenset[BreachSignal]:
    """The signals of an assessment (PD2): which regimes can apply is data of the
    ``compliance`` domain (PD5), mapped from these. The rule is
    ``vibesoar_compliance.signals.assessment_signals``, the same the regimes decide with:
    the version's ``sensitive`` marks add to the categories code always counts sensitive."""
    owner = controller(compiled, controller_id)
    vocabulary = compiled.breach.data_categories
    return assessment_signals(
        None if owner is None else owner.jurisdiction,
        data_categories=data_categories,
        risk_rating=risk_rating,
        subject_information=subject_information,
        sensitive_categories=[c for c, doc in vocabulary.items() if doc.sensitive],
    )


def classification_for(compiled: CompiledPrivacy, data_categories: Iterable[str]) -> Classification:
    """``cid`` when a category is ``clientIdentifying``, else ``confidential`` (PD1)."""
    vocabulary = compiled.breach.data_categories
    if any(vocabulary[c].client_identifying for c in data_categories if c in vocabulary):
        return Classification.CID
    return Classification.CONFIDENTIAL


def missing_sections(
    compiled: CompiledPrivacy, template_id: str, sections: Iterable[NoticeSection]
) -> tuple[NoticeSection, ...] | None:
    """The required sections a notice lacks (every ``NoticeSection``, PRV4), in their
    order; ``None`` when this version has no such template."""
    if template_id not in compiled.breach.notice_templates:
        return None
    given = set(sections)
    return tuple(s for s in NoticeSection if s not in given)


def unknown_entries(
    compiled: CompiledPrivacy,
    *,
    data_categories: Iterable[str] = (),
    likely_harms: Iterable[str] = (),
) -> tuple[str, ...]:
    """The ids of an assessment outside the version's vocabularies, sorted."""
    breach = compiled.breach
    return tuple(
        sorted(
            {c for c in data_categories if c not in breach.data_categories}
            | {h for h in likely_harms if h not in breach.likely_harms}
        )
    )
