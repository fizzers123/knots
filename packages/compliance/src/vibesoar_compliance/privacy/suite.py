"""The bank's privacy suite (``config/privacy/tests/*.yaml``) and its runner (AN-012).

Each case pins what the bank relies on in its own reading of ADR 0028, exactly (a change in
either direction fails a case, and changing the case needs the owner approval, CF-T4):

- a **rating** case: ``likelihood``, ``severity`` and the ``categories`` of an assessment,
  and the ``rating`` the method suggests (optionally the exact ``inputs``: the matrix cell
  and the floors applied);
- a **signals** case: a ``controller``, the ``categories``, the confirmed ``riskRating`` and
  ``subjectInformation``, and the exact ``signals`` the assessment gives (the regimes
  suggested from them are data of the ``compliance`` domain, PD5); optionally the
  ``classification`` the breach gets (``cid`` for client-identifying data);
- a **controller** case: a ``controller`` and its ``dpoTeam`` and ``jurisdiction``: who
  signs off, and which law applies;
- a **template** case: a ``template`` that exists and has every required section.

Removing a case is refused (``access_case_removed``); changing one is listed and needs the
owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_compliance.privacy import method
from vibesoar_compliance.privacy.compiled import CompiledPrivacy
from vibesoar_contracts.breaches import (
    BreachRiskRating,
    BreachSignal,
    ControllerId,
    Jurisdiction,
    RiskLevel,
    SubjectInformation,
    VocabularyId,
)
from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import GroupId, Slug
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]

UNKNOWN_CATEGORY = "unknown_category"
NO_RATING = "no_rating"
RATING_DIFFERS = "rating_differs"
INPUTS_DIFFER = "inputs_differ"
CONTROLLER_MISSING = "controller_missing"
SIGNALS_DIFFER = "signals_differ"
CLASSIFICATION_DIFFERS = "classification_differs"
DPO_TEAM_DIFFERS = "dpo_team_differs"
JURISDICTION_DIFFERS = "jurisdiction_differs"
TEMPLATE_MISSING = "template_missing"
TEMPLATE_INCOMPLETE = "template_incomplete"


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    categories: list[VocabularyId] = Field(default_factory=list, max_length=64)
    likelihood: RiskLevel | None = None
    """A rating case: ``likelihood`` to ``inputs``."""
    severity: RiskLevel | None = None
    rating: BreachRiskRating | None = None
    inputs: list[VocabularyId] | None = Field(default=None, max_length=64)
    controller: ControllerId | None = None
    """A signals case and a controller case: ``controller`` to ``jurisdiction``."""
    risk_rating: BreachRiskRating | None = None
    subject_information: SubjectInformation | None = None
    signals: list[BreachSignal] | None = Field(default=None, max_length=len(BreachSignal))
    classification: Classification | None = None
    dpo_team: GroupId | None = None
    jurisdiction: Jurisdiction | None = None
    template: Slug | None = None
    """A template case: ``template`` and ``complete``."""
    complete: bool | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        rating = self.likelihood is not None
        controller = self.controller is not None
        template = self.template is not None
        if sum((rating, controller, template)) != 1:
            msg = "a case is a rating (likelihood), controller or template case"
            raise ValueError(msg)
        if rating and (self.severity is None or self.rating is None):
            msg = "a rating case names likelihood, severity and rating"
            raise ValueError(msg)
        if controller:
            signals = self.signals is not None
            team = self.dpo_team is not None or self.jurisdiction is not None
            if signals == team:
                msg = "a controller case names signals, or its dpoTeam and jurisdiction"
                raise ValueError(msg)
            if team and (self.dpo_team is None or self.jurisdiction is None):
                msg = "a controller case names both dpoTeam and jurisdiction"
                raise ValueError(msg)
        if template and self.complete is not True:
            msg = "a template case expects complete: true"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class PrivacySuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[PrivacySuite, ...]:
    """Every suite file (``{"risk-method": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[PrivacySuite] = []
    for name in sorted(files):
        if not _SUITE_FILE.match(name):
            refusals.append(Refusal("tests", RefusalReason.UNKNOWN_DOCUMENT))
            continue
        document = f"tests.{name}"
        try:
            data = read_yaml(document, files[name])
        except ConfigRefusedError as error:
            refusals.extend(error.refusals)
            continue
        data, pipeline = pipeline_key_refusals(document, data)
        refusals.extend(pipeline)
        parsed = validate(SuiteDocument, document, data)
        if isinstance(parsed, list):
            refusals.extend(parsed)
            continue
        suites.append(PrivacySuite(parsed.suite, tuple(parsed.cases)))
    seen: set[str] = set()
    for suite in suites:
        for case in suite.cases:
            if case.id in seen:
                refusals.append(Refusal(f"tests.{suite.name}", RefusalReason.DUPLICATE_VALUE))
            seen.add(case.id)
    if refusals:
        raise ConfigRefusedError(refusals)
    return tuple(suites)


@dataclass(frozen=True)
class PrivacyCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class PrivacySuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[PrivacyCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def _rating_failure(compiled: CompiledPrivacy, case: CaseDocument) -> str | None:
    """Why a rating case fails, or ``None``. The model already refuses a rating case without
    likelihood or severity."""
    if case.likelihood is None or case.severity is None:
        return NO_RATING
    found = method.suggest_rating(compiled, case.likelihood, case.severity, case.categories)
    if found is None:
        return NO_RATING
    if found.rating is not case.rating:
        return RATING_DIFFERS
    if case.inputs is not None and list(found.inputs) != case.inputs:
        return INPUTS_DIFFER
    return None


def _controller_failure(compiled: CompiledPrivacy, case: CaseDocument) -> str | None:
    owner = None if case.controller is None else method.controller(compiled, case.controller)
    if owner is None or case.controller is None:
        return CONTROLLER_MISSING
    if case.signals is not None:
        found = method.breach_signals(
            compiled,
            case.controller,
            data_categories=case.categories,
            risk_rating=case.risk_rating,
            subject_information=case.subject_information,
        )
        if found != frozenset(case.signals):
            return SIGNALS_DIFFER
        if (
            case.classification is not None
            and method.classification_for(compiled, case.categories) is not case.classification
        ):
            return CLASSIFICATION_DIFFERS
        return None
    if owner.dpo_team != case.dpo_team:
        return DPO_TEAM_DIFFERS
    if owner.jurisdiction is not case.jurisdiction:
        return JURISDICTION_DIFFERS
    return None


def _template_failure(compiled: CompiledPrivacy, case: CaseDocument) -> str | None:
    template = (
        None if case.template is None else compiled.breach.notice_templates.get(case.template)
    )
    if template is None or case.template is None:
        return TEMPLATE_MISSING
    missing = method.missing_sections(compiled, case.template, template.sections)
    return TEMPLATE_INCOMPLETE if missing else None


def _failure(compiled: CompiledPrivacy, case: CaseDocument) -> str | None:
    if method.unknown_entries(compiled, data_categories=case.categories):
        return UNKNOWN_CATEGORY
    if case.likelihood is not None:
        return _rating_failure(compiled, case)
    if case.controller is not None:
        return _controller_failure(compiled, case)
    return _template_failure(compiled, case)


def run_suites(
    compiled: CompiledPrivacy, suites: Sequence[PrivacySuite], *, pinned_only: bool = False
) -> PrivacySuiteResult:
    passed: list[str] = []
    failures: list[PrivacyCaseFailure] = []
    total = 0
    for suite in suites:
        for case in suite.cases:
            if pinned_only and not case.pinned:
                continue
            total += 1
            reason = _failure(compiled, case)
            if reason is None:
                passed.append(case.id)
            else:
                failures.append(PrivacyCaseFailure(case.id, reason))
    return PrivacySuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class PrivacySuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[PrivacySuite], candidate: Sequence[PrivacySuite]
) -> PrivacySuiteComparison:
    def cases(suites: Sequence[PrivacySuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return PrivacySuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
