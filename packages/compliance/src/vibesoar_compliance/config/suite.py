"""The bank's compliance suite (``config/compliance/tests/*.yaml``) and its runner (FT-050).

Each case is the bank's reading of the law, written so that a person can check it against
the legal text:

- a **deadline** case: ``regime``, ``rule``, the anchors (``discovered``, optionally
  ``classified`` and ``submitted`` per rule) and the exact ``due`` time; optionally the
  ``ticketType`` the regime must apply to. Exact, not a ceiling: a reporting deadline that
  moves in either direction is a different reading of the law, so every deadline change
  fails a case, and changing the case needs the owner approval (CF-T4) besides the
  approval the change itself needs;
- a **control** case: ``framework``, ``control``, the ``capabilities`` and
  ``evidenceQueries`` it is covered by (at least these), and ``inScope`` (default ``true``).

Removing a case is refused (``access_case_removed``, CF-T4); changing one is listed and
needs the owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_compliance.clock import Anchors, SubmissionTime, compute_deadlines
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import schema_validate
from vibesoar_compliance.documents import DocumentModel
from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Capability, TicketType
from vibesoar_contracts.ids import Slug
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
ControlId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]

REGIME_MISSING = "regime_missing"
RULE_MISSING = "rule_missing"
NOT_FOR_TICKET_TYPE = "not_for_ticket_type"
NO_DUE_TIME = "no_due_time"
DUE_DIFFERS = "due_differs"
FRAMEWORK_MISSING = "framework_missing"
CONTROL_MISSING = "control_missing"
CAPABILITY_MISSING = "capability_missing"
EVIDENCE_MISSING = "evidence_missing"
SCOPE_DIFFERS = "scope_differs"


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    regime: Slug | None = None
    """A deadline case: ``regime`` to ``due``."""
    rule: Slug | None = None
    ticket_type: TicketType | None = None
    discovered: AwareDatetime | None = None
    classified: AwareDatetime | None = None
    submitted: dict[Slug, AwareDatetime] = Field(default_factory=dict, max_length=16)
    due: AwareDatetime | None = None
    framework: Slug | None = None
    """A control case: ``framework`` to ``inScope``."""
    control: ControlId | None = None
    capabilities: list[Capability] = Field(default_factory=list, max_length=16)
    evidence_queries: list[Slug] = Field(default_factory=list, max_length=32)
    in_scope: bool = True

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        deadline = self.regime is not None
        control = self.framework is not None
        if deadline == control:
            msg = "a case is a deadline case (regime) or a control case (framework)"
            raise ValueError(msg)
        if deadline and (self.rule is None or self.discovered is None or self.due is None):
            msg = "a deadline case names rule, discovered and due"
            raise ValueError(msg)
        if deadline and (self.control is not None or self.capabilities or self.evidence_queries):
            msg = "a deadline case names no control"
            raise ValueError(msg)
        if control and self.control is None:
            msg = "a control case names its control"
            raise ValueError(msg)
        if control and (
            self.rule is not None
            or self.discovered is not None
            or self.classified is not None
            or self.submitted
            or self.due is not None
            or self.ticket_type is not None
        ):
            msg = "a control case names no deadline"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class ComplianceSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[ComplianceSuite, ...]:
    """Every suite file (``{"reporting-clocks": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[ComplianceSuite] = []
    for name in sorted(files):
        if not _SUITE_FILE.match(name):
            refusals.append(Refusal("tests", RefusalReason.UNKNOWN_DOCUMENT))
            continue
        parsed = schema_validate(SuiteDocument, f"tests.{name}", files[name], refusals)
        if parsed is None:
            continue
        suites.append(ComplianceSuite(parsed.suite, tuple(parsed.cases)))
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
class ComplianceCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class ComplianceSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[ComplianceCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def failed_case_ids(self) -> tuple[str, ...]:
        return tuple(f.case_id for f in self.failures)


def _deadline_failure(compiled: CompiledCompliance, case: CaseDocument) -> str | None:
    regime = None if case.regime is None else compiled.regimes.get(case.regime)
    if regime is None:
        return REGIME_MISSING
    if case.rule not in regime.rule_ids():
        return RULE_MISSING
    if case.ticket_type is not None and case.ticket_type not in regime.ticket_types:
        return NOT_FOR_TICKET_TYPE
    anchors = Anchors(
        discovered_at=case.discovered,
        classified_at=case.classified,
        submissions=[SubmissionTime(rule, at) for rule, at in sorted(case.submitted.items())],
    )
    due = next(d.due_at for d in compute_deadlines(regime, anchors) if d.rule_id == case.rule)
    if due is None:
        return NO_DUE_TIME
    if case.due is None or due != case.due:
        return DUE_DIFFERS
    return None


def _control_failure(compiled: CompiledCompliance, case: CaseDocument) -> str | None:
    framework = None if case.framework is None else compiled.frameworks.get(case.framework)
    if framework is None:
        return FRAMEWORK_MISSING
    control = next((c for c in framework.framework.controls if c.id == case.control), None)
    if control is None:
        return CONTROL_MISSING
    if control.out_of_scope == case.in_scope:
        return SCOPE_DIFFERS
    if not set(case.capabilities) <= set(control.capabilities):
        return CAPABILITY_MISSING
    if not set(case.evidence_queries) <= set(control.evidence_queries):
        return EVIDENCE_MISSING
    return None


def run_suites(
    compiled: CompiledCompliance,
    suites: Sequence[ComplianceSuite],
    *,
    pinned_only: bool = False,
) -> ComplianceSuiteResult:
    passed: list[str] = []
    failures: list[ComplianceCaseFailure] = []
    total = 0
    for suite in suites:
        for case in suite.cases:
            if pinned_only and not case.pinned:
                continue
            total += 1
            reason = (
                _deadline_failure(compiled, case)
                if case.regime is not None
                else _control_failure(compiled, case)
            )
            if reason is None:
                passed.append(case.id)
            else:
                failures.append(ComplianceCaseFailure(case.id, reason))
    return ComplianceSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class ComplianceSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[ComplianceSuite], candidate: Sequence[ComplianceSuite]
) -> ComplianceSuiteComparison:
    def cases(suites: Sequence[ComplianceSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return ComplianceSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
