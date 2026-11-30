"""The bank's detection suite (``config/detection/tests/*.yaml``) and its runner (FT-030).

Each case pins one fact the bank relies on, in its own words. Three kinds:

- a **standing** case: a ``signal`` and the standing rule that suppresses it
  (``standing: <rule id>``, or ``none``);
- a **request** case: who asks (``roles``), for which ``scope``, ``outcome`` and ``days``,
  and the refusals expected (``refused: []`` when it fits). The creating ticket is a valid
  problem ticket of a detection team unless the case says otherwise;
- a **match** case: a proposed ``suppression`` (scope and outcome, active from now on) and
  a ``signal``, and what happens (``operational``: ``suppressed``, ``downgraded``,
  ``canary_not_suppressed`` or ``none``).

Removing a case is refused (``access_case_removed``, CF-T4); changing one is listed and
needs the owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Capability, Classification, Role, TicketType
from vibesoar_contracts.ids import ConnectorId, EntityId, Slug
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionOutcome,
    SuppressionRefusalReason,
    SuppressionScope,
    SuppressionState,
)
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.detection.compiled import CompiledDetection
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml
from vibesoar_policy.suppressions import (
    ActiveSuppression,
    CreatingTicket,
    MatchSignal,
    Requester,
    RequestFacts,
    check_request,
    match,
    standing_match,
)

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]
Title = Annotated[str, StringConstraints(min_length=1, max_length=300)]

NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
"""The suites' clock: a fixed instant, so a case's outcome never depends on the day."""
NONE = "none"
STANDING_CHANGED = "standing_changed"
REFUSALS_CHANGED = "refusals_changed"
OPERATIONAL_CHANGED = "operational_changed"


class SignalCase(DocumentModel):
    source_id: ConnectorId
    kind: SignalKind
    severity: SignalSeverity
    title: Title
    category: Slug | None = None
    rule_id: Slug | None = None
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=50)
    classification: Classification = Classification.CONFIDENTIAL
    testing: bool = False

    def signal(self) -> MatchSignal:
        return MatchSignal(
            source_id=self.source_id,
            kind=self.kind,
            severity=self.severity,
            title=self.title,
            classification=self.classification,
            entity_ids=tuple(self.entity_ids),
            category=self.category,
            rule_id=self.rule_id,
            testing=self.testing,
        )


class TicketCase(DocumentModel):
    type: TicketType = TicketType.PROBLEM
    capability: Capability | None = Capability.DETECTION
    classification: Classification = Classification.CONFIDENTIAL
    may_update: bool = True


class RequestCase(DocumentModel):
    roles: list[Role] = Field(min_length=1, max_length=8)
    scope: SuppressionScope
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS
    days: Annotated[int, Field(ge=1, le=365)]
    ticket: TicketCase = Field(default_factory=TicketCase)
    tier0_entities: list[EntityId] = Field(default_factory=list, max_length=50)
    service_tier: ServiceCriticality | None = None


class ProposedSuppression(DocumentModel):
    scope: SuppressionScope
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    signal: SignalCase | None = None
    standing: Slug | Literal["none"] | None = None
    request: RequestCase | None = None
    refused: list[SuppressionRefusalReason] | None = None
    suppression: ProposedSuppression | None = None
    operational: Literal["suppressed", "downgraded", "canary_not_suppressed", "none"] | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        standing = self.standing is not None
        request = self.request is not None
        operational = self.suppression is not None
        if standing + request + operational != 1:
            msg = "a case is a standing, a request or a match case"
            raise ValueError(msg)
        if standing and (self.signal is None or self.refused is not None):
            msg = "a standing case names a signal and its rule"
            raise ValueError(msg)
        if request and (self.refused is None or self.signal is not None):
            msg = "a request case names its refusals, and no signal"
            raise ValueError(msg)
        if operational and (self.signal is None or self.operational is None):
            msg = "a match case names a signal and what happens"
            raise ValueError(msg)
        if not operational and self.operational is not None:
            msg = "only a match case names an operational outcome"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class DetectionSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[DetectionSuite, ...]:
    """Every suite file (``{"standing-rules": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[DetectionSuite] = []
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
        suites.append(DetectionSuite(parsed.suite, tuple(parsed.cases)))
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
class DetectionCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class DetectionSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[DetectionCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def _request_facts(case: RequestCase) -> RequestFacts:
    return RequestFacts(
        requester=Requester(user_id="suite-requester", roles=frozenset(case.roles)),
        ticket=CreatingTicket(
            id="SEC-PRB-1000",
            type=case.ticket.type,
            capability=case.ticket.capability,
            classification=case.ticket.classification,
            may_update=case.ticket.may_update,
        ),
        scope=case.scope,
        outcome=case.outcome,
        expires_at=NOW + timedelta(days=case.days),
        tier0_entities=frozenset(case.tier0_entities),
        service_tier=case.service_tier,
    )


def operational_outcome(compiled: CompiledDetection, case: CaseDocument) -> str:
    """What a proposed suppression does to the case's signal under ``compiled``."""
    if case.suppression is None or case.signal is None:
        return NONE
    active = ActiveSuppression(
        id="SUP-1",
        revision=1,
        state=SuppressionState.ACTIVE,
        scope=case.suppression.scope,
        outcome=case.suppression.outcome,
        starts_at=NOW,
        expires_at=NOW + timedelta(days=1),
    )
    found = match(case.signal.signal(), [active], compiled.guardrails, NOW)
    if found is None:
        return NONE
    if found.canary:
        return "canary_not_suppressed"
    return "suppressed" if found.outcome is SuppressionOutcome.SUPPRESS else "downgraded"


def _failure(compiled: CompiledDetection, case: CaseDocument) -> str | None:
    if case.standing is not None and case.signal is not None:
        rule = standing_match(compiled.standing, case.signal.signal())
        found = NONE if rule is None else rule.id
        return None if found == case.standing else STANDING_CHANGED
    if case.request is not None and case.refused is not None:
        refused = check_request(_request_facts(case.request), compiled.guardrails, NOW)
        return None if set(refused) == set(case.refused) else REFUSALS_CHANGED
    return None if operational_outcome(compiled, case) == case.operational else OPERATIONAL_CHANGED


def run_suites(
    compiled: CompiledDetection, suites: Sequence[DetectionSuite], *, pinned_only: bool = False
) -> DetectionSuiteResult:
    passed: list[str] = []
    failures: list[DetectionCaseFailure] = []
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
                failures.append(DetectionCaseFailure(case.id, reason))
    return DetectionSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class DetectionSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[DetectionSuite], candidate: Sequence[DetectionSuite]
) -> DetectionSuiteComparison:
    def cases(suites: Sequence[DetectionSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return DetectionSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
