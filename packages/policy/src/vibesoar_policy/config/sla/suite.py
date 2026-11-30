"""The bank's SLA suite (``config/sla/tests/*.yaml``) and its runner (FT-040).

Each case is a promise, written as a **ceiling**: "a critical incident is contained within
30 minutes at the latest". A shorter target still passes, so shortening needs no change of
the suite (and no owner approval, the backlog's rule); a longer one fails the case. A case
is one of:

- a **clock** case: ``ticketType``, ``priority`` and ``atMost`` (clock → minutes, or
  ``{minutes, businessHours}``); every clock named must exist and take at most that long,
  whenever it starts (``vocabulary.at_most``); ``policy`` optionally pins the policy id;
- a **host** case: ``hosts`` (environment and criticality) and ``atMostDays``: the
  strictest host's remediation days;
- a **severity** case: ``severity`` and ``atMostDays`` (no affected host known).

Removing a case is refused (``access_case_removed``, CF-T4); changing one is listed and
needs the owner approval, as for the access suite. Results name case ids and reason codes,
never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Priority, RiskClass, TicketType
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.sla.compiled import CompiledSla
from vibesoar_policy.config.sla.schema import ClockName, Days, Minutes, PolicyId
from vibesoar_policy.config.sla.vocabulary import at_most
from vibesoar_policy.config.yaml_safe import read_yaml

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]

NO_POLICY = "no_policy"
WRONG_POLICY = "wrong_policy"
TARGET_MISSING = "target_missing"
TARGET_TOO_LONG = "target_too_long"
DAYS_TOO_MANY = "days_too_many"


class CeilingDocument(DocumentModel):
    minutes: Minutes
    business_hours: bool = False


class HostDocument(DocumentModel):
    environment: Environment
    criticality: ServiceCriticality


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    ticket_type: TicketType | None = None
    priority: Priority | None = None
    policy: PolicyId | None = None
    at_most: dict[ClockName, Minutes | CeilingDocument] | None = None
    hosts: list[HostDocument] | None = Field(default=None, min_length=1, max_length=16)
    severity: RiskClass | None = None
    at_most_days: Days | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        clock = self.ticket_type is not None
        kinds = [clock, self.hosts is not None, self.severity is not None]
        if sum(kinds) != 1:
            msg = "a case is a clock, a host or a severity case"
            raise ValueError(msg)
        if clock and (self.priority is None or not self.at_most):
            msg = "a clock case names a priority and at least one clock"
            raise ValueError(msg)
        if clock and self.at_most_days is not None:
            msg = "a clock case has no days"
            raise ValueError(msg)
        if not clock and (
            self.at_most_days is None or self.at_most or self.policy or self.priority
        ):
            msg = "a host or severity case names atMostDays only"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class SlaSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[SlaSuite, ...]:
    """Every suite file (``{"incident-clocks": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[SlaSuite] = []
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
        suites.append(SlaSuite(parsed.suite, tuple(parsed.cases)))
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
class SlaCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class SlaSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[SlaCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def failed_case_ids(self) -> tuple[str, ...]:
        return tuple(f.case_id for f in self.failures)


def _clock_failure(compiled: CompiledSla, case: CaseDocument) -> str | None:
    if case.ticket_type is None or case.priority is None:
        return NO_POLICY
    policy = compiled.policy_for(case.ticket_type, case.priority)
    if policy is None:
        return NO_POLICY
    if case.policy is not None and policy.id != case.policy:
        return WRONG_POLICY
    for name, ceiling in sorted((case.at_most or {}).items()):
        target = policy.target(name)
        if target is None:
            return TARGET_MISSING
        minutes, business = (
            (ceiling, False)
            if isinstance(ceiling, int)
            else (ceiling.minutes, ceiling.business_hours)
        )
        if not at_most(target.minutes, target.business_hours, minutes, business):
            return TARGET_TOO_LONG
    return None


def _days_failure(compiled: CompiledSla, case: CaseDocument) -> str | None:
    if case.hosts is not None:
        found = compiled.strictest((h.environment, h.criticality) for h in case.hosts)
        days = None if found is None else found[2]
    elif case.severity is not None:
        days = compiled.severity_days(case.severity)
    else:
        days = None
    if days is None or case.at_most_days is None or days > case.at_most_days:
        return DAYS_TOO_MANY
    return None


def run_suites(
    compiled: CompiledSla, suites: Sequence[SlaSuite], *, pinned_only: bool = False
) -> SlaSuiteResult:
    passed: list[str] = []
    failures: list[SlaCaseFailure] = []
    total = 0
    for suite in suites:
        for case in suite.cases:
            if pinned_only and not case.pinned:
                continue
            total += 1
            reason = (
                _clock_failure(compiled, case)
                if case.ticket_type is not None
                else _days_failure(compiled, case)
            )
            if reason is None:
                passed.append(case.id)
            else:
                failures.append(SlaCaseFailure(case.id, reason))
    return SlaSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class SlaSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(prod: Sequence[SlaSuite], candidate: Sequence[SlaSuite]) -> SlaSuiteComparison:
    def cases(suites: Sequence[SlaSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return SlaSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
