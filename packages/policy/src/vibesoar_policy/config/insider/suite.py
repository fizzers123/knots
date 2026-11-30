"""The bank's insider suite (``config/insider/tests/*.yaml``) and its runner (AN-021).

Each case pins what the bank relies on, exactly, through the same floors the API applies
(``floors``); a change in either direction fails a case, and changing a case needs the
owner approval (CF-T4). A case is one of:

- **trigger**: a ``kind``, optionally a ``reference``, the subject's ``legalEntity`` and
  whether the subject is in the trigger (``subjectInTrigger``, default ``true``); the
  opening is accepted, or ``refused`` with its code (IRG1, IRG4, IRG8);
- **reveal**: ``days`` and ``readers``; accepted, or ``refused`` (IR5);
- **collection**: a window ``fromDaysAgo`` to ``toDaysAgo`` (``0``: now); accepted, or
  ``refused`` (IRG3, IRG6);
- **review**: an ``openedAt`` and the exact ``reviewAt``; optionally an ``extensionDays``
  after it, accepted or ``refused`` (IR6);
- **deletion**: an ``outcome``, ``closedAt``, optionally ``holdReleasedAt``, and the exact
  ``dueAt`` (``null``: never due) (IR6).

Removing a case is refused (``access_case_removed``); changing one is listed and needs the
owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Self

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.insider import InsiderOutcomeKind
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.insider import floors
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.floors import FloorReason, FloorRefusal
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]
Line = Annotated[
    str, StringConstraints(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f\x7f]*$")
]
Days = Annotated[int, Field(ge=0, le=3650)]


def _moment(text: str) -> str:
    """``text`` when it is an ISO moment; a ``ValueError`` is refused with its path."""
    datetime.fromisoformat(text)
    return text


Moment = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$"
    ),
    AfterValidator(_moment),
]
"""A moment with its offset, quoted in the YAML (``"2026-11-16T09:00:00+01:00"``): the safe
reader keeps no YAML 1.1 dates, and the document model takes strings only."""


def at(moment: str) -> datetime:
    return datetime.fromisoformat(moment)


def _at_or_none(moment: str | None) -> datetime | None:
    return None if moment is None else at(moment)


SUITE_NOW = datetime.fromisoformat("2026-11-16T12:00:00+00:00")
"""The fixed "now" of every collection case: the suite never depends on the clock."""
SUBJECT = "user:subject-a"

ACCEPTED_DIFFERS = "accepted_differs"
"""A case expected to pass is refused, or one expected refused passes."""
REFUSAL_DIFFERS = "refusal_differs"
REVIEW_DIFFERS = "review_differs"
DUE_DIFFERS = "due_differs"


class TriggerCase(DocumentModel):
    kind: Slug
    reference: Line = "REF-0001"
    legal_entity: Slug | None = None
    subject_in_trigger: bool = True
    refused: FloorReason | None = None


class RevealCase(DocumentModel):
    days: Annotated[int, Field(ge=1, le=365)]
    readers: Annotated[int, Field(ge=0, le=100)]
    refused: FloorReason | None = None


class CollectionCase(DocumentModel):
    from_days_ago: Days
    to_days_ago: Annotated[int, Field(ge=-365, le=3650)]
    """Negative: a window that ends in the future."""
    refused: FloorReason | None = None


class ReviewCase(DocumentModel):
    opened_at: Moment
    review_at: Moment
    extension_days: Annotated[int, Field(ge=1, le=3650)] | None = None
    refused: FloorReason | None = None

    @model_validator(mode="after")
    def _refusal_of_an_extension(self) -> Self:
        if self.refused is not None and self.extension_days is None:
            msg = "only an extension is refused"
            raise ValueError(msg)
        return self


class DeletionCase(DocumentModel):
    outcome: InsiderOutcomeKind
    closed_at: Moment
    hold_released_at: Moment | None = None
    due_at: Moment | None


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    trigger: TriggerCase | None = None
    reveal: RevealCase | None = None
    collection: CollectionCase | None = None
    review: ReviewCase | None = None
    deletion: DeletionCase | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        kinds = (self.trigger, self.reveal, self.collection, self.review, self.deletion)
        if sum(k is not None for k in kinds) != 1:
            msg = "a case is a trigger, reveal, collection, review or deletion case"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class InsiderSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[InsiderSuite, ...]:
    """Every suite file (``{"triggers": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[InsiderSuite] = []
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
        suites.append(InsiderSuite(parsed.suite, tuple(parsed.cases)))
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
class InsiderCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class InsiderSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[InsiderCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def _expected(found: Sequence[FloorRefusal], refused: FloorReason | None) -> str | None:
    codes = {r.reason for r in found}
    if refused is None:
        return ACCEPTED_DIFFERS if codes else None
    if not codes:
        return ACCEPTED_DIFFERS
    return None if refused in codes else REFUSAL_DIFFERS


def _trigger(compiled: CompiledInsider, case: TriggerCase) -> str | None:
    facts = floors.OpeningFacts(
        trigger_kind=case.kind,
        trigger_reference=case.reference,
        legal_entity_id=case.legal_entity,
        subject_entity_id=SUBJECT,
        trigger_entity_ids=frozenset({SUBJECT}) if case.subject_in_trigger else frozenset(),
    )
    return _expected(floors.opening_floors(compiled, facts), case.refused)


def _reveal(compiled: CompiledInsider, case: RevealCase) -> str | None:
    found = floors.reveal_floors(compiled, duration_days=case.days, reader_count=case.readers)
    return _expected(found, case.refused)


def _collection(compiled: CompiledInsider, case: CollectionCase) -> str | None:
    found = floors.collection_floors(
        compiled,
        window_start=SUITE_NOW - timedelta(days=case.from_days_ago),
        window_end=SUITE_NOW - timedelta(days=case.to_days_ago),
        now=SUITE_NOW,
    )
    return _expected(found, case.refused)


def _review(compiled: CompiledInsider, case: ReviewCase) -> str | None:
    opened_at = at(case.opened_at)
    review_at = floors.review_at(compiled, opened_at)
    if review_at != at(case.review_at):
        return REVIEW_DIFFERS
    if case.extension_days is None:
        return None
    found = floors.extension_floors(
        compiled, opened_at=opened_at, current_review_at=review_at, days=case.extension_days
    )
    return _expected(found, case.refused)


def _deletion(compiled: CompiledInsider, case: DeletionCase) -> str | None:
    due = floors.retention_due(
        compiled,
        case.outcome,
        at(case.closed_at),
        hold_released_at=_at_or_none(case.hold_released_at),
    )
    return None if due == _at_or_none(case.due_at) else DUE_DIFFERS


def _failure(compiled: CompiledInsider, case: CaseDocument) -> str | None:
    """Why ``case`` fails, or ``None``. The model refuses a case of no kind, so the last
    answer only closes the function."""
    if case.trigger is not None:
        return _trigger(compiled, case.trigger)
    if case.reveal is not None:
        return _reveal(compiled, case.reveal)
    if case.collection is not None:
        return _collection(compiled, case.collection)
    if case.review is not None:
        return _review(compiled, case.review)
    if case.deletion is not None:
        return _deletion(compiled, case.deletion)
    return ACCEPTED_DIFFERS


def run_suites(
    compiled: CompiledInsider, suites: Sequence[InsiderSuite], *, pinned_only: bool = False
) -> InsiderSuiteResult:
    passed: list[str] = []
    failures: list[InsiderCaseFailure] = []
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
                failures.append(InsiderCaseFailure(case.id, reason))
    return InsiderSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class InsiderSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[InsiderSuite], candidate: Sequence[InsiderSuite]
) -> InsiderSuiteComparison:
    def cases(suites: Sequence[InsiderSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return InsiderSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
