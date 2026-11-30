"""The bank's response suite (``config/response/tests/*.yaml``) and its runner (FT-031).

Each case names one playbook and pins what the bank relies on:

- ``values``: the configured values the version gives that playbook (each key named
  must be there with that value; ``value_changed`` / ``values_missing`` otherwise);
- or ``refusal``: the version gives it no values (``playbook_config_missing``) or values
  for another playbook version (``playbook_config_version_mismatch``);
- ``preview`` (optional): a synthetic ticket and inputs, and what the dry run of the
  playbook shows under the version: ready or not, the approvals, and per step whether it
  runs, its blast-radius limit and its approvals. The previews need the playbook and the
  action catalog, so the worker runs them (``vibesoar_worker.playbooks.suite``); they are
  the evidence that waives the shadow evaluation of this domain (ADR 0025 S6).

Removing a case is refused (``access_case_removed``, CF-T4); changing one is listed and
needs the owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.ids import FieldName, Slug
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.response.compiled import CompiledResponse, ConfigValue
from vibesoar_policy.config.response.schema import Value
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]
State = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z_]{1,31}$")]

VALUES_MISSING = "values_missing"
VALUE_CHANGED = "value_changed"
REFUSAL_CHANGED = "refusal_changed"
PLAYBOOK_CONFIG_MISSING = "playbook_config_missing"
PLAYBOOK_CONFIG_VERSION_MISMATCH = "playbook_config_version_mismatch"


class TicketDocument(DocumentModel):
    """A synthetic ticket: only the fields a playbook may read (``TICKET_FIELDS``)."""

    id: Annotated[str, StringConstraints(pattern=r"^(SEC|FW|ACC|SVC)-[A-Z]{3}-[0-9]{4,9}$")]
    type: TicketType
    priority: Priority
    classification: Classification
    state: State


class StepExpectation(DocumentModel):
    step_id: Slug
    will_run: bool | None = None
    blast_radius_limit: int | None = Field(default=None, ge=1)
    approvals_needed: int | None = Field(default=None, ge=0)
    has_error: bool | None = None


class PreviewExpectation(DocumentModel):
    ticket: TicketDocument
    inputs: dict[FieldName, Value] = Field(default_factory=dict)
    ready: bool
    approvals_needed: int | None = Field(default=None, ge=0)
    steps: list[StepExpectation] = Field(default_factory=list, max_length=100)


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    playbook_id: Slug
    playbook_version: int = Field(ge=1)
    values: dict[FieldName, Value] | None = None
    refusal: Literal["playbook_config_missing", "playbook_config_version_mismatch"] | None = None
    preview: PreviewExpectation | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        if self.refusal is not None and (self.values is not None or self.preview is not None):
            msg = "a refusal case names no values and no preview"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class ResponseSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[ResponseSuite, ...]:
    """Every suite file (``{"shipped-playbooks": <bytes>}``); a case id at most once."""
    refusals: list[Refusal] = []
    suites: list[ResponseSuite] = []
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
        suites.append(ResponseSuite(parsed.suite, tuple(parsed.cases)))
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
class ResponseCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class ResponseSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[ResponseCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def _same(expected: object, found: ConfigValue) -> bool:
    if isinstance(found, tuple):
        return isinstance(expected, list) and tuple(expected) == found
    return type(expected) is type(found) and expected == found


def resolution(compiled: CompiledResponse, playbook_id: str, playbook_version: int) -> str | None:
    """``None`` when the version has values for the playbook and version, else the
    refusal a run would get (without the playbook's own schema, which is the worker's)."""
    values = compiled.values_for(playbook_id)
    if values is None:
        return PLAYBOOK_CONFIG_MISSING
    if values.playbook_version != playbook_version:
        return PLAYBOOK_CONFIG_VERSION_MISMATCH
    return None


def _failure(compiled: CompiledResponse, case: CaseDocument) -> str | None:
    """Why ``case`` fails, or ``None``. Once :func:`resolution` found values, the second
    ``values is None`` never holds; it stays for the type checker."""
    found = resolution(compiled, case.playbook_id, case.playbook_version)
    if case.refusal is not None:
        return None if found == case.refusal else REFUSAL_CHANGED
    if found is not None:
        return VALUES_MISSING
    values = compiled.values_for(case.playbook_id)
    if values is None:
        return VALUES_MISSING
    for key, expected in (case.values or {}).items():
        if key not in values.values or not _same(expected, values.values[key]):
            return VALUE_CHANGED
    return None


def run_suites(
    compiled: CompiledResponse, suites: Sequence[ResponseSuite], *, pinned_only: bool = False
) -> ResponseSuiteResult:
    passed: list[str] = []
    failures: list[ResponseCaseFailure] = []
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
                failures.append(ResponseCaseFailure(case.id, reason))
    return ResponseSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class ResponseSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[ResponseSuite], candidate: Sequence[ResponseSuite]
) -> ResponseSuiteComparison:
    def cases(suites: Sequence[ResponseSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return ResponseSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
