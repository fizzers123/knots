"""The bank's connectors suite (``config/connectors/tests/*.yaml``) and its runner (FT-061).

Each case pins one fact the bank relies on, in its own words:

- an **instance** case: ``instance`` (a connector id) exists in the version, and, where
  named, its ``endpoint`` (``deployment:mock-world`` or the URL without ``https://``), its
  ``tenant`` and whether it is ``enabled``;
- a **provider** case: ``capability``, ``step`` and the ``provider`` that does it.

A case never names a secret reference: which reference a slot maps to is the guardrails'
(CON1) and the impact report's (a changed one is ``wider``), not something to pin in
content. Removing a case is refused (``access_case_removed``, CF-T4); changing one is
listed and needs the owner approval. Results name case ids and reason codes, never values.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.config import MAX_CASES
from vibesoar_contracts.enums import Capability, Step
from vibesoar_contracts.ids import ConnectorId
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.schema import StepProviderId, Tenant, Text
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, validate
from vibesoar_policy.config.yaml_safe import read_yaml

CaseIdText = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
SuiteName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
_SUITE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
Why = Annotated[str, StringConstraints(min_length=1, max_length=500)]

INSTANCE_MISSING = "instance_missing"
ENDPOINT_CHANGED = "endpoint_changed"
TENANT_CHANGED = "tenant_changed"
ENABLED_CHANGED = "enabled_changed"
PROVIDER_CHANGED = "provider_changed"


class CaseDocument(DocumentModel):
    id: CaseIdText
    why: Why | None = None
    pinned: bool = False
    instance: ConnectorId | None = None
    endpoint: Text | None = None
    tenant: Tenant | None = None
    enabled: bool | None = None
    capability: Capability | None = None
    step: Step | None = None
    provider: StepProviderId | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        instance = self.instance is not None
        provider = self.capability is not None
        if instance == provider:
            msg = "a case is an instance or a provider case"
            raise ValueError(msg)
        if instance and (self.step is not None or self.provider is not None):
            msg = "an instance case names no step or provider"
            raise ValueError(msg)
        if provider and (
            self.step is None
            or self.provider is None
            or self.endpoint is not None
            or self.tenant is not None
            or self.enabled is not None
        ):
            msg = "a provider case names a capability, a step and a provider only"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteName
    why: Why
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class ConnectorsSuite:
    name: str
    cases: tuple[CaseDocument, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[ConnectorsSuite, ...]:
    """Every suite file (``{"instances": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[ConnectorsSuite] = []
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
        suites.append(ConnectorsSuite(parsed.suite, tuple(parsed.cases)))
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
class ConnectorsCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class ConnectorsSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[ConnectorsCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def _failure(compiled: CompiledConnectors, case: CaseDocument) -> str | None:
    if case.capability is not None and case.step is not None:
        found = compiled.provider_for(case.capability, case.step)
        return None if found == case.provider else PROVIDER_CHANGED
    instance = None if case.instance is None else compiled.instance(case.instance)
    if instance is None:
        return INSTANCE_MISSING
    if case.endpoint is not None and instance.endpoint.label != case.endpoint.rstrip("/"):
        return ENDPOINT_CHANGED
    if case.tenant is not None and instance.tenant != case.tenant:
        return TENANT_CHANGED
    if case.enabled is not None and instance.enabled is not case.enabled:
        return ENABLED_CHANGED
    return None


def run_suites(
    compiled: CompiledConnectors, suites: Sequence[ConnectorsSuite], *, pinned_only: bool = False
) -> ConnectorsSuiteResult:
    passed: list[str] = []
    failures: list[ConnectorsCaseFailure] = []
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
                failures.append(ConnectorsCaseFailure(case.id, reason))
    return ConnectorsSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class ConnectorsSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[ConnectorsSuite], candidate: Sequence[ConnectorsSuite]
) -> ConnectorsSuiteComparison:
    def cases(suites: Sequence[ConnectorsSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return ConnectorsSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
