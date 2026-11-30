"""The bank's lint suite (``config/lint/tests/*.yaml``) and its runner (AN-074).

Each case is a piece of content (a notebook, a legacy flow or a script, as a rule's
examples are written) and the bank rules it must find (``expect.findings``) or must not
find (``expect.absent``). The case runs through the content lint, the KNOTS rules and the
version's bank rules together, exactly as sync and promotion run them. A case fails with
``finding_missing`` or ``finding_unexpected``.

Removing a case is refused (``access_case_removed``); changing one is listed and needs the
owner approval (CF-T4). Results name case ids and reason codes, never content.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from knots.lint import lint_sample

from vibesoar_contracts.lint_rules import LintCase, LintSuiteDocument
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.lint.compiled import CompiledLint, sample_of
from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason
from vibesoar_policy.config.schema import validate
from vibesoar_policy.config.yaml_safe import read_yaml

_SUITE_FILE: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
FINDING_MISSING: Final = "finding_missing"
FINDING_UNEXPECTED: Final = "finding_unexpected"


@dataclass(frozen=True)
class LintSuite:
    name: str
    cases: tuple[LintCase, ...]


def load_suites(files: Mapping[str, bytes]) -> tuple[LintSuite, ...]:
    """Every suite file (``{"rules": <bytes>}``); a case id at most once overall."""
    refusals: list[Refusal] = []
    suites: list[LintSuite] = []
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
        parsed = validate(LintSuiteDocument, document, data)
        if isinstance(parsed, list):
            refusals.extend(parsed)
            continue
        suites.append(LintSuite(parsed.suite, tuple(parsed.cases)))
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
class LintCaseFailure:
    case_id: str
    reason: str


@dataclass(frozen=True)
class LintSuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[LintCaseFailure, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failures


def case_failure(compiled: CompiledLint, case: LintCase) -> str | None:
    found = {f.rule_id for f in lint_sample(sample_of(case.content), compiled.rule_set)}
    if not set(case.expect.findings) <= found:
        return FINDING_MISSING
    if set(case.expect.absent) & found:
        return FINDING_UNEXPECTED
    return None


def run_suites(
    compiled: CompiledLint, suites: Sequence[LintSuite], *, pinned_only: bool = False
) -> LintSuiteResult:
    passed: list[str] = []
    failures: list[LintCaseFailure] = []
    total = 0
    for suite in suites:
        for case in suite.cases:
            if pinned_only and not case.pinned:
                continue
            total += 1
            reason = case_failure(compiled, case)
            if reason is None:
                passed.append(case.id)
            else:
                failures.append(LintCaseFailure(case.id, reason))
    return LintSuiteResult(total, tuple(passed), tuple(failures))


@dataclass(frozen=True)
class LintSuiteComparison:
    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[LintSuite], candidate: Sequence[LintSuite]
) -> LintSuiteComparison:
    def cases(suites: Sequence[LintSuite]) -> dict[str, str]:
        return {case.id: case.model_dump_json(exclude={"why"}) for s in suites for case in s.cases}

    before, after = cases(prod), cases(candidate)
    return LintSuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(
            sorted(c for c in set(before) & set(after) if before[c] != after[c])
        ),
    )
