"""The lint facts of one version for its promotion gate, and the version's report.

:func:`lint_facts` is what every gate's facts builder calls (the notebook, flow and
connector life cycles): the findings of the content items the version is made of now
under the **promotion** rule set (KNOTS's and the bank's), and the version's waivers. It
fails closed: unreadable content (``inputs is None``), an unreadable bank rule set
(``BankRulesUnavailableError``: the ``lint`` domain of AN-074 has no loaded version) or a
stored result that does not read give facts with ``available=False``. The gate refuses
``lint_config_unavailable`` for the bank's rules and ``lint_unavailable`` otherwise.

:func:`report` is the ``get*Lint`` answer: the same findings with the fix each names, the
waiver that lifts each one now, and every waiver request and decision of the version.
Without the bank's rules it shows KNOTS's findings with the note ``bank_rules_unavailable``.
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.content_lint import store, waivers
from vibesoar_api.content_lint.engine import LintInput
from vibesoar_api.content_lint.rules import (
    ActiveRules,
    BankRulesUnavailableError,
    display_rules,
    promotion_rules,
)
from vibesoar_contracts.lint import (
    MAX_FINDINGS,
    LintFinding,
    LintReport,
    LintSeverity,
    LintSubjectKind,
)
from vibesoar_db import models as db
from vibesoar_policy.lint import LintFacts, LintFindingFacts, waiver_counts


@dataclass(frozen=True)
class Evaluated:
    """The facts of a version and what they were made from."""

    facts: LintFacts
    rules: ActiveRules | None
    stored: tuple[store.Stored, ...]
    rows: tuple[db.LintWaiver, ...]


def finding_facts(stored: Sequence[store.Stored]) -> tuple[LintFindingFacts, ...]:
    return tuple(
        LintFindingFacts(
            content_sha256=f.content_sha256,
            rule_id=f.rule_id,
            location=f.location,
            blocking=f.severity is LintSeverity.BLOCKING,
            waivable=f.waivable,
        )
        for s in stored
        for f in s.findings
    )


async def evaluate(
    session: AsyncSession,
    *,
    version_ref: str,
    inputs: Sequence[LintInput] | None,
    now: datetime,
    rules: ActiveRules | None = None,
) -> Evaluated:
    """The version's lint under ``rules`` (default: the promotion rule set)."""
    found_rows = tuple(await waivers.rows(session, version_ref))
    known = waivers.all_facts(found_rows)
    closed = LintFacts(version_ref=version_ref, evaluated_at=now, waivers=known, available=False)
    if rules is None:
        try:
            rules = promotion_rules()
        except BankRulesUnavailableError:
            refused = replace(closed, bank_rules_unavailable=True)
            return Evaluated(refused, None, (), found_rows)
    if inputs is None:
        return Evaluated(closed, rules, (), found_rows)
    stored = await store.findings_for(session, inputs, rules, now)
    if stored is None:
        return Evaluated(closed, rules, (), found_rows)
    facts = LintFacts(
        version_ref=version_ref,
        evaluated_at=now,
        content_hashes=frozenset(i.sha256 for i in inputs),
        findings=finding_facts(stored),
        waivers=known,
    )
    return Evaluated(facts, rules, tuple(stored), found_rows)


async def lint_facts(
    session: AsyncSession,
    *,
    version_ref: str,
    inputs: Sequence[LintInput] | None,
    now: datetime,
) -> LintFacts:
    return (await evaluate(session, version_ref=version_ref, inputs=inputs, now=now)).facts


async def report(
    session: AsyncSession,
    *,
    subject_kind: LintSubjectKind,
    subject_id: str,
    version: int,
    version_ref: str,
    inputs: Sequence[LintInput] | None,
    now: datetime,
    excluded: frozenset[str],
    in_test: bool,
) -> LintReport:
    """The lint report of one version. When the bank's rules are unavailable, the report
    shows KNOTS's own rules, with their note."""
    found = await evaluate(session, version_ref=version_ref, inputs=inputs, now=now)
    note: str | None = None
    bank_rules_unavailable = found.rules is None
    if bank_rules_unavailable:
        shown = display_rules()
        note = shown.note
        found_display = await evaluate(
            session, version_ref=version_ref, inputs=inputs, now=now, rules=shown
        )
        stored, facts = found_display.stored, found.facts
    else:
        stored, facts = found.stored, found.facts
    counting = [w for w in facts.waivers if waiver_counts(facts, w, excluded)]
    findings: list[LintFinding] = []
    blocking = warnings = 0
    for item in stored:
        for finding in item.findings:
            waiver = None
            if finding.severity is LintSeverity.BLOCKING and finding.waivable and facts.available:
                key = (finding.content_sha256, finding.rule_id, finding.location)
                waiver = next((w for w in counting if w.key == key), None)
            if finding.severity is LintSeverity.WARNING:
                warnings += 1
            elif waiver is None:
                blocking += 1
            findings.append(
                finding.model_copy(
                    update={"waiver_id": None if waiver is None else waiver.waiver_id}
                )
            )
    return LintReport(
        subject_kind=subject_kind,
        subject_id=subject_id,
        version=version,
        rules_sha256=None if found.rules is None else found.rules.sha256,
        available=facts.available,
        note=note,
        ruff_ran=bool(stored) and all(s.ruff_ran for s in stored),
        blocking=blocking,
        warnings=warnings,
        findings=findings[:MAX_FINDINGS],
        waivers=[waivers.view(r, facts) for r in found.rows],
        can_waive=in_test and facts.available,
    )


__all__ = ["Evaluated", "evaluate", "finding_facts", "lint_facts", "report"]
