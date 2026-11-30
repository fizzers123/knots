"""The guardrails of the ``compliance`` domain, CMP1 to CMP9: one function each, in code.

No document switches one off. The compiler runs every one on the compiled value (the
version is ``invalid`` with the paths), and every process runs them again when it loads a
stored value (G16). Each refusal names a path, a reason code and its guardrail, never a
value from the document.

- **CMP1** ids are unique; a document's id is its name (``duplicate_value``,
  ``document_id_mismatch``);
- **CMP2** every deadline runs from awareness (``deadline_not_anchored``,
  ``submission_ref_order``);
- **CMP3** an offset is at most a year (``offset_too_long``);
- **CMP4** at least one regime applies to incidents (``no_regime_for_incidents``);
- **CMP5** controls in scope map to a capability, and their evidence queries exist
  (``control_without_capability``, ``unknown_evidence_query``);
- **CMP6** a regime for ``data_breach`` tickets has a deadline that runs from
  ``discovered`` itself (``discovered_deadline_missing``; ADR 0028 PD5);
- **CMP7** a statutory rule is never longer than its legal source allows
  (``statutory_over_ceiling``): every rule that states a ceiling (``statutoryCeilings``)
  has an offset from the ceiling's anchor no longer than it, and no weekend extension;
  every statutory rule of a ``data_breach`` regime states its ceiling and names its
  source in ``notes`` (``statutory_ceiling_missing``, ``statutory_source_missing``); and
  the ceilings code knows (``vocabulary.LEGAL_CEILINGS``: GDPR Art. 33(1), 72 hours) are
  never widened, relabelled ``target`` or dropped from a version that has their regime;
- **CMP8** a ``target`` rule is never longer than 30 days (``target_too_long``);
- **CMP9** a rule met by a breach notice (``satisfiedByNotice``, AN-051) belongs to a regime
  for ``data_breach`` tickets only (``notice_rule_not_breach``: only a breach has notices)
  and is a ``target`` (``notice_rule_statutory``: a notice never meets a legal deadline,
  whose late submission needs its reasons).

Why CMP2: a deadline anchored only to ``classified`` has no due time until a person decides
that the regime applies, so an incident nobody classifies would never show a clock. The
law counts from awareness (FINMA, ISG and DORA all do), so every first report has a
``discovered`` offset, and every later report runs from an earlier one's submission.
"""

from collections.abc import Callable, Sequence

from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.vocabulary import (
    LEGAL_CEILINGS,
    MAX_OFFSET,
    MAX_TARGET_HOURS,
    PRIVACY_TYPE,
    REPORTABLE_TYPE,
    framework_document,
    offset_hours,
    regime_document,
    within,
)
from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument
from vibesoar_contracts.compliance import DeadlineKind, DeadlineOffset, DeadlineRule
from vibesoar_contracts.enums import DeadlineAnchor, DurationUnit
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason, path_of

R = RefusalReason
G = DomainGuardrail


def _refusal(document: str, parts: Sequence[str | int], reason: RefusalReason, g: G) -> Refusal:
    return Refusal(path_of(document, list(parts)), reason, domain_guardrail=g)


def _duplicates(values: Sequence[str]) -> list[int]:
    seen: set[str] = set()
    found: list[int] = []
    for index, value in enumerate(values):
        if value in seen:
            found.append(index)
        seen.add(value)
    return found


def unique_ids(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP1: rule, criterion, control and evidence query ids are unique; the id inside a
    document is its name (``regime-<id>``, ``framework-<id>``)."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        document = regime_document(key)
        if regime.id != key:
            found.append(_refusal(document, ["regime", "id"], R.DOCUMENT_ID_MISMATCH, G.CMP1))
        rules = [d.id for d in regime.regime.deadlines]
        found += [
            _refusal(document, ["regime", "deadlines", i, "id"], R.DUPLICATE_VALUE, G.CMP1)
            for i in _duplicates(rules)
        ]
        criteria = [c.id for c in regime.regime.criteria]
        found += [
            _refusal(document, ["regime", "criteria", i, "id"], R.DUPLICATE_VALUE, G.CMP1)
            for i in _duplicates(criteria)
        ]
    for key, framework in compiled.frameworks.items():
        document = framework_document(key)
        if framework.id != key:
            found.append(_refusal(document, ["framework", "id"], R.DOCUMENT_ID_MISMATCH, G.CMP1))
        controls = [c.id for c in framework.framework.controls]
        found += [
            _refusal(document, ["framework", "controls", i, "id"], R.DUPLICATE_VALUE, G.CMP1)
            for i in _duplicates(controls)
        ]
        queries = [q.id for q in framework.evidence_queries]
        found += [
            _refusal(document, ["evidenceQueries", i, "id"], R.DUPLICATE_VALUE, G.CMP1)
            for i in _duplicates(queries)
        ]
    return found


def _anchoring(regime: RegimeDocument, document: str) -> list[Refusal]:
    found: list[Refusal] = []
    anchored: dict[str, bool] = {}
    order = {rule.id: index for index, rule in enumerate(regime.regime.deadlines)}
    for index, rule in enumerate(regime.regime.deadlines):
        runs = False
        for number, offset in enumerate(rule.offsets):
            if offset.anchor is DeadlineAnchor.DISCOVERED:
                runs = True
            elif offset.anchor is DeadlineAnchor.PREVIOUS_SUBMISSION:
                ref = offset.submission_ref
                if ref is None or order.get(ref, index) >= index:
                    found.append(
                        _refusal(
                            document,
                            ["regime", "deadlines", index, "offsets", number, "submissionRef"],
                            R.SUBMISSION_REF_ORDER,
                            G.CMP2,
                        )
                    )
                    continue
                runs = runs or anchored.get(ref, False)
        anchored[rule.id] = runs
        if not runs:
            found.append(
                _refusal(document, ["regime", "deadlines", index], R.DEADLINE_NOT_ANCHORED, G.CMP2)
            )
    return found


def runs_from_awareness(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP2: every rule has a ``discovered`` offset, or runs from the submission of an
    earlier rule that does; a rule never runs from its own or a later rule's submission."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        found += _anchoring(regime, regime_document(key))
    return found


def offsets_bounded(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP3: every offset is at most a year (8784 hours, 366 days or 12 months)."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        for index, rule in enumerate(regime.regime.deadlines):
            for number, offset in enumerate(rule.offsets):
                if offset.amount > MAX_OFFSET[offset.unit]:
                    found.append(
                        _refusal(
                            regime_document(key),
                            ["regime", "deadlines", index, "offsets", number, "amount"],
                            R.OFFSET_TOO_LONG,
                            G.CMP3,
                        )
                    )
    return found


def incidents_reportable(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP4: at least one regime applies to incidents."""
    if any(REPORTABLE_TYPE in r.ticket_types for r in compiled.regimes.values()):
        return []
    return [Refusal("regimes", R.NO_REGIME_FOR_INCIDENTS, domain_guardrail=G.CMP4)]


def _coverage(framework: FrameworkDocument, document: str) -> list[Refusal]:
    found: list[Refusal] = []
    queries = {q.id for q in framework.evidence_queries}
    for index, control in enumerate(framework.framework.controls):
        if not control.out_of_scope and not control.capabilities:
            found.append(
                _refusal(
                    document,
                    ["framework", "controls", index, "capabilities"],
                    R.CONTROL_WITHOUT_CAPABILITY,
                    G.CMP5,
                )
            )
        for number, query in enumerate(control.evidence_queries):
            if query not in queries:
                found.append(
                    _refusal(
                        document,
                        ["framework", "controls", index, "evidenceQueries", number],
                        R.UNKNOWN_EVIDENCE_QUERY,
                        G.CMP5,
                    )
                )
    return found


def controls_covered(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP5: every control in scope maps to at least one capability, and every evidence
    query a control names is defined in its framework."""
    found: list[Refusal] = []
    for key, framework in compiled.frameworks.items():
        found += _coverage(framework, framework_document(key))
    return found


def breach_regimes_discovered(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP6: a regime whose ``ticketTypes`` include ``data_breach`` has at least one rule
    with an offset from ``discovered`` (GDPR Art. 33(1) and the FDPIC count from
    awareness; ADR 0028 PD5)."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        if PRIVACY_TYPE not in regime.ticket_types:
            continue
        if not any(
            o.anchor is DeadlineAnchor.DISCOVERED
            for r in regime.regime.deadlines
            for o in r.offsets
        ):
            found.append(
                _refusal(
                    regime_document(key),
                    ["regime", "deadlines"],
                    R.DISCOVERED_DEADLINE_MISSING,
                    G.CMP6,
                )
            )
    return found


def _rule_within(rule: DeadlineRule, ceiling: DeadlineOffset) -> bool:
    """The rule is never due after its ceiling: the due time is the earliest of its
    offsets, so one offset within the ceiling is enough, unless a weekend extension can
    move it later."""
    return not rule.extend_over_weekends and any(within(o, ceiling) for o in rule.offsets)


def _ceiling_refusals(key: str, regime: RegimeDocument) -> list[Refusal]:
    document = regime_document(key)
    privacy = PRIVACY_TYPE in regime.ticket_types
    found: list[Refusal] = []
    rules = {rule.id for rule in regime.regime.deadlines}
    for (regime_id, rule_id), _ in sorted(LEGAL_CEILINGS.items()):
        if regime_id == key and rule_id not in rules:
            found.append(
                _refusal(document, ["regime", "deadlines"], R.STATUTORY_CEILING_MISSING, G.CMP7)
            )
    for index, rule in enumerate(regime.regime.deadlines):
        ceiling = regime.statutory_ceilings.get(rule.id)
        known = LEGAL_CEILINGS.get((key, rule.id))
        statutory = rule.kind is DeadlineKind.STATUTORY
        if known is not None and not statutory:
            found.append(
                _refusal(
                    document,
                    ["regime", "deadlines", index, "kind"],
                    R.STATUTORY_CEILING_MISSING,
                    G.CMP7,
                )
            )
        if ceiling is None and statutory and (privacy or known is not None):
            found.append(
                _refusal(
                    document, ["statutoryCeilings", rule.id], R.STATUTORY_CEILING_MISSING, G.CMP7
                )
            )
        if statutory and privacy and not regime.notes.get(rule.id):
            found.append(_refusal(document, ["notes", rule.id], R.STATUTORY_SOURCE_MISSING, G.CMP7))
        if ceiling is not None and known is not None and not within(ceiling, known):
            found.append(
                _refusal(document, ["statutoryCeilings", rule.id], R.STATUTORY_OVER_CEILING, G.CMP7)
            )
        if ceiling is not None and not _rule_within(rule, ceiling):
            found.append(
                _refusal(document, ["regime", "deadlines", index], R.STATUTORY_OVER_CEILING, G.CMP7)
            )
    return found


def statutory_within_ceiling(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP7: a statutory rule is never longer than its legal source allows (ADR 0028 PD5).
    Each statutory rule of a ``data_breach`` regime names its source in ``notes`` and its
    ceiling in ``statutoryCeilings``; the ceilings of ``LEGAL_CEILINGS`` hold in code."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        found += _ceiling_refusals(key, regime)
    return found


def _target_too_long(offset: DeadlineOffset) -> bool:
    if offset.unit is DurationUnit.MONTHS:
        return True
    if offset.unit is DurationUnit.DAYS:
        return offset.amount > MAX_TARGET_HOURS // 24
    return offset_hours(offset)[1] > MAX_TARGET_HOURS


def targets_bounded(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP8: every offset of a ``target`` rule is at most 30 days (720 hours or 30 days;
    never months, a month may have 31 days). A bank target reads "as quickly as possible"
    or "without undue delay": a month or more is no such reading."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        for index, rule in enumerate(regime.regime.deadlines):
            if rule.kind is not DeadlineKind.TARGET:
                continue
            for number, offset in enumerate(rule.offsets):
                if _target_too_long(offset):
                    found.append(
                        _refusal(
                            regime_document(key),
                            ["regime", "deadlines", index, "offsets", number, "amount"],
                            R.TARGET_TOO_LONG,
                            G.CMP8,
                        )
                    )
    return found


def notice_rules_bounded(compiled: CompiledCompliance) -> list[Refusal]:
    """CMP9: ``satisfiedByNotice`` only on a ``target`` rule of a regime whose ticket types
    are ``data_breach`` alone. A notice is a breach's (``vibesoar_api.breaches``); on a
    regime for other types the flag would mean nothing, and on a ``statutory`` rule a notice
    sent late would meet a legal deadline without the reasons for the delay."""
    found: list[Refusal] = []
    for key, regime in compiled.regimes.items():
        breach_only = set(regime.ticket_types) == {PRIVACY_TYPE}
        for index, rule in enumerate(regime.regime.deadlines):
            if not rule.satisfied_by_notice:
                continue
            path: list[str | int] = ["regime", "deadlines", index, "satisfiedByNotice"]
            if not breach_only:
                found.append(_refusal(regime_document(key), path, R.NOTICE_RULE_NOT_BREACH, G.CMP9))
            if rule.kind is not DeadlineKind.TARGET:
                found.append(_refusal(regime_document(key), path, R.NOTICE_RULE_STATUTORY, G.CMP9))
    return found


GUARDRAILS: tuple[tuple[DomainGuardrail, Callable[[CompiledCompliance], list[Refusal]]], ...] = (
    (G.CMP1, unique_ids),
    (G.CMP2, runs_from_awareness),
    (G.CMP3, offsets_bounded),
    (G.CMP4, incidents_reportable),
    (G.CMP5, controls_covered),
    (G.CMP6, breach_regimes_discovered),
    (G.CMP7, statutory_within_ceiling),
    (G.CMP8, targets_bounded),
    (G.CMP9, notice_rules_bounded),
)


def check_compiled(compiled: CompiledCompliance) -> list[Refusal]:
    """Every guardrail on ``compiled``: the refusals, empty when it passes."""
    found: list[Refusal] = []
    for _, check in GUARDRAILS:
        found += check(compiled)
    return found
