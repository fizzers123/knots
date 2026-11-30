"""Assessment: a suggestion with evidence, then a human decision.

Decision support, not legal advice. KNOTS suggests which criteria look met; only the
person's decision (``decide``) sets the status, and only that starts the ``classified``
clock.
"""

from datetime import datetime

from vibesoar_compliance.documents import RegimeDocument
from vibesoar_compliance.facts import TicketFacts
from vibesoar_compliance.signals import present_signals
from vibesoar_contracts.compliance import (
    Assessment,
    AssessmentDecision,
    AssessmentSuggestion,
    EvidenceLink,
)
from vibesoar_contracts.enums import AssessmentStatus

MAX_EVIDENCE = 50


class DecisionError(ValueError):
    """The decision does not fit the regime. ``field`` is the offending JSON field."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def suggest(doc: RegimeDocument, facts: TicketFacts) -> AssessmentSuggestion:
    found = present_signals(facts)
    present = set(found)
    met: list[str] = []
    evidence: list[EvidenceLink] = []
    for criterion in doc.regime.criteria:
        rule = doc.criteria_signals.get(criterion.id)
        if rule is None or not rule.holds(present):
            continue
        met.append(criterion.id)
        for signal in found:
            if signal not in rule.names():
                continue
            for link in found[signal]:
                if len(evidence) < MAX_EVIDENCE and link not in evidence:
                    evidence.append(link)
    applies = doc.suggest_applies.holds(set(met)) if doc.suggest_applies is not None else bool(met)
    return AssessmentSuggestion(applies=applies, criteria_met=met, evidence=evidence)


def pending(doc: RegimeDocument, facts: TicketFacts) -> Assessment:
    return Assessment(status=AssessmentStatus.PENDING, suggestion=suggest(doc, facts))


def decide(
    doc: RegimeDocument,
    decision: AssessmentDecision,
    suggestion: AssessmentSuggestion,
    *,
    decided_by: str,
    decided_at: datetime,
) -> Assessment:
    """The recorded assessment. Raises ``DecisionError`` for criteria the regime lacks.

    ``applies`` needs at least one criterion, so every positive decision says why.
    """
    known = doc.criteria_ids()
    unknown = sorted(set(decision.criteria_met) - known)
    if unknown:
        raise DecisionError("criteriaMet", f"unknown criteria: {', '.join(unknown)}")
    if decision.applies and not decision.criteria_met:
        raise DecisionError("criteriaMet", "a decision that the regime applies names a criterion")
    ordered = [c.id for c in doc.regime.criteria if c.id in set(decision.criteria_met)]
    return Assessment(
        status=AssessmentStatus.APPLIES if decision.applies else AssessmentStatus.NOT_APPLICABLE,
        criteria_met=ordered,
        suggestion=suggestion,
        decided_by=decided_by,
        decided_at=decided_at,
        rationale=decision.rationale,
    )
