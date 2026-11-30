"""Signals, suggestions with evidence links, and the human decision."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_compliance import Catalog, DecisionError, Signal, TicketFacts, decide, detect, suggest
from vibesoar_compliance.assessment import pending
from vibesoar_compliance.documents import AtLeast, Rule
from vibesoar_contracts.compliance import AssessmentDecision
from vibesoar_contracts.entities import Entity
from vibesoar_contracts.enums import AssessmentStatus, Classification, Priority

NOW = datetime(2026, 10, 30, 9, tzinfo=UTC)
CID_SHARE = "share:fs-zh01-mandates"


def test_signals_of_sec_inc_48213(facts: TicketFacts) -> None:
    found = detect(facts)
    assert {
        Signal.INCIDENT,
        Signal.PRIORITY_HIGH,
        Signal.MALWARE_EXECUTED,
        Signal.C2_COMMUNICATION,
        Signal.CREDENTIAL_THEFT,
        Signal.PHISHING,
        Signal.VULNERABILITY_EXPLOITED,
        Signal.CID_AFFECTED,
        Signal.CONTAINED,
    } <= set(found)
    assert Signal.PRIORITY_CRITICAL not in found
    assert Signal.EU_ENTITY_AFFECTED not in found
    assert [link.ref for link in found[Signal.C2_COMMUNICATION]] == ["ip:203.0.113.47"]
    assert [link.ref for link in found[Signal.VULNERABILITY_EXPLOITED]] == [
        "vulnerability:cve-2025-0411"
    ]


def test_cid_entities_never_appear_in_evidence(facts: TicketFacts) -> None:
    found = detect(facts)
    refs = [link.ref for links in found.values() for link in links]
    labels = " ".join(link.label for links in found.values() for link in links)
    assert CID_SHARE not in refs
    assert "Muster" not in labels
    assert [link.ref for link in found[Signal.CID_AFFECTED]] == ["SEC-INC-48213"]


def test_finma_suggests_applies_with_evidence(catalog: Catalog, facts: TicketFacts) -> None:
    suggestion = suggest(catalog.regimes["finma"], facts)
    assert suggestion.applies
    assert suggestion.criteria_met == ["successful-attack", "critical-assets"]
    refs = {link.ref for link in suggestion.evidence}
    assert {"ip:203.0.113.47", "vulnerability:cve-2025-0411", "SEC-INC-48213"} <= refs


def test_isg_suggests_leak(catalog: Catalog, facts: TicketFacts) -> None:
    suggestion = suggest(catalog.regimes["ch-isg"], facts)
    assert suggestion.applies
    assert "manipulation-or-leak" in suggestion.criteria_met
    assert "undetected-long" in suggestion.criteria_met
    assert "extortion" not in suggestion.criteria_met, "needs a person"


def test_dora_not_suggested_without_critical_services(catalog: Catalog, facts: TicketFacts) -> None:
    suggestion = suggest(catalog.regimes["dora"], facts)
    assert not suggestion.applies
    assert "data-losses" in suggestion.criteria_met
    assert "critical-services" not in suggestion.criteria_met


def test_dora_suggested_for_critical_eu_service(catalog: Catalog, facts: TicketFacts) -> None:
    payments = Entity.model_validate(
        {
            "id": "application:sepa-gateway",
            "kind": "application",
            "displayName": "SEPA gateway",
            "attributes": {"criticality": "critical", "jurisdiction": "EU"},
        }
    )
    suggestion = suggest(
        catalog.regimes["dora"], replace(facts, entities=[*facts.entities, payments])
    )
    assert suggestion.applies
    assert suggestion.criteria_met[:1] == ["critical-services"]
    assert "geographical-spread" in suggestion.criteria_met


def test_quiet_ticket_suggests_nothing(catalog: Catalog, facts: TicketFacts) -> None:
    quiet = replace(
        facts,
        entities=[],
        edges=[],
        context={},
        state="new",
        priority=Priority.LOW,
        classification=Classification.INTERNAL,
    )
    for doc in catalog.regimes.values():
        suggestion = suggest(doc, quiet)
        assert not suggestion.applies
        assert suggestion.criteria_met == []
        assert suggestion.evidence == []


def test_unknown_entity_classification_counts_as_cid(facts: TicketFacts) -> None:
    odd = Entity.model_validate(
        {
            "id": "user:odd",
            "kind": "user",
            "displayName": "Odd",
            "attributes": {"classification": "x"},
        }
    )
    quiet = replace(facts, entities=[odd], edges=[], classification=Classification.INTERNAL)
    assert Signal.CID_AFFECTED in detect(quiet)


def test_pending_assessment_carries_the_suggestion(catalog: Catalog, facts: TicketFacts) -> None:
    assessment = pending(catalog.regimes["finma"], facts)
    assert assessment.status is AssessmentStatus.PENDING
    assert assessment.decided_by is None
    assert assessment.suggestion is not None
    assert assessment.suggestion.applies


def test_decide_applies(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    decision = AssessmentDecision(
        applies=True,
        criteria_met=["critical-assets", "successful-attack"],
        rationale="Credential stealer reached C2.",
    )
    assessment = decide(doc, decision, suggest(doc, facts), decided_by="avogel", decided_at=NOW)
    assert assessment.status is AssessmentStatus.APPLIES
    assert assessment.criteria_met == ["successful-attack", "critical-assets"], "data order"
    assert (assessment.decided_by, assessment.decided_at) == ("avogel", NOW)
    assert assessment.suggestion is not None


def test_decide_not_applicable_may_overrule_the_suggestion(
    catalog: Catalog, facts: TicketFacts
) -> None:
    doc = catalog.regimes["finma"]
    decision = AssessmentDecision(applies=False, rationale="Test system only.")
    assessment = decide(doc, decision, suggest(doc, facts), decided_by="avogel", decided_at=NOW)
    assert assessment.status is AssessmentStatus.NOT_APPLICABLE
    assert assessment.suggestion is not None
    assert assessment.suggestion.applies


def test_decide_rejects_unknown_criteria(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    decision = AssessmentDecision(applies=True, criteria_met=["major"], rationale="x")
    with pytest.raises(DecisionError, match="unknown criteria: major") as error:
        decide(doc, decision, suggest(doc, facts), decided_by="avogel", decided_at=NOW)
    assert error.value.field == "criteriaMet"


def test_decide_applies_needs_a_criterion(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    decision = AssessmentDecision(applies=True, rationale="Because.")
    with pytest.raises(DecisionError, match="names a criterion"):
        decide(doc, decision, suggest(doc, facts), decided_by="avogel", decided_at=NOW)


def test_decision_needs_a_rationale() -> None:
    with pytest.raises(ValidationError):
        AssessmentDecision.model_validate({"applies": False, "rationale": ""})


def test_rule_logic() -> None:
    rule = Rule(all_of=["a"], any_of=["b", "c"], at_least=AtLeast(count=2, of=["d", "e", "f"]))
    assert rule.holds({"a", "b", "d", "e"})
    assert not rule.holds({"b", "d", "e"}), "allOf"
    assert not rule.holds({"a", "d", "e"}), "anyOf"
    assert not rule.holds({"a", "c", "d"}), "atLeast"
    with pytest.raises(ValidationError, match="needs allOf"):
        Rule()
    with pytest.raises(ValidationError, match="never hold"):
        AtLeast(count=3, of=["a", "a", "b"])
