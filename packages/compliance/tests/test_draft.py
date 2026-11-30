"""Report drafts: IOCs, root cause and measures, and no client identifying data."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from vibesoar_compliance import (
    Anchors,
    Catalog,
    DraftError,
    TicketFacts,
    build_draft,
    compute_deadlines,
    decide,
    suggest,
)
from vibesoar_compliance.assessment import pending
from vibesoar_compliance.draft import CID_REMOVED, REMOVED, scrub
from vibesoar_contracts.compliance import Assessment, AssessmentDecision, ReportDraft
from vibesoar_contracts.entities import Entity
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.tickets import MAX_MARKDOWN

NOW = datetime(2026, 10, 30, 9, tzinfo=UTC)
STEALER = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713"
ZIP = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
CLIENT_IDENTIFYING = (
    "Example Muster",
    "CL-000-0042",
    "Mandate files",
    "fs-zh01-mandates",
)
PERSONAL = (
    "Julia Meier",
    "Marco Steiner",
    "jmeier",
    "msteiner",
    "@privatbank.example",
    "S-1-5-21",
    "CN=",
    "0d01c3f1",
)


def _decided(catalog: Catalog, facts: TicketFacts, regime: str = "finma") -> Assessment:
    doc = catalog.regimes[regime]
    decision = AssessmentDecision(
        applies=True,
        criteria_met=["successful-attack"],
        rationale="Credential stealer reached C2; Julia Meier's laptop isolated.",
    )
    return decide(doc, decision, suggest(doc, facts), decided_by="avogel", decided_at=NOW)


def _draft(catalog: Catalog, facts: TicketFacts, rule: str = "initial") -> ReportDraft:
    doc = catalog.regimes["finma"]
    deadlines = compute_deadlines(doc, Anchors(discovered_at=facts.discovered))
    deadline = next(d for d in deadlines if d.rule_id == rule)
    return build_draft(doc, rule, facts, _decided(catalog, facts), deadline, classified_at=NOW)


def test_draft_for_sec_inc_48213_contains_iocs(catalog: Catalog, facts: TicketFacts) -> None:
    text = _draft(catalog, facts).text_md
    for ioc in (
        "203.0.113.47",
        "update-check.example",
        "invoices-portal.example",
        STEALER,
        ZIP,
        "billing@invoices-portal.example",
        "203.0.113.25",
    ):
        assert ioc in text, ioc
    assert "## Indicators of compromise" in text
    assert "VaultLeech" in text
    assert "198.51.100.10" not in text, "the internal proxy is no indicator"


def test_draft_for_sec_inc_48213_contains_root_cause(catalog: Catalog, facts: TicketFacts) -> None:
    text = _draft(catalog, facts).text_md
    root_cause = text.split("## Root cause", 1)[1].split("## Measures taken", 1)[0]
    assert "phishing mail from billing@invoices-portal.example" in root_cause
    assert "CVE-2025-0411" in root_cause
    assert "LAPTOP-ZH-0412" in root_cause
    assert "fixed in version 24.09" in root_cause
    assert "fw-zh-01 #88" in root_cause


def test_draft_for_sec_inc_48213_contains_measures(catalog: Catalog, facts: TicketFacts) -> None:
    text = _draft(catalog, facts).text_md
    taken = text.split("## Measures taken", 1)[1].split("## Measures planned", 1)[0]
    planned = text.split("## Measures planned", 1)[1].split("## To be completed", 1)[0]
    assert "Device isolated by EDR: LAPTOP-ZH-0412" in taken
    assert "Endpoint isolate on LAPTOP-ZH-0412" in taken
    assert "Identity reset password on 1 user account(s)" in taken
    assert "Incident state: contained" in taken
    assert "Firewall block ioc on 203.0.113.47 (waiting for approval)" in planned
    assert "to version 24.09" in planned


def test_draft_for_sec_inc_48213_has_no_client_identifying_data(
    catalog: Catalog, facts: TicketFacts
) -> None:
    draft = _draft(catalog, facts)
    assert draft.cid_removed
    for value in (*CLIENT_IDENTIFYING, *PERSONAL):
        assert value.lower() not in draft.text_md.lower(), value
    assert "User accounts: 2 (Client Advisory, Finance). Names withheld." in draft.text_md
    assert REMOVED in draft.text_md, "the name in the rationale was scrubbed"


def test_draft_header_and_disclaimer(catalog: Catalog, facts: TicketFacts) -> None:
    text = _draft(catalog, facts).text_md
    assert text.startswith("# FINMA Guidance 05/2020 cyber attack report: Initial report (draft)")
    assert "Decision support, not legal advice." in text
    assert "KNOTS never submits reports" in text
    assert "| Due | 2026-10-28 07:42 UTC |" in text
    assert "| Internal reference | SEC-INC-48213 |" in text
    assert "| Classified as reportable | 2026-10-30 09:00 UTC |" in text
    assert "Credential stealer on LAPTOP-ZH-0412" in text


def test_full_report_uses_its_own_rule(catalog: Catalog, facts: TicketFacts) -> None:
    draft = _draft(catalog, facts, rule="full")
    assert draft.rule_id == "full"
    assert "| Due | 2026-10-30 07:42 UTC |" in draft.text_md


def test_cid_ticket_leaves_out_title_and_rationale(catalog: Catalog, facts: TicketFacts) -> None:
    cid = replace(
        facts,
        classification=Classification.CID,
        title="Client Example Muster lost his mandate files",
    )
    text = _draft(catalog, cid).text_md
    assert CID_REMOVED in text
    assert "Muster" not in text
    assert "Rationale" not in text


def test_title_in_cid_fields_is_left_out(catalog: Catalog, facts: TicketFacts) -> None:
    text = _draft(catalog, replace(facts, cid_fields=["title"])).text_md
    assert "Credential stealer on LAPTOP-ZH-0412, contained" not in text
    assert CID_REMOVED in text


def test_pending_draft_names_the_suggestion(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    draft = build_draft(doc, "initial", facts, pending(doc, facts), None, classified_at=None)
    assert "pending, no decision recorded yet" in draft.text_md
    assert "| Due | not yet known |" in draft.text_md
    assert "| Classified as reportable | not yet decided |" in draft.text_md


def test_unknown_rule(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    with pytest.raises(DraftError, match="no deadline rule"):
        build_draft(doc, "final", facts, pending(doc, facts), None, classified_at=None)


def test_empty_graph_asks_the_officer(catalog: Catalog, facts: TicketFacts) -> None:
    doc = catalog.regimes["finma"]
    empty = replace(facts, entities=[], edges=[], measures=[], context={}, state="new")
    text = build_draft(doc, "initial", empty, pending(doc, empty), None, classified_at=None).text_md
    assert "- None identified yet." in text
    assert "Not yet established. To be completed." in text
    assert "None recorded yet." in text


def test_markdown_in_data_is_escaped(catalog: Catalog, facts: TicketFacts) -> None:
    evil = Entity.model_validate(
        {
            "id": "domain:evil.example",
            "kind": "domain",
            "displayName": "evil.example <script>|[x](javascript:1)",
            "attributes": {"labels": ["c2"]},
        }
    )
    text = _draft(catalog, replace(facts, entities=[*facts.entities, evil])).text_md
    assert "<script>" not in text
    assert "\\<script\\>" in text
    assert "\\[x\\]" in text


def test_long_drafts_stay_within_the_contract_limit(catalog: Catalog, facts: TicketFacts) -> None:
    many = [
        Entity.model_validate(
            {
                "id": f"domain:c2-{i}.example",
                "kind": "domain",
                "displayName": f"c2-{i}.example",
                "attributes": {"labels": ["c2"] * 3, "malwareFamily": f"Family{i}" * 20},
            }
        )
        for i in range(400)
    ]
    draft = _draft(catalog, replace(facts, entities=[*facts.entities, *many]))
    assert len(draft.text_md) <= MAX_MARKDOWN
    assert "and 0 more" not in draft.text_md


def test_scrub() -> None:
    text = "Mail to jane@corp.example from billing@bad.example; ask Jane Doe (jdoe), not jdoex."
    out = scrub(text, ["Jane Doe", "jdoe"], {"billing@bad.example"})
    assert out == (
        f"Mail to {REMOVED} from billing@bad.example; ask {REMOVED} ({REMOVED}), not jdoex."
    )
