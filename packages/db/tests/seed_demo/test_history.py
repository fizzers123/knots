"""LV-020: the seed writes the migrated history only; the live demo creates the rest.

History is every work item numbered below SEC-INC-48213 (FW-REQ-31402 and the closed cases
among them, and the three stories below the live start); everything from 48213 on is
created live. Data of a live work item leaves the seed with it.
"""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db.models import Ticket, TicketTag
from vibesoar_db.seed.demo import cases, live, operations, tickets
from vibesoar_db.seed.demo.rows import build

from .conftest import SeededDatabase

ROWS = {table.model.__tablename__: table.rows for table in build()}
TICKET_IDS = {str(r["id"]) for r in ROWS["tickets"]}
LIVE_IDS = {t.id for t in tickets.TICKETS if t.number >= live.LIVE_START}


def test_only_numbers_below_the_live_start_are_seeded() -> None:
    assert {t.id for t in tickets.TICKETS if t.number < 48213} == TICKET_IDS
    assert {"FW-REQ-31402", "SEC-VUL-45518", "SEC-INC-48180", "SEC-INC-48198"} <= TICKET_IDS
    assert "SEC-INC-48213" not in TICKET_IDS
    assert {t.id for t in live.HISTORY} == TICKET_IDS
    assert {t.id for t in live.LIVE} == LIVE_IDS
    assert [t.number for t in live.LIVE] == sorted(t.number for t in live.LIVE)


def test_the_history_incidents_link_the_entities_they_are_about() -> None:
    """FT-094: SEC-INC-48198 names user:u10227 in an ``entityRef``, the link the UEBA risk
    page follows (for readers cleared for ``cid``). The story entities are not seeded: the
    reset's stories plant them (checked in vibesoar_demo_stories)."""
    refs: dict[str, set[str]] = {}
    for row in ROWS["activity_entries"]:
        if isinstance(row["entity_ref"], str):
            refs.setdefault(str(row["ticket_id"]), set()).add(row["entity_ref"])
    assert {"user:u10227", "device:laptop-zh-0322"} <= refs["SEC-INC-48198"]
    assert {"user:u10318", "device:laptop-zh-0359"} <= refs["SEC-INC-48180"]
    seeded = {str(r["id"]) for r in ROWS["entities"]}
    assert not cases.STORY_ENTITY_REFS & seeded


def _ticket_refs(table: str, *columns: str) -> set[str]:
    refs: set[str] = set()
    for row in ROWS[table]:
        for column in columns:
            value = row[column]
            if isinstance(value, str):
                refs.add(value)
            elif isinstance(value, list):
                refs.update(str(v) for v in value)
    return refs


def test_no_seeded_row_points_to_a_live_work_item() -> None:
    """AN-015: the breach records follow their ticket. AN-026: the insider case records
    follow their case, and a trigger is a seeded ticket."""
    references = {
        "tickets": ("parent_id",),
        "ticket_tags": ("ticket_id",),
        "ticket_watchers": ("ticket_id",),
        "ticket_services": ("ticket_id",),
        "ticket_sla_clocks": ("ticket_id",),
        "activity_entries": ("ticket_id",),
        "finding_details": ("ticket_id",),
        "exception_details": ("ticket_id", "covered_ticket_ids"),
        "advisory_applicability": ("ticket_id",),
        "reporting_obligations": ("ticket_id",),
        "report_submissions": ("ticket_id",),
        "provenance": ("request_ticket_id",),
        "signals": ("ticket_id",),
        "breaches": ("ticket_id",),
        "breach_assessment_revisions": ("ticket_id",),
        "breach_drafts": ("ticket_id",),
        "breach_notices": ("ticket_id",),
        "insider_cases": ("ticket_id", "trigger_ticket_id"),
        "insider_reveals": ("case_id",),
    }
    for table, columns in references.items():
        refs = _ticket_refs(table, *columns)
        assert refs <= TICKET_IDS, (table, sorted(refs - TICKET_IDS))
    assert _approval_refs() <= TICKET_IDS


def _approval_refs() -> set[str]:
    """The work items the approvals decide: a ticket's own steps by its id, a breach's
    sign-off by ``<ticket>:<revision>``, a breach draft or notice by the record's id, a
    reveal's steps of an insider case by the reveal's id (AN-026)."""
    records = {
        str(r["id"]): str(r["ticket_id"]) for r in (*ROWS["breach_drafts"], *ROWS["breach_notices"])
    }
    reveals = {str(r["id"]): str(r["case_id"]) for r in ROWS["insider_reveals"]}
    refs: set[str] = set()
    for row in ROWS["approvals"]:
        subject_type = row["subject_type"]
        assert isinstance(subject_type, ApprovalSubjectType)
        subject = str(row["subject_id"])
        if subject_type is ApprovalSubjectType.BREACH_ASSESSMENT:
            refs.add(subject.rsplit(":", 1)[0])
        elif subject_type in {ApprovalSubjectType.BREACH_DRAFT, ApprovalSubjectType.BREACH_NOTICE}:
            refs.add(records[subject])
        elif subject_type is ApprovalSubjectType.INSIDER_REVEAL:
            refs.add(reveals[subject])
        else:
            refs.add(subject)
    return refs


def test_shift_handovers_name_history_only() -> None:
    for row in ROWS["shift_handovers"]:
        items = row["open_items"]
        assert isinstance(items, list)
        for item in items:
            assert isinstance(item, dict)
            assert item["ticketId"] in TICKET_IDS
    assert live.history_handovers()
    assert len(live.history_handovers()) + len(live.live_handovers()) == len(operations.HANDOVERS)


def test_the_live_cases_indicators_come_from_live_ingest() -> None:
    seeded = {str(r["id"]) for r in ROWS["entities"]}
    assert not seeded & {e.id for e in cases.CASE_ENTITIES}
    aliases = {str(r["entity_id"]) for r in ROWS["entity_aliases"]}
    assert aliases <= seeded
    assert {str(r["from_id"]) for r in ROWS["edges"]} | {
        str(r["to_id"]) for r in ROWS["edges"]
    } <= seeded


def test_live_definitions_describe_every_live_work_item() -> None:
    """The definitions are plain JSON, as ``var/live-plan.json`` holds them."""
    items = live.live_items()
    assert [i["ticketId"] for i in items] == [t.id for t in live.LIVE]
    by_id = {str(i["ticketId"]): i for i in items}
    advisory = by_id["SEC-ADV-48251"]
    assert advisory["type"] == "threat_advisory"
    assert advisory["stage"]
    details = advisory["details"]
    assert isinstance(details, dict)
    assert "advisory" in details
    change = by_id["FW-CHG-48245"]
    assert change["parentId"] == "SEC-INC-48243"
    history = change["history"]
    assert isinstance(history, list)
    assert history
    assert isinstance(history[0], dict)
    assert history[0]["action"] == "create"
    json.dumps(items)
    assert live.live_items(exclude=["SEC-RPT-48216"])[0]["ticketId"] != "SEC-RPT-48216"
    people = advisory["people"]
    assert isinstance(people, list)
    assert "vibesoar" not in people
    handovers = live.handover_definitions()
    assert handovers
    assert all(isinstance(h["items"], list) for h in handovers)


def test_the_seed_event_counts_the_history() -> None:
    event = ROWS["outbox"][0]
    payload = event["payload"]
    assert isinstance(payload, dict)
    assert payload["tickets"] == len(TICKET_IDS)
    assert payload["version"] == 3


def test_the_seeded_database_holds_the_tagged_history(demo_db: SeededDatabase) -> None:
    with Session(demo_db.engine) as session:
        ids = set(session.scalars(select(Ticket.id)))
        tagged = set(
            session.scalars(
                select(TicketTag.ticket_id).where(
                    TicketTag.tag_id == live.MIGRATED_HISTORY, TicketTag.added_by.is_(None)
                )
            )
        )
    assert ids == TICKET_IDS
    assert tagged == ids
