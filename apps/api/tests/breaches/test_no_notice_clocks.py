"""AN-059: the data-subject clocks in the compliance views, as the closure counts them.

A breach whose signed-off assessment decides that the persons concerned are not informed
(``subjectInformationNeeded`` ``no``, or ``dispensed`` on a ground) shows its data-subject
clock (the rule the regime data marks ``satisfiedByNotice``: ``fadp-art24:subjects`` in
compliance demo version 3) as **not required**, with the decision, its ground, the revision
and the DPO who signed it off: in the obligation, the overview (the DPO's dashboard), the
register and the export. A notice recorded as sent **meets** the clock at its ``sentAt``,
late when that is after the due time. The regulator clocks are unchanged. Nothing is stored:
a later revision lapses the dispensation and the clock runs again with the same due time.
"""

import csv
import io
import json
from collections.abc import Iterator
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_contracts.breaches import BreachAssessment, BreachRegisterEntry
from vibesoar_contracts.compliance import (
    ComputedDeadline,
    DeadlineDispensation,
    DeadlineOverviewItem,
    ReportingObligation,
)
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent
from vibesoar_policy import ticket_view
from vibesoar_policy.model import Actor, Resource, ResourceKind

from . import helpers as h
from .conftest import NOW, Caller, outbox_count, outbox_since
from .test_closure import decide, fadp_reported
from .test_notice_clocks import compliance_v2_only

__all__ = ["compliance_v2_only"]
"""The session fixture, shared with test_notice_clocks."""

NOT_NEEDED: dict[str, object] = {"subjectInformationNeeded": "no"}
DISPENSED: dict[str, object] = {
    "subjectInformationNeeded": "dispensed",
    "subjectInformationGround": "public_announcement",
}
LATER = NOW + timedelta(days=10)
"""After the due time of every clock of these breaches."""


async def obligations(client: httpx.AsyncClient, ticket: str) -> dict[str, ReportingObligation]:
    response = await client.get(f"/tickets/{ticket}/reporting")
    assert response.status_code == 200, response.text
    found = [ReportingObligation.model_validate(o) for o in response.json()]
    return {o.regime_id: o for o in found}


async def clock(
    client: httpx.AsyncClient, ticket: str, regime: str = "fadp-art24", rule: str = "subjects"
) -> ComputedDeadline:
    (found,) = [
        d for d in (await obligations(client, ticket))[regime].deadlines if d.rule_id == rule
    ]
    return found


async def overview(client: httpx.AsyncClient, ticket: str) -> dict[str, DeadlineOverviewItem]:
    response = await client.get("/reporting/deadlines")
    assert response.status_code == 200, response.text
    items = [DeadlineOverviewItem.model_validate(i) for i in response.json()]
    return {f"{i.regime_id}:{i.rule_id}": i for i in items if i.ticket_id == ticket}


async def register_entry(client: httpx.AsyncClient, ticket: str) -> BreachRegisterEntry:
    response = await client.get("/breaches/register")
    assert response.status_code == 200, response.text
    (entry,) = [e for e in response.json()["items"] if e["ticketId"] == ticket]
    return BreachRegisterEntry.model_validate(entry)


def register_clock(
    entry: BreachRegisterEntry, regime: str = "fadp-art24", rule: str = "subjects"
) -> dict[str, object]:
    (obligation,) = [o for o in entry.obligations if o.regime_id == regime]
    (deadline,) = [d for d in obligation.deadlines if d.rule_id == rule]
    return deadline.model_dump(mode="json", by_alias=True, exclude_none=True)


def dispensation(information: dict[str, object], signed: datetime) -> DeadlineDispensation:
    return DeadlineDispensation.model_validate(
        {
            "subjectInformation": information["subjectInformationNeeded"],
            "ground": information.get("subjectInformationGround"),
            "revision": 1,
            "decidedBy": "dpo-ch-2",
            "decidedAt": signed.isoformat(),
        }
    )


async def signed_with(
    client: httpx.AsyncClient, caller: Caller, information: dict[str, object]
) -> BreachAssessment:
    """A CH breach signed off with ``information``, the FADP decided as applying, still in
    ``signed_off`` (its assessment can change: a reversal)."""
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, h.content(**information))
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    assert (await h.decide_sign_off(client, caller, ticket, assessed.sha256)).status_code == 200
    caller.use("dpo-ch-1")
    await decide(client, ticket, "fadp-art24", ["controller-ch", "high-risk"])
    await decide(client, ticket, "gdpr-art33", [])
    await decide(client, ticket, "gdpr-art34", [])
    return assessed


@pytest.mark.parametrize("information", [NOT_NEEDED, DISPENSED], ids=["not_needed", "dispensed"])
async def test_a_breach_that_needs_no_notice_shows_its_subject_clock_not_required(
    client: httpx.AsyncClient, caller: Caller, information: dict[str, object]
) -> None:
    ticket = await fadp_reported(client, caller, information)
    expected = dispensation(information, NOW)

    subjects = await clock(client, ticket)
    assert subjects.not_required == expected
    assert subjects.met_at is None
    assert subjects.due_at is not None

    dashboard = await overview(client, ticket)
    assert dashboard["fadp-art24:subjects"].not_required == expected
    assert dashboard["fadp-art24:subjects"].due_at == subjects.due_at

    entry = await register_entry(client, ticket)
    assert register_clock(entry)["notRequired"] == expected.model_dump(mode="json", by_alias=True)
    assert register_clock(entry)["late"] is False


async def test_a_clock_not_required_is_never_overdue_and_never_hidden(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Closed, the obligation, the overview and the register still show it, not required."""
    ticket = await fadp_reported(client, caller, DISPENSED)
    caller.now = LATER
    caller.use("dpo-ch-1")
    subjects = await clock(client, ticket)
    assert subjects.due_at is not None
    assert subjects.due_at < LATER
    assert subjects.not_required is not None
    assert (await overview(client, ticket))["fadp-art24:subjects"].not_required is not None
    assert register_clock(await register_entry(client, ticket))["late"] is False
    assert (await h.transition(client, ticket, "closed")).status_code == 200
    assert (await clock(client, ticket)).not_required is not None
    assert (await overview(client, ticket))["fadp-art24:subjects"].not_required is not None
    assert register_clock(await register_entry(client, ticket))["notRequired"] is not None


async def test_the_export_carries_the_clock_not_required(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, DISPENSED)
    expected = dispensation(DISPENSED, NOW).model_dump(mode="json", by_alias=True)
    caller.use("dpo-ch-1")

    lines = (await client.get("/breaches/register/export")).text.splitlines()
    (row,) = [json.loads(line) for line in lines if json.loads(line)["ticketId"] == ticket]
    (fadp,) = [o for o in row["obligations"] if o["regimeId"] == "fadp-art24"]
    (subjects,) = [d for d in fadp["deadlines"] if d["ruleId"] == "subjects"]
    assert subjects["notRequired"] == expected
    assert subjects["late"] is False

    table = (await client.get("/breaches/register/export?format=csv")).text
    (cells,) = [r for r in csv.DictReader(io.StringIO(table)) if r["ticketId"] == ticket]
    (fadp,) = [o for o in json.loads(cells["obligations"]) if o["regimeId"] == "fadp-art24"]
    (subjects,) = [d for d in fadp["deadlines"] if d["ruleId"] == "subjects"]
    assert subjects["notRequired"] == expected


async def test_the_regulator_clocks_are_unchanged(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The FADP report (a submission meets it) and every due time are as for a breach
    whose persons are informed; only the data-subject clock is marked."""
    informed = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    dispensed = await fadp_reported(client, caller, NOT_NEEDED)
    caller.use("dpo-ch-1")
    a, b = await obligations(client, informed), await obligations(client, dispensed)
    assert a.keys() == b.keys()
    for regime in a:
        ours = {d.rule_id: d for d in b[regime].deadlines}
        for theirs in a[regime].deadlines:
            mine = ours.pop(theirs.rule_id)
            assert (mine.due_at, mine.kind) == (theirs.due_at, theirs.kind)
            if (regime, theirs.rule_id) == ("fadp-art24", "subjects"):
                assert (theirs.not_required, mine.not_required is not None) == (None, True)
            else:
                assert mine == theirs, (regime, theirs.rule_id)
        assert ours == {}
    report = await clock(client, dispensed, rule="report")
    assert (report.met_at is not None, report.not_required) == (True, None)
    informed_clocks = await overview(client, informed)
    assert informed_clocks["fadp-art24:subjects"].not_required is None


async def test_a_reversal_runs_the_clock_again_overdue_with_its_due_time_unchanged(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Long after the anchor, a later revision decides the persons are informed: the
    sign-off lapses."""
    signed = await signed_with(client, caller, NOT_NEEDED)
    ticket = signed.ticket_id
    before = await clock(client, ticket)
    assert before.not_required is not None
    assert before.due_at is not None

    caller.now = LATER
    caller.use("dpo-ch-1")
    still = await clock(client, ticket)
    assert (still.due_at, still.not_required) == (before.due_at, before.not_required)

    reversed_ = await h.assess(
        client, caller, ticket, h.content(subjectInformationNeeded="yes"), base=signed.revision
    )
    assert reversed_.revision == 2
    caller.use("dpo-ch-1")
    after = await clock(client, ticket)
    assert after.not_required is None
    assert after.met_at is None
    assert after.due_at == before.due_at, "a reversal never moves the due time"
    assert after.due_at < LATER, "overdue at once"
    item = (await overview(client, ticket))["fadp-art24:subjects"]
    assert (item.due_at, item.not_required) == (before.due_at, None)
    late = register_clock(await register_entry(client, ticket))
    assert (late["late"], "notRequired" in late) == (True, False)


async def test_an_unsigned_dispensation_dispenses_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A revision that says ``no`` counts only once the DPO signed it off."""
    signed = await signed_with(client, caller, {"subjectInformationNeeded": "yes"})
    ticket = signed.ticket_id
    assert (await clock(client, ticket)).not_required is None
    await h.assess(client, caller, ticket, h.content(**NOT_NEEDED), base=signed.revision)
    caller.use("dpo-ch-1")
    assert (await clock(client, ticket)).not_required is None
    assert (await overview(client, ticket))["fadp-art24:subjects"].not_required is None


@pytest.fixture
def prod_without_the_flag(versions: None, compliance_v2_only: CompiledCompliance) -> Iterator[None]:
    del versions
    with use_compliance(compliance_v2_only):
        yield


@pytest.mark.usefixtures("prod_without_the_flag")
async def test_without_the_flag_a_dispensation_marks_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The dispensation comes from the regime data (``satisfiedByNotice``): a version
    without it keeps the clock running, as the closure does (``deadline_open``)."""
    signed = await signed_with(client, caller, DISPENSED)
    subjects = await clock(client, signed.ticket_id)
    assert (subjects.not_required, subjects.met_at) == (None, None)


async def test_a_notice_sent_meets_the_subject_clock_on_time(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    sent_at = NOW + timedelta(minutes=1)
    caller.now = sent_at
    assert (await h.sent(client, caller, letter, sent_at)).status_code == 200
    subjects = await clock(client, ticket)
    assert (subjects.met_at, subjects.not_required) == (sent_at, None)
    assert "fadp-art24:subjects" not in await overview(client, ticket), "met: not open"
    entry = register_clock(await register_entry(client, ticket))
    assert (entry["metAt"], entry["late"]) == (sent_at.isoformat().replace("+00:00", "Z"), False)


async def test_a_notice_sent_after_the_due_time_meets_the_clock_late(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    caller.use("dpo-ch-1")
    due = (await clock(client, ticket)).due_at
    assert due is not None
    caller.now = LATER
    letter = await h.notice(client, caller, ticket)
    assert (await h.decide_notice(client, caller, letter)).status_code == 200
    sent_at = LATER + timedelta(minutes=1)
    caller.now = sent_at
    assert (await h.sent(client, caller, letter, sent_at)).status_code == 200
    subjects = await clock(client, ticket)
    assert subjects.met_at == sent_at
    assert subjects.due_at == due
    assert "fadp-art24:subjects" not in await overview(client, ticket)
    entry = register_clock(await register_entry(client, ticket))
    assert entry["late"] is True


async def test_closing_writes_one_breach_closed_entry_and_one_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await fadp_reported(client, caller, DISPENSED)
    before = await outbox_count(session)
    closed = await h.transition(client, ticket, "closed")
    assert closed.status_code == 200, closed.text
    added = await outbox_since(session, before)
    assert [e.event_type for e in added if e.activity_processed_at is None] == ["breach.closed"]
    (event,) = added
    assert event.aggregate_id == ticket
    assert event.actor_id == "dpo-ch-1"
    payload = dict(event.payload)
    assert {k: payload[k] for k in ("fromState", "toState", "verb", "object")} == {
        "fromState": "notifying",
        "toState": "closed",
        "verb": "closed",
        "object": "the breach",
    }
    assert payload["controllerId"] == "example-privatbank-ag"
    assert payload["regimeIds"] == ["fadp-art24"]
    assert (payload["noticesSent"], payload["subjectInformation"]) == (0, "dispensed")
    assert "slaMet" in payload

    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        assert await process_pending(session, limit=1000) >= 1
        await session.run_sync(lambda s: append_all(s))
        entries = list(
            await session.scalars(
                select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
            )
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        transitioned = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(
                OutboxEvent.aggregate_id == ticket,
                OutboxEvent.event_type == "ticket.transitioned",
                OutboxEvent.payload["toState"].astext == "closed",
            )
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    (entry,) = entries
    assert "closed the breach" in entry.text_md
    assert (records, transitioned) == (1, 0)


async def test_every_other_breach_transition_stays_ticket_transitioned(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    before = await outbox_count(session)
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assert [e.event_type for e in await outbox_since(session, before)] == ["ticket.transitioned"]


async def test_a_refused_closing_writes_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    before = await outbox_count(session)
    refused = await h.transition(client, ticket, "closed")
    assert refused.status_code == 409, refused.text
    assert await outbox_since(session, before) == []


@pytest.mark.parametrize("named_as", ["requester_id", "assignee_id", "creator_id"])
def test_no_requester_view_of_a_breach_needs_its_closing_note(named_as: str) -> None:
    """``vibesoar_api.activity.service.STATE_CHANGE_EVENTS`` (``ticket.transitioned``,
    ``ticket.decided``) are the state changes a requester view shows. Nobody sees a breach
    in the requester view, even when named on it, so no state change of a breach reaches
    one, ``breach.signed_off`` (AN-013) and ``breach.closed`` alike."""
    portal = Actor(
        user_id="jmeier",
        roles=frozenset({Role.EMPLOYEE}),
        max_classification=Classification.CID,
    )
    for state in workflow_for(TicketType.DATA_BREACH).states:
        breach = Resource(
            kind=ResourceKind.TICKET,
            ticket_id="SEC-PDB-48301",
            ticket_type=TicketType.DATA_BREACH,
            state=state,
            classification=Classification.CONFIDENTIAL,
            assignment_group_id="dpo-ch",
            requester_id="jmeier" if named_as == "requester_id" else None,
            assignee_id="jmeier" if named_as == "assignee_id" else None,
            creator_id="jmeier" if named_as == "creator_id" else None,
        )
        assert ticket_view(portal, breach) is None, state


def test_the_jit_facts_never_read_a_breach_transition() -> None:
    """``vibesoar_api.access.facts`` reads ``ticket.transitioned`` only from ``resolved``
    (a reopened incident); a breach has no such state."""
    assert "resolved" not in workflow_for(TicketType.DATA_BREACH).states
