"""AN-047 (ADR 0029 IR1, IR3): a case is never classified below its trigger, and the
``cid``-cleared investigator reads and works the team's ``cid`` cases.

The trigger's classification, per kind:

- ``dlp_incident``, ``security_incident``: the incident's own (read in system scope);
- ``hr_referral``, ``whistleblowing_report``, ``legal_request``: KNOTS holds nothing of
  the report (AN-044's start approval comes after the opening and has no classification),
  so the opener declares it (``triggerClassification``); none is refused.

Refusals: 422 ``classification_below_trigger`` and 422 ``trigger_classification_unknown``
(``details.floor`` ``IR1``). No path changes a case's classification afterwards:
``updateTicket`` answers 404 for a case, and the database refuses an unapproved lowering
(migration 0005), for a case of every trigger kind.
"""

from dataclasses import replace

import httpx
import psycopg
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.insider_cases.service import trigger_classification
from vibesoar_api.insider_cases.views import MASKED_REASON
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.insider import InsiderCaseCreate
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.seed.demo import insider as demo_insider
from vibesoar_db.seed.demo import tickets as demo_tickets
from vibesoar_policy import CID_MASK
from vibesoar_policy.classification import rank

from .conftest import (
    DLP,
    PRINCIPALS,
    SUMMARY,
    Caller,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)

HR = {
    "kind": "hr_referral",
    "reference": "HR-ER-2026-0099",
    "summary": "HR referred the person in writing; the text stays with HR.",
}
LEGAL = {
    "kind": "legal_request",
    "reference": "LEGAL-2026-0042",
    "summary": "Legal forwards the prosecutor's request; the request stays with Legal.",
}
WHISTLEBLOWING = {
    "kind": "whistleblowing_report",
    "reference": "WB-2026-0007",
    "summary": "A whistleblowing report names the person; the report stays there.",
}
SECURITY = {"kind": "security_incident", "reference": DLP, "summary": SUMMARY}
DLP_TRIGGER = {"kind": "dlp_incident", "reference": DLP, "summary": SUMMARY}

OUTSIDE = [("hbaer", HR), ("ylang", LEGAL), ("esutter", WHISTLEBLOWING)]
"""The triggers outside KNOTS and who opens from each."""
INCIDENTS = [DLP_TRIGGER, SECURITY]
"""The incident triggers; E. Sutter opens from both."""
EVERY_KIND = [("esutter", t) for t in INCIDENTS] + OUTSIDE


def _refused(answer: httpx.Response, reason: str) -> None:
    assert answer.status_code == 422, answer.text
    details = answer.json()["details"]
    assert details["reason"] == reason, details
    assert details["floor"] == "IR1"
    assert details["reasons"] == [reason]


async def _raise_trigger(session: AsyncSession, level: Classification) -> None:
    """The DLP incident at ``level`` (a raise: the database accepts it unapproved)."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    await session.execute(
        text("UPDATE tickets SET classification = :c WHERE id = :id"),
        {"c": level.value, "id": DLP},
    )
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    await session.execute(
        text("SELECT set_config('vibesoar.max_classification', 'internal', true)")
    )


async def _classification(session: AsyncSession, case_id: str) -> Classification:
    [found] = await system(session, select(TicketRow.classification).where(TicketRow.id == case_id))
    return found


@pytest.mark.parametrize("trigger", INCIDENTS, ids=lambda t: t["kind"])
async def test_a_case_below_its_cid_incident_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, trigger: dict[str, str]
) -> None:
    await _raise_trigger(session, Classification.CID)
    with world():
        before = await outbox_count(session)
        below = await open_case(
            client, caller, who="esutter", trigger=trigger, classification="confidential"
        )
        _refused(below, "classification_below_trigger")
        assert below.json()["details"]["triggerClassification"] == "cid"
        assert await outbox_since(session, before) == []


@pytest.mark.parametrize("trigger", INCIDENTS, ids=lambda t: t["kind"])
async def test_a_case_at_its_cid_incident_passes_and_one_without_a_class_is_cid(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, trigger: dict[str, str]
) -> None:
    await _raise_trigger(session, Classification.CID)
    with world():
        at = await open_case(client, caller, who="esutter", trigger=trigger, classification="cid")
        assert at.status_code == 201, at.text
        assert at.json()["classification"] == "cid"
        before = await outbox_count(session)
        implicit = await open_case(
            client, caller, who="esutter", trigger=trigger, classification=None
        )
        assert implicit.status_code == 201, implicit.text
        assert implicit.json()["classification"] == "cid"
        [event] = await outbox_since(session, before)
        assert event.payload["classification"] == "cid"
        assert event.payload["triggerClassification"] == "cid"


@pytest.mark.parametrize("trigger", INCIDENTS, ids=lambda t: t["kind"])
async def test_a_case_above_its_confidential_incident_passes(
    client: httpx.AsyncClient, caller: Caller, trigger: dict[str, str]
) -> None:
    with world():
        for level in ("confidential", "cid"):
            answer = await open_case(
                client, caller, who="esutter", trigger=trigger, classification=level
            )
            assert answer.status_code == 201, (level, answer.text)
            assert answer.json()["classification"] == level
        implicit = await open_case(
            client, caller, who="esutter", trigger=trigger, classification=None
        )
        assert implicit.json()["classification"] == "confidential"


@pytest.mark.parametrize("trigger", INCIDENTS, ids=lambda t: t["kind"])
async def test_an_incident_trigger_declares_no_classification(
    client: httpx.AsyncClient, caller: Caller, trigger: dict[str, str]
) -> None:
    """KNOTS reads the incident's own: a declaration could only understate it."""
    with world():
        answer = await open_case(
            client, caller, who="esutter", trigger=trigger, trigger_classification="cid"
        )
        assert answer.status_code == 422, answer.text
        assert answer.json()["code"] == "validation_failed"


async def test_a_missing_incident_has_no_classification(session: AsyncSession) -> None:
    """Fail closed: an incident that does not exist has no floor (the policy refuses the
    opening before, as a trigger the opener does not read, IRG5)."""
    body = InsiderCaseCreate.model_validate(
        {
            "trigger": {**DLP_TRIGGER, "reference": "SEC-INC-49999"},
            "subjectEntityId": "user:u10227",
            "assignmentGroupId": "insider-risk",
        }
    )
    assert await trigger_classification(session, body) is None
    known = InsiderCaseCreate.model_validate(
        {**body.model_dump(by_alias=True), "trigger": DLP_TRIGGER}
    )
    assert await trigger_classification(session, known) is Classification.CONFIDENTIAL


@pytest.mark.parametrize(
    ("who", "trigger"), OUTSIDE, ids=lambda v: v if isinstance(v, str) else v["kind"]
)
async def test_an_outside_trigger_without_a_declared_classification_is_refused(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    who: str,
    trigger: dict[str, str],
) -> None:
    with world():
        before = await outbox_count(session)
        for level in ("confidential", "cid", None):
            answer = await open_case(
                client,
                caller,
                who=who,
                trigger=trigger,
                classification=level,
                trigger_classification=None,
            )
            _refused(answer, "trigger_classification_unknown")
        assert await outbox_since(session, before) == []


@pytest.mark.parametrize(
    ("who", "trigger"), OUTSIDE, ids=lambda v: v if isinstance(v, str) else v["kind"]
)
async def test_an_outside_trigger_below_its_declared_classification_is_refused(
    client: httpx.AsyncClient, caller: Caller, who: str, trigger: dict[str, str]
) -> None:
    with world():
        answer = await open_case(
            client,
            caller,
            who=who,
            trigger=trigger,
            classification="confidential",
            trigger_classification="cid",
        )
        _refused(answer, "classification_below_trigger")


@pytest.mark.parametrize(
    ("who", "trigger"), OUTSIDE, ids=lambda v: v if isinstance(v, str) else v["kind"]
)
async def test_an_outside_trigger_at_or_below_the_case_passes(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    who: str,
    trigger: dict[str, str],
) -> None:
    with world():
        for case, declared in (
            ("confidential", "confidential"),
            ("cid", "cid"),
            ("cid", "confidential"),
            ("cid", "internal"),
        ):
            before = await outbox_count(session)
            answer = await open_case(
                client,
                caller,
                who=who,
                trigger=trigger,
                classification=case,
                trigger_classification=declared,
            )
            assert answer.status_code == 201, (case, declared, answer.text)
            [event] = await outbox_since(session, before)
            assert event.payload["triggerClassification"] == declared
        implicit = await open_case(
            client,
            caller,
            who=who,
            trigger=trigger,
            classification=None,
            trigger_classification="cid",
        )
        assert implicit.status_code == 201, implicit.text
        assert implicit.json()["classification"] == "cid"


async def _cases_of_every_kind(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> list[str]:
    await _raise_trigger(session, Classification.CID)
    found: list[str] = []
    for who, trigger in EVERY_KIND:
        opened = await open_case(
            client,
            caller,
            who=who,
            trigger=trigger,
            classification=None,
            trigger_classification=None if trigger in INCIDENTS else "cid",
        )
        assert opened.status_code == 201, (trigger["kind"], opened.text)
        assert opened.json()["classification"] == "cid"
        found.append(str(opened.json()["ticketId"]))
    return found


async def test_update_ticket_never_reclassifies_a_case_of_any_trigger_kind(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """``updateTicket`` with a classification answers a case as a ticket that does not
    exist, to the investigator, to a SOC analyst and to a team member at
    ``confidential``; the case keeps its classification and nothing is written."""
    with world():
        cases = await _cases_of_every_kind(client, caller, session)
        before = await outbox_count(session)
        for case_id in cases:
            for who in ("esutter", "irtconf", "rkeller", "pfrei"):
                caller.use(who)
                for level in ("internal", "confidential", "cid"):
                    answer = await client.patch(
                        f"/tickets/{case_id}", json={"classification": level}
                    )
                    assert answer.status_code == 404, (case_id, who, level, answer.text)
            assert await _classification(session, case_id) is Classification.CID
        assert await outbox_since(session, before) == []


async def test_the_database_refuses_lowering_a_case_of_any_trigger_kind(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Migration 0005: lowering a classification needs ``vibesoar.reclassify_approved``,
    which only an approved reclassification sets (``authz.authorize_reclassification``),
    and that never runs for a case. In system scope too."""
    with world():
        cases = await _cases_of_every_kind(client, caller, session)
    for case_id in cases:
        for level in ("confidential", "internal"):
            savepoint = await session.begin_nested()
            await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
            await session.execute(
                text("SELECT set_config('vibesoar.max_classification', 'cid', true)")
            )
            with pytest.raises(DBAPIError) as raised:
                await session.execute(
                    text("UPDATE tickets SET classification = :c WHERE id = :id"),
                    {"c": level, "id": case_id},
                )
            assert isinstance(raised.value.orig, psycopg.errors.InsufficientPrivilege)
            await savepoint.rollback()
        assert await _classification(session, case_id) is Classification.CID


async def test_the_investigator_reads_and_works_a_cid_case_the_confidential_member_does_not(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _raise_trigger(session, Classification.CID)
    with world():
        opened = await open_case(
            client,
            caller,
            who="esutter",
            classification=None,
            description="The forensic image of the device is requested from Legal.",
        )
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        caller.use("esutter")
        read = await client.get(f"/insider-cases/{case_id}")
        assert read.status_code == 200, read.text
        assert (
            read.json()["descriptionMd"]
            == "The forensic image of the device is requested from Legal."
        )
        started = await client.post(f"/insider-cases/{case_id}/investigation")
        assert started.status_code == 200, started.text
        commented = await client.post(
            f"/insider-cases/{case_id}/comments", json={"textMd": "The image is held."}
        )
        assert commented.status_code == 201, commented.text
        caller.use("irtconf")
        masked = await client.get(f"/insider-cases/{case_id}")
        assert masked.status_code == 200, masked.text
        assert "forensic image" not in masked.text
        assert masked.json()["descriptionMd"] == CID_MASK
        assert masked.json()["masked"] is True
        assert read.json()["masked"] is False
        activity = await client.get(f"/insider-cases/{case_id}/activity")
        assert activity.status_code == 200, activity.text
        comments = [e for e in activity.json()["items"] if e["kind"] == "comment"]
        assert comments, activity.text
        assert all(e["masked"] and e["textMd"] == CID_MASK for e in comments)
        caller.use("esutter")
        cleared = (await client.get(f"/insider-cases/{case_id}/activity")).json()["items"]
        assert not any(e["masked"] for e in cleared)
        caller.use("irtconf")
        refused = await client.post(
            f"/insider-cases/{case_id}/comments", json={"textMd": "I would like to help."}
        )
        assert refused.status_code == 403, refused.text
        assert refused.json()["details"]["reason"] == "classification"


async def test_a_reader_without_cid_reads_every_free_text_of_a_cid_case_masked(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """AN-090: on a ``cid`` case, the trigger's summary and the reasons are free text like
    the description. A team member or an auditor without ``cid`` reads them masked; HR,
    whose step waits on the reveal, still reads the trigger and the reason it decides on
    (ADR 0029 IR5), pseudonymised.

    AN-063: the flag next to each text says what the marker says; cleared, none. HR is not
    cleared for the case (its description reads masked) but reads the texts it decides on:
    the case is flagged, the trigger and the reason are not.
    """
    reason = "Subject A forwarded the client list of the private banking desk."
    await _raise_trigger(session, Classification.CID)
    with world():
        opened = await open_case(client, caller, who="esutter", classification=None)
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        started = await client.post(f"/insider-cases/{case_id}/investigation")
        assert started.status_code == 200, started.text
        requested = await client.post(
            f"/insider-cases/{case_id}/reveals",
            json={"reason": reason, "readers": [], "durationDays": 14},
        )
        assert requested.status_code == 201, requested.text
        caller.use("esutter")
        full = (await client.get(f"/insider-cases/{case_id}")).json()
        assert full["trigger"]["summary"] == SUMMARY
        assert full["reveals"][0]["reason"] == reason
        assert (full["masked"], full["trigger"]["masked"], full["reveals"][0]["masked"]) == (
            False,
            False,
            False,
        )
        confidential_auditor = replace(
            PRINCIPALS["aweber"], max_classification=Classification.CONFIDENTIAL
        )
        for who in ("irtconf", "auditor"):
            if who == "auditor":
                caller.principal = confidential_auditor
            else:
                caller.use(who)
            masked = await client.get(f"/insider-cases/{case_id}")
            assert masked.status_code == 200, (who, masked.text)
            body = masked.json()
            assert body["trigger"]["summary"] == MASKED_REASON, who
            assert body["reveals"][0]["reason"] == MASKED_REASON, who
            assert MASKED_REASON.startswith(CID_MASK)
            assert "client list" not in masked.text, who
            assert body["masked"] is True, who
            assert body["trigger"]["masked"] is True, who
            assert body["reveals"][0]["masked"] is True, who
        caller.principal = replace(
            PRINCIPALS["hbaer"], max_classification=Classification.CONFIDENTIAL
        )
        hr = await client.get(f"/insider-cases/{case_id}")
        assert hr.status_code == 200, hr.text
        assert hr.json()["trigger"]["summary"] == SUMMARY
        assert hr.json()["reveals"][0]["reason"] == reason
        assert hr.json()["masked"] is True
        assert hr.json()["descriptionMd"] in {CID_MASK, ""}
        assert hr.json()["trigger"]["masked"] is False
        assert hr.json()["reveals"][0]["masked"] is False


async def test_the_confidential_member_cannot_open_a_case_of_a_cid_incident(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The case of a ``cid`` incident is ``cid``, so only a ``cid``-cleared member opens
    it: P. Frei's story of AN-026 moves to E. Sutter (spec 23)."""
    await _raise_trigger(session, Classification.CID)
    with world():
        answer = await open_case(client, caller, who="irtconf", classification=None)
        assert answer.status_code == 403, answer.text
        assert answer.json()["details"]["reason"] == "classification"


async def test_the_investigator_reads_the_teams_cid_incident_masked_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Her ``cid`` counts on the cases only: the team's ``cid`` incident is read masked
    (the masked read of its own team), its signals not at all."""
    await _raise_trigger(session, Classification.CID)
    with world():
        caller.use("esutter")
        incident = await client.get(f"/tickets/{DLP}")
        assert incident.status_code == 200, incident.text
        assert incident.json()["classification"] == "cid"
        signals = await client.get("/signals", params={"ticketId": DLP})
        if signals.status_code == 200:
            assert signals.json()["items"] == []
        else:
            assert signals.status_code in {403, 404}, signals.text


def test_every_seeded_case_is_at_or_above_its_trigger() -> None:
    """The demo (``vibesoar_db.seed.demo.insider``) writes its cases directly: each is at
    or above its incident trigger (SEC-ITP-48199 is ``cid`` like SEC-INC-48198, and
    E. Sutter's), and the cases from outside triggers are at least ``confidential``."""
    seeded = {t.id: t for t in demo_tickets.TICKETS}
    for case in demo_insider.CASES:
        level = case.ticket.classification
        assert rank(level) >= rank(Classification.CONFIDENTIAL), case.ticket.id
        if case.trigger_ticket_id is not None:
            trigger = seeded[case.trigger_ticket_id]
            assert rank(level) >= rank(trigger.classification), case.ticket.id
    dlp = next(c for c in demo_insider.CASES if c.trigger_kind == "dlp_incident")
    assert dlp.ticket.classification is Classification.CID
