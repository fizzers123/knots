"""AN-107: a breach's times that equal its masked dates follow them.

A CH breach from SEC-INC-48213 is assessed (``ASSESSED``), its awareness corrected four-eyes
(``CORRECTED``), signed off with no notice needed (``SIGNED``), reported and closed
(``CLOSED``); saving, correcting and signing off each move the breach's ``updatedAt`` in
that instant, closing sets its ``closedAt``. Then it is reclassified ``cid`` with its dates
in ``cidFields``. Internal audit (cleared ``cid``, never revealing) reads the register, the
export, the assessment and the discovery masked: none of those instants is in an answer, a
log line or an audit record. A DPO of the team with ``cid`` clearance who did none of it
reads everything exactly as when the dates are not masked. The DPO who signed and decided
reads the times of their own acts. The times the register keeps never equal the breach's
dates, here and in the demo seed.
"""

import json
import os
import secrets as tokens
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import psycopg
import pytest
import structlog
from psycopg import sql
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.breaches import (
    BreachAssessment,
    BreachAssessmentMaskedField,
    BreachDiscovery,
    BreachDiscoveryMaskedField,
    BreachDraft,
    BreachDraftMaskedField,
    BreachNotice,
    BreachNoticeMaskedField,
    BreachRegisterEntry,
    BreachRegisterExport,
    BreachRegisterMaskedField,
)
from vibesoar_contracts.enums import TicketType
from vibesoar_db import cli
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import BreachDraftRow, BreachNoticeRow, ReportSubmission, Ticket
from vibesoar_db.settings import sqlalchemy_url

from . import helpers as h
from .conftest import NOW, Caller, _server_url, outbox_count, outbox_since
from .test_closure import decide
from .test_register import cid_dpo

ASSESSED: Final = NOW + timedelta(minutes=4, seconds=19)
ASKED: Final = NOW + timedelta(minutes=6, seconds=2)
CORRECTED: Final = NOW + timedelta(minutes=7, seconds=13)
SIGN_OFF_ASKED: Final = NOW + timedelta(minutes=10, seconds=5)
SIGNED: Final = NOW + timedelta(minutes=23, seconds=31)
REPORTED: Final = NOW + timedelta(minutes=31, seconds=8)
CLOSED: Final = NOW + timedelta(minutes=55, seconds=47)
LATER: Final = NOW + timedelta(hours=2)
MASKED_INSTANTS: Final = (ASSESSED, CORRECTED, SIGNED, REPORTED, CLOSED)
SECRETS: Final = tuple(t.strftime("%Y-%m-%dT%H:%M") for t in MASKED_INSTANTS)
DATES: Final = ["updatedAt", "closedAt"]
REASON: Final = "The processor's first mail reached the DPO earlier than noted."


async def _closed_breach(client: httpx.AsyncClient, caller: Caller) -> str:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    caller.now = ASSESSED
    assessed = await h.assess(client, caller, ticket, h.content(subjectInformationNeeded="no"))
    caller.now = ASKED
    caller.use("dpo-ch-1")
    asked = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": (h.AWARE - timedelta(minutes=10)).isoformat(), "reason": REASON},
    )
    assert asked.status_code == 200, asked.text
    (pending,) = BreachDiscovery.model_validate(asked.json()).requests
    caller.now = CORRECTED
    caller.use("dpo-ch-2")
    corrected = await client.post(
        f"/breaches/{ticket}/discovered-at/decision",
        json={"decision": "approve", "sha256": pending.sha256, "note": "Checked."},
    )
    assert corrected.status_code == 200, corrected.text
    caller.now = SIGN_OFF_ASKED
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    caller.now = SIGNED
    signed = await h.decide_sign_off(client, caller, ticket, assessed.sha256)
    assert signed.status_code == 200, signed.text
    caller.now = REPORTED
    caller.use("dpo-ch-1")
    await decide(client, ticket, "fadp-art24", ["controller-ch", "high-risk"])
    await decide(client, ticket, "gdpr-art33", [])
    await decide(client, ticket, "gdpr-art34", [])
    created = await h.draft(client, caller, ticket)
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    assert (await h.decide_draft(client, caller, found)).status_code == 200
    caller.use("dpo-ch-1")
    assert (await h.transition(client, ticket, "notifying")).status_code == 200
    submitted = await client.post(
        f"/tickets/{ticket}/reporting/fadp-art24/submissions",
        json={
            "ruleId": "report",
            "submittedAt": (REPORTED - timedelta(minutes=3)).isoformat(),
            "authorityReference": "FDPIC-DEMO-0042",
        },
    )
    assert submitted.status_code == 201, submitted.text
    caller.now = CLOSED
    closed = await h.transition(client, ticket, "closed")
    assert closed.status_code == 200, closed.text
    caller.now = LATER
    return ticket


async def _reclassify(session: AsyncSession, ticket: str, cid_fields: list[str]) -> None:
    """``cid`` with ``cid_fields``; ``tickets_track_changes`` keeps an ``updatedAt`` the
    writer changes, so it is moved away and back to the closure's."""
    await session.execute(text("RESET ROLE"))
    for updated in (CLOSED + timedelta(seconds=1), CLOSED):
        await session.execute(
            text(
                "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = :u "
                "WHERE id = :i"
            ),
            {"f": cid_fields, "i": ticket, "u": updated},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))


ROUTES: Final = {
    "register": "/breaches/register",
    "export": "/breaches/register/export",
    "csv": "/breaches/register/export?format=csv",
    "assessment": "/breaches/{ticket}/assessment",
    "discovery": "/breaches/{ticket}/discovered-at",
    "drafts": "/breaches/{ticket}/drafts",
}


async def _answers(client: httpx.AsyncClient, ticket: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for name, route in ROUTES.items():
        response = await client.get(route.format(ticket=ticket))
        assert response.status_code == 200, (name, response.text)
        found[name] = response.text
    return found


def _entry(answers: dict[str, str], ticket: str) -> BreachRegisterEntry:
    items: JsonValue = json.loads(answers["register"])["items"]
    assert isinstance(items, list)
    (item,) = [i for i in items if isinstance(i, dict) and i["ticketId"] == ticket]
    return BreachRegisterEntry.model_validate(item)


def _export_row(answers: dict[str, str]) -> BreachRegisterExport:
    (line,) = answers["export"].splitlines()
    return BreachRegisterExport.model_validate(json.loads(line))


def _register_value(answers: dict[str, str], ticket: str, field: str) -> object:
    entry = _entry(answers, ticket)
    if field == BreachRegisterMaskedField.OBLIGATIONS_DEADLINES_NOT_REQUIRED_DECIDED_AT:
        return [
            d.not_required.decided_at
            for o in entry.obligations
            for d in o.deadlines
            if d.not_required is not None
        ]
    return getattr(entry, "closed_at" if field == "closedAt" else "signed_off_at")


FIELDS: Final = [
    ("register", BreachRegisterMaskedField.CLOSED_AT),
    ("register", BreachRegisterMaskedField.SIGNED_OFF_AT),
    ("register", BreachRegisterMaskedField.OBLIGATIONS_DEADLINES_NOT_REQUIRED_DECIDED_AT),
    ("assessment", BreachAssessmentMaskedField.ASSESSED_AT),
    ("assessment", BreachAssessmentMaskedField.SIGN_OFF_DECIDED_AT),
    ("discovery", BreachDiscoveryMaskedField.REQUESTS_DECIDED_AT),
    ("discovery", BreachDiscoveryMaskedField.CORRECTIONS_APPLIED_AT),
    ("drafts", BreachDraftMaskedField.DECIDED_AT),
]


def _value(answers: dict[str, str], ticket: str, view: str, field: str) -> object:
    if view == "register":
        return _register_value(answers, ticket, field)
    if view == "assessment":
        found = BreachAssessment.model_validate_json(answers["assessment"])
        if field == BreachAssessmentMaskedField.ASSESSED_AT:
            return found.assessed_at
        assert found.sign_off is not None
        return found.sign_off.decided_at
    if view == "drafts":
        return [BreachDraft.model_validate(d).decided_at for d in json.loads(answers["drafts"])]
    discovery = BreachDiscovery.model_validate_json(answers["discovery"])
    if field == BreachDiscoveryMaskedField.REQUESTS_DECIDED_AT:
        return [r.decided_at for r in discovery.requests]
    return [c.applied_at for c in discovery.corrections]


def _masked_fields(answers: dict[str, str], ticket: str, view: str) -> list[str]:
    if view == "register":
        return [str(f) for f in _entry(answers, ticket).masked_fields]
    payload = json.loads(answers[view])
    if view == "drafts":
        return sorted({str(f) for d in payload for f in d["maskedFields"]})
    return [str(f) for f in payload["maskedFields"]]


def _withheld(value: object) -> bool:
    return value is None or (isinstance(value, list) and bool(value) and set(value) == {None})


@pytest.mark.parametrize(("view", "field"), FIELDS, ids=lambda v: str(v))
async def test_internal_audit_gets_no_time_of_the_masked_dates(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    view: str,
    field: str,
) -> None:
    ticket = await _closed_breach(client, caller)
    await _reclassify(session, ticket, DATES)
    caller.use("aweber")
    before = await outbox_count(session)
    with structlog.testing.capture_logs() as logs:
        answers = await _answers(client, ticket)

    assert _withheld(_value(answers, ticket, view, field))
    assert field in _masked_fields(answers, ticket, view)
    row = _export_row(answers)
    assert (row.closed_at, row.signed_off_at, row.signed_off_by) == (None, None, "dpo-ch-2")
    events = await outbox_since(session, before)
    for secret in SECRETS:
        for name, answer in answers.items():
            assert secret not in answer, name
        assert secret not in repr(logs)
        assert all(secret not in repr(e.payload) for e in events)


@pytest.mark.parametrize(("view", "field"), FIELDS, ids=lambda v: str(v))
async def test_a_cleared_dpo_reads_every_answer_as_when_the_dates_are_not_masked(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    view: str,
    field: str,
) -> None:
    """The export byte for byte too: the same breach, ``cid`` without dates in its
    ``cidFields``, is what every reader got before AN-107."""
    ticket = await _closed_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-3")
    await _reclassify(session, ticket, [])
    unmasked = await _answers(client, ticket)
    await _reclassify(session, ticket, DATES)
    answers = await _answers(client, ticket)

    assert answers == unmasked
    assert not _withheld(_value(answers, ticket, view, field))
    assert _masked_fields(answers, ticket, view) == []


async def test_the_dpo_who_decided_keeps_the_times_of_their_own_acts(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """dpo-ch-2 (cleared ``confidential``) approved the correction and signed off; they read
    the ``cid`` breach of their team masked, with the times of their own decisions. The
    revision dpo-ch-1 saved stays withheld."""
    ticket = await _closed_breach(client, caller)
    await _reclassify(session, ticket, DATES)
    caller.use("dpo-ch-2")
    assessment = await client.get(f"/breaches/{ticket}/assessment")
    discovery = await client.get(f"/breaches/{ticket}/discovered-at")
    assert assessment.status_code == discovery.status_code == 200
    found = BreachAssessment.model_validate(assessment.json())
    view = BreachDiscovery.model_validate(discovery.json())

    assert found.sign_off is not None
    assert found.sign_off.decided_at == SIGNED
    assert found.assessed_at is None
    assert BreachAssessmentMaskedField.ASSESSED_AT in found.masked_fields
    assert BreachAssessmentMaskedField.SIGN_OFF_DECIDED_AT not in found.masked_fields
    assert [r.decided_at for r in view.requests] == [CORRECTED]
    assert [c.applied_at is not None for c in view.corrections] == [True]
    assert BreachDiscoveryMaskedField.CORRECTIONS_APPLIED_AT not in view.masked_fields
    assert BreachDiscoveryMaskedField.REQUESTS_DECIDED_AT not in view.masked_fields


async def test_the_kept_times_never_equal_the_breach_dates(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Submissions, notices sent and the clocks are declared without moving the breach:
    lower bounds of its dates, never one of them (module README)."""
    ticket = await _closed_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-3")
    await _reclassify(session, ticket, [])
    entry = _entry(await _answers(client, ticket), ticket)
    kept = [
        *(s.submitted_at for o in entry.obligations for s in o.submissions),
        *(t for o in entry.obligations for d in o.deadlines for t in (d.due_at, d.met_at)),
        *(n.sent_at for n in entry.notices),
    ]
    dates = {_minute(t) for t in MASKED_INSTANTS}
    assert kept
    assert not {_minute(t) for t in kept if t is not None} & dates


async def test_a_notice_decision_time_is_withheld_but_for_its_decider(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = (await h.signed_off_breach(client, caller)).ticket_id
    found = await h.notice(client, caller, ticket)
    caller.now = SIGNED
    assert (await h.decide_notice(client, caller, found)).status_code == 200
    caller.now = LATER
    await _reclassify(session, ticket, DATES)
    readers = {"aweber": None, "dpo-ch-2": SIGNED}
    for reader, expected in readers.items():
        caller.use(reader)
        listed = await client.get(f"/breaches/{ticket}/notices")
        assert listed.status_code == 200, listed.text
        (notice,) = [BreachNotice.model_validate(n) for n in listed.json()]
        assert notice.decided_by == "dpo-ch-2"
        assert notice.decided_at == expected, reader
        withheld = BreachNoticeMaskedField.DECIDED_AT in notice.masked_fields
        assert withheld == (expected is None), reader
        if expected is None:
            assert _minute(SIGNED) not in listed.text


def _minute(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M")


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_breach_times_{tokens.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VIBESOAR_DATABASE_URL", url)
            cli.main(["seed", "demo"])
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


async def test_in_the_demo_seed_no_kept_time_equals_a_breach_date(demo_url: str) -> None:
    """Every seeded breach: its submissions, notices sent and created and drafts created,
    against its ``updatedAt`` and ``closedAt``. Since AN-111 the demo's history moves a
    breach's ``updatedAt`` as the product does (``seed/demo/README.md``): SEC-PDB-48210's
    is its move to ``notifying``, never a draft's or a notice's decision. Those decisions
    stay withheld all the same, AN-107's stricter choice."""
    engine = create_async_engine(sqlalchemy_url(demo_url), poolclass=NullPool)
    try:
        async with AsyncSession(engine) as s:
            breaches = list(
                await s.scalars(select(Ticket).where(Ticket.type == TicketType.DATA_BREACH))
            )
            assert breaches
            for breach in breaches:
                dates = {_minute(t) for t in (breach.updated_at, breach.closed_at) if t}
                drafts = list(
                    await s.scalars(
                        select(BreachDraftRow).where(BreachDraftRow.ticket_id == breach.id)
                    )
                )
                notices = list(
                    await s.scalars(
                        select(BreachNoticeRow).where(BreachNoticeRow.ticket_id == breach.id)
                    )
                )
                submitted = await s.scalars(
                    select(ReportSubmission.submitted_at).where(
                        ReportSubmission.ticket_id == breach.id
                    )
                )
                kept = [
                    *submitted,
                    *(d.created_at for d in drafts),
                    *(t for n in notices for t in (n.created_at, n.sent_at)),
                ]
                assert not {_minute(t) for t in kept if t is not None} & dates, breach.id
    finally:
        await engine.dispose()
