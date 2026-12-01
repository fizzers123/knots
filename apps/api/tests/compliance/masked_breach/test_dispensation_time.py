"""AN-110: a deadline dispensation's sign-off time follows a masked breach.

A CH breach is assessed with no notice needed and signed off by dpo-ch-2 at ``SIGNED``;
dpo-ch-1 decides that FADP Art. 24 applies and has the report's draft approved, so the
data-subject clock is ``notRequired`` with the DPO's sign-off. Then the breach is
reclassified ``cid`` with its dates in ``cidFields``. Signing off moved the breach's
``updatedAt`` in that instant, so the dispensation's ``decidedAt`` is withheld wherever the
breach masks its dates (AN-107's ``breaches.times``), on the obligations, the overview and
the two mutating answers (deciding, recording a submission), and named in ``maskedFields``.

- dpo-ch-1 (``confidential``, no reveal) and internal audit (``cid``, never revealing) get
  no value of it: not in the answer, a log line, an event's payload (the audit detail) or an
  error. Under the shipped ``rbac`` whoever may decide or record a submission on a ``cid``
  breach reveals it, so the two mutating answers are proven for a ``cid`` DPO of the team
  whose reveal alone is withheld (``_working_without_reveal``).
- A cleared DPO (``cid`` with reveal) reads every answer as when the dates are not masked;
  the overview items' only change for any reader is AN-110's ``"maskedFields": []``.
- dpo-ch-2 reads the time of their own sign-off.
- Without the breach module's rule the time is withheld for everyone (fail closed).
- Withholding costs no statement: the same number for 1 and 5 breaches, masked or not.
"""

import json
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches.store import STORE
from vibesoar_api.compliance.privacy import NoBreachRecords, NoticeState, use_breach_records
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import BreachFacts
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.breaches import BreachDraft
from vibesoar_contracts.compliance import (
    DeadlineDispensation,
    DeadlineOverviewItem,
    DeadlineOverviewMaskedField,
    ObligationMaskedField,
    ReportingObligation,
)
from vibesoar_policy.masking import ticket_fields_to_mask

from .conftest import (
    NOW,
    Caller,
    cid_dpo,
    helpers,
    outbox_count,
    outbox_since,
    reclassify,
)

ASSESSED: Final = NOW + timedelta(minutes=4, seconds=19)
SIGN_OFF_ASKED: Final = NOW + timedelta(minutes=10, seconds=5)
SIGNED: Final = NOW + timedelta(minutes=23, seconds=31)
DECIDED: Final = NOW + timedelta(minutes=41, seconds=2)
ACTED: Final = NOW + timedelta(minutes=58, seconds=44)
SECRET: Final = SIGNED.strftime("%Y-%m-%dT%H:%M")
DATES: Final = ["updatedAt", "closedAt"]
REGIME: Final = "fadp-art24"
CRITERIA: Final = ["controller-ch", "high-risk"]
OTHER_CRITERIA: Final = ["controller-ch"]
OBLIGATION_TIME: Final = ObligationMaskedField.DEADLINES_NOT_REQUIRED_DECIDED_AT
OVERVIEW_TIME: Final = DeadlineOverviewMaskedField.NOT_REQUIRED_DECIDED_AT


async def _decide(client: httpx.AsyncClient, ticket: str, criteria: list[str]) -> httpx.Response:
    return await client.put(
        f"/tickets/{ticket}/reporting/{REGIME}/assessment",
        json={"applies": bool(criteria), "criteriaMet": criteria, "rationale": "Decided."},
    )


async def _signed_breach(client: httpx.AsyncClient, caller: Caller) -> str:
    """A CH breach signed off at ``SIGNED`` with no notice needed, FADP Art. 24 decided as
    applying and its report's draft approved."""
    caller.now = NOW
    ticket = await helpers.create(client, caller)
    await helpers.assign(client, caller, ticket, "dpo-ch-1")
    assert (await helpers.transition(client, ticket, "assessing")).status_code == 200
    caller.now = ASSESSED
    assessed = await helpers.assess(
        client, caller, ticket, helpers.content(subjectInformationNeeded="no")
    )
    caller.now = SIGN_OFF_ASKED
    assert (await helpers.ask_sign_off(client, caller, assessed)).status_code == 200
    caller.now = SIGNED
    signed = await helpers.decide_sign_off(client, caller, ticket, assessed.sha256)
    assert signed.status_code == 200, signed.text
    caller.now = DECIDED
    caller.use("dpo-ch-1")
    assert (await _decide(client, ticket, CRITERIA)).status_code == 200
    created = await helpers.draft(client, caller, ticket)
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    approved = await helpers.decide_draft(client, caller, found)
    assert approved.status_code == 200, approved.text
    caller.now = ACTED
    return ticket


async def _obligations(client: httpx.AsyncClient, ticket: str) -> httpx.Response:
    return await client.get(f"/tickets/{ticket}/reporting")


async def _overview(client: httpx.AsyncClient, ticket: str) -> httpx.Response:
    del ticket
    return await client.get("/reporting/deadlines")


async def _decision(client: httpx.AsyncClient, ticket: str) -> httpx.Response:
    return await _decide(client, ticket, OTHER_CRITERIA)


async def _submission(client: httpx.AsyncClient, ticket: str) -> httpx.Response:
    return await client.post(
        f"/tickets/{ticket}/reporting/{REGIME}/submissions",
        json={
            "ruleId": "report",
            "submittedAt": (ACTED - timedelta(minutes=2)).isoformat(),
            "authorityReference": "FDPIC-DEMO-0110",
        },
    )


ROUTES: Final = {
    "obligations": _obligations,
    "overview": _overview,
    "decide": _decision,
    "submission": _submission,
}
READS: Final = ("obligations", "overview")


def _dispensations(route: str, ticket: str, body: str) -> tuple[list[DeadlineDispensation], bool]:
    """The dispensations of the breach in an answer, and whether the answer names their
    time as withheld."""
    if route == "overview":
        items = [DeadlineOverviewItem.model_validate(i) for i in json.loads(body)]
        mine = [i for i in items if i.ticket_id == ticket and i.not_required is not None]
        named = {OVERVIEW_TIME in i.masked_fields for i in mine}
        assert len(named) == 1, "every item of the breach names the time alike"
        return [i.not_required for i in mine if i.not_required is not None], named == {True}
    payload: JsonValue = json.loads(body)
    found = payload if isinstance(payload, list) else [payload]
    obligations = [ReportingObligation.model_validate(o) for o in found]
    (fadp,) = [o for o in obligations if o.regime_id == REGIME]
    dispensations = [d.not_required for d in fadp.deadlines if d.not_required is not None]
    return dispensations, OBLIGATION_TIME in fadp.masked_fields


def _obligation_item(body: str) -> JsonValue:
    payload: JsonValue = json.loads(body)
    found = payload if isinstance(payload, list) else [payload]
    (fadp,) = [o for o in found if isinstance(o, dict) and o["regimeId"] == REGIME]
    return fadp


async def _answer(
    client: httpx.AsyncClient, ticket: str, route: str, expected: Sequence[int] = (200, 201)
) -> str:
    response = await ROUTES[route](client, ticket)
    assert response.status_code in expected, (route, response.text)
    return response.text


@contextmanager
def _working_without_reveal(
    monkeypatch: pytest.MonkeyPatch, caller: Caller, user: str
) -> Iterator[None]:
    """``user``, a ``cid``-cleared DPO of the team, who works the breach (decides, records
    submissions) but reads its CID fields as without need to know.

    Under the shipped ``rbac`` every caller who may work a ``cid`` breach also reveals it
    (AN-046: ``revealByTicketType``; without that rule a bound approver's ``cid`` counts
    nowhere, so they may not work it either), so the mutating answers' masked branch is
    reached by withholding only the reveal: ``tickets.service.masked_for`` answers as for a
    reader without ``cid.reveal``. Authorization stays the real one."""

    def without_reveal(principal: Principal, ticket: LoadedTicket) -> frozenset[str]:
        del principal
        return frozenset(
            ticket_fields_to_mask(ticket.model.classification, ticket.model.cid_fields)
        )

    with monkeypatch.context() as patched:
        patched.setattr(tickets_service, "masked_for", without_reveal)
        caller.principal = cid_dpo(user)
        yield


@pytest.mark.parametrize("route", READS)
async def test_a_confidential_dpo_reads_no_sign_off_time(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, DATES)
    caller.use("dpo-ch-1")
    with structlog.testing.capture_logs() as logs:
        body = await _answer(client, ticket, route)

    dispensations, named = _dispensations(route, ticket, body)
    assert dispensations
    assert named
    assert all(d.decided_at is None for d in dispensations)
    assert SECRET not in body
    assert SECRET not in repr(logs)


@pytest.mark.parametrize("route", list(ROUTES))
async def test_an_uncleared_dpo_gets_no_sign_off_time_nor_in_logs_events_or_errors(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    route: str,
) -> None:
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, DATES)
    before = await outbox_count(session)
    with (
        structlog.testing.capture_logs() as logs,
        _working_without_reveal(monkeypatch, caller, "dpo-ch-1"),
    ):
        body = await _answer(client, ticket, route)
        submitted = await _submission(client, ticket)
        refused = await _submission(client, ticket)

    dispensations, named = _dispensations(route, ticket, body)
    assert dispensations, "the data-subject clock is not required"
    assert named
    assert [d.decided_at for d in dispensations] == [None] * len(dispensations)
    assert {d.decided_by for d in dispensations} == {"dpo-ch-2"}
    assert refused.status_code == 409, refused.text
    events = await outbox_since(session, before)
    assert events, "the mutations left their events"
    for text in (body, submitted.text, refused.text):
        assert SECRET not in text
    assert SECRET not in repr(logs)
    assert all(SECRET not in repr(e.payload) for e in events)


@pytest.mark.parametrize("route", READS)
async def test_internal_audit_gets_no_sign_off_time(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, DATES)
    caller.use("aweber")
    with structlog.testing.capture_logs() as logs:
        body = await _answer(client, ticket, route)

    dispensations, named = _dispensations(route, ticket, body)
    assert dispensations
    assert named
    assert all(d.decided_at is None for d in dispensations)
    assert SECRET not in body
    assert SECRET not in repr(logs)


@pytest.mark.parametrize("route", READS)
async def test_a_cleared_dpo_reads_the_answers_as_when_the_dates_are_not_masked(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    """Byte for byte: the same breach, ``cid`` without dates in its ``cidFields``."""
    ticket = await _signed_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-3")
    await reclassify(session, ticket, [])
    unmasked = await _answer(client, ticket, route)
    await reclassify(session, ticket, DATES)
    body = await _answer(client, ticket, route)

    assert body == unmasked
    dispensations, named = _dispensations(route, ticket, body)
    assert [d.decided_at for d in dispensations] == [SIGNED] * len(dispensations)
    assert not named


@pytest.mark.parametrize("route", ["decide", "submission"])
async def test_a_cleared_dpo_gets_the_mutations_answer_as_when_the_dates_are_not_masked(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    """The answer of the mutation on the masked breach is the obligation as it reads once
    the dates are no longer masked."""
    ticket = await _signed_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-3")
    await reclassify(session, ticket, DATES)
    body = await _answer(client, ticket, route)
    await reclassify(session, ticket, [])
    unmasked = await _answer(client, ticket, "obligations")

    assert _obligation_item(body) == _obligation_item(unmasked)
    dispensations, named = _dispensations(route, ticket, body)
    assert [d.decided_at for d in dispensations] == [SIGNED] * len(dispensations)
    assert not named


async def test_every_overview_item_names_its_masked_fields_for_every_reader(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The overview items' one change for a reader who reads every value: AN-110's
    ``"maskedFields": []``."""
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, [])
    caller.principal = cid_dpo("dpo-ch-3")
    items = json.loads(await _answer(client, ticket, "overview"))

    assert items
    assert all(item["maskedFields"] == [] for item in items)


@pytest.mark.parametrize("route", READS)
async def test_the_dpo_who_signed_off_reads_the_time_of_their_own_act(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, DATES)
    caller.use("dpo-ch-2")
    body = await _answer(client, ticket, route)

    dispensations, named = _dispensations(route, ticket, body)
    assert dispensations
    assert [d.decided_at for d in dispensations] == [SIGNED] * len(dispensations)
    assert not named


@pytest.mark.parametrize("route", list(ROUTES))
async def test_the_dpo_who_signed_off_keeps_the_time_in_every_answer_of_a_masked_breach(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    route: str,
) -> None:
    """The signer works the breach and reads its other dates masked (no reveal)."""
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, DATES)
    with _working_without_reveal(monkeypatch, caller, "dpo-ch-2"):
        body = await _answer(client, ticket, route)
        assessment = await client.get(f"/breaches/{ticket}/assessment")

    dispensations, named = _dispensations(route, ticket, body)
    assert dispensations
    assert [d.decided_at for d in dispensations] == [SIGNED] * len(dispensations)
    assert not named
    assert "assessedAt" in assessment.json()["maskedFields"], "the dates are masked for them"


class WithoutTheRule:
    """The breach store's records, but the sign-off time asked of :class:`NoBreachRecords`."""

    async def has_approved_draft(
        self,
        session: AsyncSession,
        ticket: LoadedTicket,
        regime_id: str,
        rule_id: str,
        *,
        notice_rule: bool,
        approved_by: datetime | None = None,
    ) -> bool:
        return await STORE.has_approved_draft(
            session, ticket, regime_id, rule_id, notice_rule=notice_rule, approved_by=approved_by
        )

    async def breach_facts(self, session: AsyncSession, ticket: LoadedTicket) -> BreachFacts | None:
        return await STORE.breach_facts(session, ticket)

    async def notice_states(
        self, session: AsyncSession, tickets: Sequence[LoadedTicket]
    ) -> dict[str, NoticeState]:
        return await STORE.notice_states(session, tickets)

    def withholds_dispensation_time(
        self, principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation
    ) -> bool:
        return NoBreachRecords().withholds_dispensation_time(principal, ticket, dispensation)


@pytest.mark.parametrize("route", READS)
async def test_without_the_breach_modules_rule_the_time_is_withheld_for_everyone(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, route: str
) -> None:
    """Fail closed: a cleared DPO on a breach whose dates are not masked, and the signer."""
    ticket = await _signed_breach(client, caller)
    await reclassify(session, ticket, [])
    for reader in (cid_dpo("dpo-ch-3"), cid_dpo("dpo-ch-2")):
        caller.principal = reader
        with use_breach_records(WithoutTheRule()):
            body = await _answer(client, ticket, route)
        dispensations, named = _dispensations(route, ticket, body)
        assert dispensations
        assert named
        assert all(d.decided_at is None for d in dispensations)


async def _statements(client: httpx.AsyncClient, session: AsyncSession, route: str) -> int:
    counted = 0

    def count(*_: object) -> None:
        nonlocal counted
        counted += 1

    connection = (await session.connection()).sync_connection
    assert connection is not None
    event.listen(connection, "before_cursor_execute", count)
    try:
        response = await client.get(route)
        assert response.status_code == 200, response.text
    finally:
        event.remove(connection, "before_cursor_execute", count)
    return counted


@pytest.mark.parametrize("breaches", [1, 5])
async def test_withholding_the_time_costs_no_statement(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, breaches: int
) -> None:
    tickets = [await _signed_breach(client, caller) for _ in range(breaches)]
    caller.use("dpo-ch-1")
    counts: dict[bool, tuple[int, int]] = {}
    for masked in (False, True):
        for ticket in tickets:
            await reclassify(session, ticket, DATES if masked else [])
        caller.use("dpo-ch-1")
        overview = await _statements(client, session, "/reporting/deadlines")
        obligations = await _statements(client, session, f"/tickets/{tickets[0]}/reporting")
        counts[masked] = (overview, obligations)
    body = await _answer(client, tickets[0], "overview")
    withheld = [
        i
        for i in (DeadlineOverviewItem.model_validate(i) for i in json.loads(body))
        if i.ticket_id in tickets and i.not_required is not None
    ]

    assert counts[True] == counts[False]
    assert {i.ticket_id for i in withheld} == set(tickets)
    assert all(OVERVIEW_TIME in i.masked_fields for i in withheld)
