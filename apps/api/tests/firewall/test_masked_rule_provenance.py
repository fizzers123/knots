"""AN-113: the firewall's own rule answers mask a rule's provenance like
``getEntityProvenance`` (AN-109).

Rule #88's recertification is applied at ``APPLIED`` (AN-109's flow), so its provenance gets
``nextReviewAt = APPLIED + 365 days``. Then that recertification is reclassified ``cid``
with its dates in ``cidFields``, and the request FW-REQ-31402 that created the rule is
reclassified ``cid``. A reader for whom those dates and the request's description are
masked gets, in ``listFirewallRules``, ``getFirewallRule`` and the change preview's touched
rules, the reason as the marker and no next review, both named in ``maskedFields``. The
cleared reader's answers are those of before. Each answer loads the tickets behind the
provenances in one batch: the same statements for one rule and for five.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Final

import httpx
import pytest
from sqlalchemy import event, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.store import RecertificationRecord, record_id
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification, EntityKind, Priority, Role, TicketType
from vibesoar_contracts.firewall import (
    FirewallChangePreview,
    FirewallRule,
    RuleProvenance,
    RuleProvenanceMaskedField,
)
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

from .conftest import FW_REQ, PRINCIPALS, RULE_88, Caller, make_principal, narrow_88
from .test_masked_change_times import CLEARED, UNCLEARED
from .test_masked_recertification_record import (
    APPLIED,
    NEXT_REVIEW,
    SECRETS,
    _applied,
    _reclassify,
)

BOTH_MASKED: Final = [RuleProvenanceMaskedField.REASON, RuleProvenanceMaskedField.NEXT_REVIEW_AT]
DATES: Final = ["updatedAt", "closedAt"]
PREVIEW: Final = "/firewall/changes/preview"
PREVIEW_UNCLEARED: Final = PRINCIPALS["rkeller"]
"""Works the incident the preview starts from; reads no ``cid`` ticket."""
PREVIEW_CLEARED: Final = make_principal(
    "rkeller", Role.ANALYST_L2, groups=("soc-l2", "network-security"), clearance=Classification.CID
)
"""Works the incident and Network Security's ``cid`` tickets."""
COPY_REASON: Final = "Payroll export for the copy of rule #88."


async def _request_reason(session: AsyncSession) -> str:
    reason = await session.scalar(
        select(ProvenanceRow.reason).where(ProvenanceRow.object_id == RULE_88)
    )
    assert reason
    return reason


async def _reclassify_request(session: AsyncSession) -> None:
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text("UPDATE tickets SET classification = 'cid' WHERE id = :i"), {"i": FW_REQ}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _masked_88(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> None:
    ticket_id = await _applied(client, caller)
    await _reclassify(session, ticket_id, DATES)
    await _reclassify_request(session)


async def _list(
    client: httpx.AsyncClient, caller: Caller, principal: Principal
) -> tuple[dict[str, FirewallRule], str]:
    caller.principal = principal
    response = await client.get("/firewall/rules")
    assert response.status_code == 200, response.text
    rules = [FirewallRule.model_validate(r) for r in response.json()]
    return {r.id: r for r in rules}, response.text


async def _get(
    client: httpx.AsyncClient, caller: Caller, principal: Principal, rule_id: str = RULE_88
) -> tuple[FirewallRule, str]:
    caller.principal = principal
    response = await client.get(f"/firewall/rules/{rule_id}")
    assert response.status_code == 200, response.text
    return FirewallRule.model_validate(response.json()), response.text


async def _preview(
    client: httpx.AsyncClient, caller: Caller, principal: Principal
) -> tuple[FirewallChangePreview, str]:
    caller.principal = principal
    response = await client.post(PREVIEW, json=narrow_88())
    assert response.status_code == 200, response.text
    return FirewallChangePreview.model_validate(response.json()), response.text


def _touched_88(preview: FirewallChangePreview) -> RuleProvenance | None:
    (touched,) = [t for t in preview.touched_rules if t.rule_id == RULE_88]
    return touched.provenance


def _assert_masked(provenance: RuleProvenance | None, raw: str, reason: str) -> None:
    assert provenance is not None
    assert provenance.masked_fields == BOTH_MASKED
    assert provenance.reason == CID_MASK
    assert provenance.next_review_at is None
    assert provenance.request_ticket_id == FW_REQ
    assert reason not in raw
    for secret in SECRETS:
        assert secret not in raw


@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_an_uncleared_reader_gets_neither_the_reason_nor_the_next_review(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, reader: str
) -> None:
    await _masked_88(client, caller, session)
    reason = await _request_reason(session)

    listed, raw_list = await _list(client, caller, UNCLEARED[reader])
    got, raw_get = await _get(client, caller, UNCLEARED[reader])

    _assert_masked(listed[RULE_88].provenance, raw_list, reason)
    _assert_masked(got.provenance, raw_get, reason)
    assert not listed[RULE_88].orphaned


async def test_the_preview_masks_a_touched_rule_for_its_uncleared_proposer(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _masked_88(client, caller, session)
    reason = await _request_reason(session)

    preview, raw = await _preview(client, caller, PREVIEW_UNCLEARED)

    _assert_masked(_touched_88(preview), raw, reason)
    assert all(t.provenance is None or t.provenance.masked_fields for t in preview.touched_rules)


async def test_a_cleared_reader_gets_the_answers_of_before(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _applied(client, caller)
    reason = await _request_reason(session)
    _, list_before = await _list(client, caller, CLEARED)
    _, get_before = await _get(client, caller, CLEARED)
    _, preview_before = await _preview(client, caller, PREVIEW_CLEARED)
    await _reclassify(session, ticket_id, DATES)
    await _reclassify_request(session)

    listed, list_after = await _list(client, caller, CLEARED)
    got, get_after = await _get(client, caller, CLEARED)
    preview, preview_after = await _preview(client, caller, PREVIEW_CLEARED)

    assert (list_after, get_after, preview_after) == (list_before, get_before, preview_before)
    for provenance in (listed[RULE_88].provenance, got.provenance, _touched_88(preview)):
        assert provenance is not None
        assert provenance.masked_fields == []
        assert (provenance.reason, provenance.next_review_at) == (reason, NEXT_REVIEW)
    assert '"maskedFields":[]' in get_after


async def test_a_cid_request_without_masked_dates_masks_only_the_reason(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Only masked dates take the next review with them (AN-105); the reason follows the
    request's description."""
    ticket_id = await _applied(client, caller)
    await _reclassify(session, ticket_id, [])
    await _reclassify_request(session)

    got, _ = await _get(client, caller, UNCLEARED["other team"])

    assert got.provenance is not None
    assert got.provenance.masked_fields == [RuleProvenanceMaskedField.REASON]
    assert got.provenance.reason == CID_MASK
    assert got.provenance.next_review_at == NEXT_REVIEW


async def test_an_unreadable_request_masks_the_reason_fail_closed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Row level security does not return the ``cid`` request to a reader cleared below it."""
    await _masked_88(client, caller, session)

    got, _ = await _get(client, caller, PRINCIPALS["msteiner"])

    assert got.provenance is not None
    assert got.provenance.masked_fields == BOTH_MASKED


@contextmanager
def _statements(session: AsyncSession) -> Iterator[list[str]]:
    """Every SQL statement the session's connection runs inside the block."""
    seen: list[str] = []
    connection = session.bind
    assert connection is not None
    engine = connection.sync_engine

    def record(
        _conn: Connection,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


def _cid_ticket(ticket_id: str, kind: TicketType, cid_fields: list[str]) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=kind,
        title=f"Ticket {ticket_id}",
        description_md=COPY_REASON,
        state="implemented" if kind is TicketType.RULE_RECERTIFICATION else "closed",
        priority=Priority.LOW,
        classification=Classification.CID,
        cid_fields=cid_fields,
        assignment_group_id="network-security",
    )


def _recertification(rule_id: str, ticket_id: str) -> EntityRow:
    record = RecertificationRecord(
        ticket_id=ticket_id,
        rule_id=rule_id,
        business_owner_id=None,
        orphaned=False,
        created_at=APPLIED - timedelta(days=1),
        applied_at=APPLIED,
    )
    return EntityRow(
        id=record_id(rule_id, ticket_id),
        kind=EntityKind.FIREWALL_RULE,
        display_name=f"Recertification {ticket_id}",
        attributes=record.model_dump(mode="json", by_alias=True),
        sources=[],
    )


async def _copies_of_88(session: AsyncSession, first: int, count: int) -> list[str]:
    """``count`` copies of rule #88 after it in policy order, so the preview's probes match
    them, each created by its own ``cid`` request and recertified by its own ``cid``
    recertification with masked dates."""
    stored = await session.scalar(select(EntityRow).where(EntityRow.id == RULE_88))
    assert stored is not None
    policy = stored.attributes["policy"]
    assert isinstance(policy, dict)
    await session.execute(text("RESET ROLE"))
    rule_ids: list[str] = []
    for n in range(first, first + count):
        rule_id = f"firewall_rule:fw-zh-01-{9000 + n}"
        request, recertification = f"FW-REQ-{71000 + n}", f"FW-RCT-{72000 + n}"
        attributes: dict[str, object] = {
            **stored.attributes,
            "policy": {**policy, "policyId": 9000 + n, "name": f"Copy {n} of #88"},
        }
        session.add_all(
            [
                _cid_ticket(request, TicketType.FIREWALL_REQUEST, []),
                _cid_ticket(recertification, TicketType.RULE_RECERTIFICATION, DATES),
                EntityRow(
                    id=rule_id,
                    kind=EntityKind.FIREWALL_RULE,
                    display_name=f"Rule #{9000 + n}",
                    attributes=attributes,
                    sources=[],
                ),
                _recertification(rule_id, recertification),
            ]
        )
        await session.flush()
        session.add(
            ProvenanceRow(
                object_id=rule_id,
                request_ticket_id=request,
                reason=COPY_REASON,
                next_review_at=NEXT_REVIEW,
            )
        )
        await session.flush()
        rule_ids.append(rule_id)
    await session.execute(text("SET LOCAL ROLE app_rw"))
    return rule_ids


async def _more_recertifications_of_88(session: AsyncSession, count: int) -> None:
    """``count`` more applied recertifications of rule #88 at ``APPLIED``, each of its own
    ``cid`` ticket with masked dates."""
    await session.execute(text("RESET ROLE"))
    for n in range(count):
        ticket_id = f"FW-RCT-{73000 + n}"
        session.add(_cid_ticket(ticket_id, TicketType.RULE_RECERTIFICATION, DATES))
        await session.flush()
        session.add(_recertification(RULE_88, ticket_id))
        await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


def _all_masked(provenances: list[RuleProvenance | None]) -> bool:
    return all(p is not None and p.masked_fields == BOTH_MASKED for p in provenances)


async def test_the_rule_list_runs_the_same_statements_for_one_rule_and_five(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _masked_88(client, caller, session)
    reader = UNCLEARED["auditor"]
    one = await _copies_of_88(session, 1, 1)
    with _statements(session) as seen_one:
        listed_one, _ = await _list(client, caller, reader)
    five = [*one, *await _copies_of_88(session, 2, 4)]
    with _statements(session) as seen_five:
        listed_five, raw = await _list(client, caller, reader)

    assert len(seen_five) == len(seen_one)
    assert _all_masked([listed_one[r].provenance for r in one])
    assert _all_masked([listed_five[r].provenance for r in five])
    assert COPY_REASON not in raw


async def test_a_rule_runs_the_same_statements_for_one_recertification_and_five(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _masked_88(client, caller, session)
    reader = UNCLEARED["auditor"]
    with _statements(session) as seen_one:
        got_one, _ = await _get(client, caller, reader)
    await _more_recertifications_of_88(session, 4)
    with _statements(session) as seen_five:
        got_five, _ = await _get(client, caller, reader)

    assert len(seen_five) == len(seen_one)
    assert _all_masked([got_one.provenance, got_five.provenance])


async def test_the_preview_runs_the_same_statements_for_one_touched_rule_and_five(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _masked_88(client, caller, session)
    one = await _copies_of_88(session, 1, 1)
    with _statements(session) as seen_one:
        preview_one, _ = await _preview(client, caller, PREVIEW_UNCLEARED)
    five = [*one, *await _copies_of_88(session, 2, 4)]
    with _statements(session) as seen_five:
        preview_five, raw = await _preview(client, caller, PREVIEW_UNCLEARED)

    touched_one = {t.rule_id: t.provenance for t in preview_one.touched_rules}
    touched_five = {t.rule_id: t.provenance for t in preview_five.touched_rules}
    assert len(seen_five) == len(seen_one)
    assert set(one) <= set(touched_one)
    assert set(five) <= set(touched_five)
    assert _all_masked([touched_five[r] for r in [RULE_88, *five]])
    assert COPY_REASON not in raw
