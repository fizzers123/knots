"""getSignalRaw (LAYERS L7): who reads a raw item, 404 without an oracle, masking by
need-to-know, the hash check, and exactly one audit record per view."""

import json
import logging

import httpx
import pytest
import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import MASKED, BronzeRawItem, BronzeState

from .conftest import (
    CID_INCIDENT,
    HR_VALUE,
    INCIDENT,
    LEAK_TITLE,
    LEAK_VALUE,
    Caller,
    by_key,
    dumps,
    outbox,
)

VIEWED = "bronze.raw_viewed"
INTEGRITY = "bronze.integrity_failed"


async def _raw(client: httpx.AsyncClient, key: str) -> httpx.Response:
    return await client.get(f"/signals/{by_key(key).id}/raw")


@pytest.mark.parametrize("who", ["rkeller", "skaufmann"])
async def test_l2_analysts_and_responders_read_a_linked_raw_item(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, who: str
) -> None:
    """A view is a read: its record has no activity note to process."""
    caller.use(who)
    response = await _raw(client, "sealed")
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    item = BronzeRawItem.model_validate(response.json())
    assert item.meta.id == by_key("sealed").id
    assert item.meta.state is BronzeState.SEALED
    assert item.meta.flow_id == "defender-xdr"
    assert item.meta.flow_version == 3
    assert item.hash_verified
    assert item.payload is not None
    assert item.payload["device"] == {"name": "LAPTOP-ZH-0412", "ip": "192.0.2.45"}
    events = await outbox(session, VIEWED)
    assert len(events) == 1
    event = events[0]
    assert event.actor_id == who
    assert event.aggregate_id == by_key("sealed").id
    assert event.payload["ticketId"] == INCIDENT
    assert event.payload["payloadSha256"] == item.meta.payload_sha256
    assert event.activity_processed_at is not None
    assert LEAK_VALUE not in dumps(event.payload)
    assert LEAK_TITLE not in dumps(event.payload)


@pytest.mark.parametrize(
    "who", ["avogel", "tadmin", "aweber", "slead", "jmeier", "both", "adminresponder"]
)
async def test_every_other_role_gets_403_for_every_item(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, who: str
) -> None:
    caller.use(who)
    for key in ("sealed", "unlinked", "cid"):
        response = await _raw(client, key)
        assert response.status_code == 403, (who, key, response.text)
        assert LEAK_VALUE not in response.text
    unknown = await client.get("/signals/00000000-0000-0000-0000-000000000099/raw")
    assert unknown.status_code == 403
    assert await outbox(session, VIEWED) == []


async def test_a_platform_admin_or_auditor_next_to_a_responder_role_is_excluded(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for who in ("both", "adminresponder"):
        caller.use(who)
        response = await _raw(client, "sealed")
        assert response.status_code == 403
        assert response.json()["details"]["reason"] == "role_excluded"


@pytest.mark.parametrize(
    ("who", "key"),
    [
        ("rkeller", "unlinked"),
        ("skaufmann", "unlinked"),
        ("rkeller", "dlp"),
        ("rkeller", "cid"),
        ("lmeier", "sealed"),
        ("rkeller", "history"),
        ("rkeller", "expired"),
    ],
)
async def test_unlinked_unreadable_or_cross_classification_items_answer_404(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, who: str, key: str
) -> None:
    """``unlinked`` is never readable by a person. ``dlp``'s source has the ceiling cid,
    and rkeller is cleared confidential; ``cid`` is a cid work item above his clearance.
    lmeier is an analyst of another team who cannot read the work item of ``sealed``.
    ``history`` is linked but never recorded, ``expired`` linked after the purge."""
    caller.use(who)
    response = await _raw(client, key)
    assert response.status_code == 404, response.text
    assert response.json()["details"] == {}
    assert await outbox(session, VIEWED) == []


async def test_an_unknown_id_answers_like_a_hidden_one(
    client: httpx.AsyncClient,
) -> None:
    hidden = await _raw(client, "unlinked")
    unknown = await client.get("/signals/00000000-0000-0000-0000-000000000099/raw")
    assert hidden.status_code == unknown.status_code == 404
    assert hidden.json() == unknown.json()


async def test_need_to_know_fields_stay_masked_at_any_depth(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The mail is confidential, and the caller is cleared for it."""
    response = await _raw(client, "sealed")
    item = BronzeRawItem.model_validate(response.json())
    assert item.payload is not None
    assert HR_VALUE not in response.text
    user = item.payload["user"]
    assert isinstance(user, dict)
    assert user["uebaHr"] == MASKED
    assert user["mail"] == LEAK_VALUE
    evidence = item.payload["evidence"]
    assert isinstance(evidence, list)
    assert isinstance(evidence[1], dict)
    assert evidence[1]["hr"] == MASKED
    assert set(item.masked_fields) == {"user.uebaHr", "evidence.1.hr"}
    event = (await outbox(session, VIEWED))[0]
    assert event.payload["maskedFields"] == 2
    assert event.payload["revealedFields"] == []


async def test_the_hr_grant_reveals_a_well_formed_envelope_and_the_view_names_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """``uebaHr`` is a malformed envelope (no topic): masked for everyone."""
    caller.use("hrkeller")
    response = await _raw(client, "sealed")
    item = BronzeRawItem.model_validate(response.json())
    assert item.payload is not None
    evidence = item.payload["evidence"]
    assert isinstance(evidence, list)
    assert isinstance(evidence[1], dict)
    hr = evidence[1]["hr"]
    assert isinstance(hr, dict)
    assert hr["value"] == HR_VALUE
    user = item.payload["user"]
    assert isinstance(user, dict)
    assert user["uebaHr"] == MASKED
    event = (await outbox(session, VIEWED))[0]
    assert event.payload["revealedFields"] == ["evidence.1.hr"]
    assert HR_VALUE not in dumps(event.payload)


async def test_a_cid_item_is_shown_where_cid_reveal_holds(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The dlp item carries its source's ceiling (cid) on a confidential work item.
    skaufmann is cleared for cid and works the case: cid.reveal holds."""
    caller.use("skaufmann")
    item = BronzeRawItem.model_validate((await _raw(client, "dlp")).json())
    assert item.meta.classification.value == "cid"
    assert item.payload is not None
    assert item.payload["device"] == {"name": "LAPTOP-ZH-0412", "ip": "192.0.2.45"}


async def test_a_cid_item_without_cid_reveal_masks_every_value(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A cid-cleared responder who reads the work item by a plain read grant: the raw view
    is allowed, but without cid.reveal on the work item every value is masked. The same
    caller reads the confidential item of the same work item unmasked."""
    caller.use("granted")
    response = await _raw(client, "dlp")
    assert response.status_code == 200, response.text
    item = BronzeRawItem.model_validate(response.json())
    assert item.payload is not None
    assert set(item.payload) == {"alertId", "device", "evidence", "title", "user"}
    assert all(value == MASKED for value in item.payload.values())
    assert set(item.masked_fields) == set(item.payload)
    for value in (LEAK_VALUE, LEAK_TITLE, "192.0.2.45", HR_VALUE):
        assert value not in response.text
    sealed = BronzeRawItem.model_validate((await _raw(client, "sealed")).json())
    assert sealed.payload is not None
    assert sealed.payload["device"] != MASKED


async def test_the_raw_item_of_a_cid_work_item_for_its_cleared_responder(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    response = await _raw(client, "cid")
    assert response.status_code == 200, response.text
    event = (await outbox(session, VIEWED))[0]
    assert event.payload["ticketId"] == CID_INCIDENT
    assert event.payload["classification"] == "cid"


async def test_evidence_copies_and_dropped_payloads(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """Exactly one record per view."""
    kept = BronzeRawItem.model_validate((await _raw(client, "kept")).json())
    assert kept.meta.state is BronzeState.RETAINED
    assert kept.meta.held_at is not None
    dropped = BronzeRawItem.model_validate((await _raw(client, "dropped")).json())
    assert dropped.payload is None
    assert dropped.meta.payload_dropped is not None
    fresh = BronzeRawItem.model_validate((await _raw(client, "fresh")).json())
    assert fresh.meta.state is BronzeState.RECORDED
    assert len(await outbox(session, VIEWED)) == 3


async def test_a_tampered_item_is_never_shown_and_the_failure_is_audited(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    response = await _raw(client, "tampered")
    assert response.status_code == 409
    assert response.json()["details"] == {"reason": "bronze_integrity"}
    assert LEAK_VALUE not in response.text
    assert HR_VALUE not in response.text
    failures = await outbox(session, INTEGRITY)
    assert len(failures) == 1
    assert failures[0].payload["check"] == "payload_hash"
    assert failures[0].actor_id == "rkeller"
    assert await outbox(session, VIEWED) == []


async def test_no_raw_value_reaches_a_log_line(
    client: httpx.AsyncClient, caller: Caller, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with structlog.testing.capture_logs() as captured:
        for who in ("rkeller", "hrkeller", "skaufmann", "aweber"):
            caller.use(who)
            for key in ("sealed", "tampered", "dlp", "cid", "unlinked", "kept"):
                await _raw(client, key)
            await client.get(f"/tickets/{INCIDENT}/lineage")
    text = caplog.text + json.dumps(captured, default=str)
    for value in (LEAK_VALUE, HR_VALUE, LEAK_TITLE, "192.0.2.45", "203.0.113.47"):
        assert value not in text
