"""getSignalRaw after the LY-040 security review: a canary (``testing``) row is never the
raw item, and a sealed item is compared with its hour's seal, so a consistent forgery
(payload, size and hash rewritten together behind the triggers) is caught."""

import hashlib
from datetime import timedelta

import httpx
from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import BronzeRawItem
from vibesoar_db import models as db
from vibesoar_layers.bronze import canonical

from .conftest import HR_VALUE, LEAK_VALUE, _raw_values, by_key, outbox

VIEWED = "bronze.raw_viewed"
INTEGRITY = "bronze.integrity_failed"
FORGED = canonical({"forged": "FABRICATED-EVIDENCE"}).decode()


def _forged_values() -> dict[str, object]:
    return {
        "payload": FORGED,
        "payload_bytes": len(FORGED.encode()),
        "payload_sha256": hashlib.sha256(FORGED.encode()).hexdigest(),
    }


async def _system(session: AsyncSession, on: bool) -> None:
    await session.execute(
        text("SELECT set_config('vibesoar.system_scope', :v, true)"), {"v": "on" if on else ""}
    )


async def _canary_row(session: AsyncSession, key: str, minutes_earlier: int) -> None:
    """A ``testing`` row of the signal's id, received before its real row (or alone), as
    ``app_rw`` in system scope: what the runtime login can write."""
    sig = by_key(key)
    received = sig.received_at.replace(second=0) - timedelta(minutes=minutes_earlier)
    await _system(session, on=True)
    try:
        await session.execute(
            text("SELECT bronze_ensure_partitions(CAST(:d AS date), 1)"),
            {"d": received.date()},
        )
        await session.execute(
            insert(db.BronzeEvent).values(
                **_raw_values(sig, testing=True, received_at=received, **_forged_values())
            )
        )
    finally:
        await _system(session, on=False)


async def test_the_raw_view_never_shows_a_testing_row(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """A canary row of a linked signal's id, earlier than its real row: the real row shows.
    A linked signal whose only row is a canary row has no raw item."""
    await _canary_row(session, "fresh", minutes_earlier=1)
    response = await client.get(f"/signals/{by_key('fresh').id}/raw")
    assert response.status_code == 200, response.text
    item = BronzeRawItem.model_validate(response.json())
    assert item.meta.testing is False
    assert item.payload is not None
    assert item.payload["alertId"] == "da-fresh"
    assert "FABRICATED" not in response.text
    await _canary_row(session, "history", minutes_earlier=0)
    hidden = await client.get(f"/signals/{by_key('history').id}/raw")
    assert hidden.status_code == 404
    assert "FABRICATED" not in hidden.text
    assert len(await outbox(session, VIEWED)) == 1


async def test_a_consistent_forgery_of_a_sealed_item_answers_409_and_is_audited(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    sealed = by_key("sealed")
    await session.execute(text("RESET ROLE"))
    await session.execute(text("SET LOCAL session_replication_role = replica"))
    await session.execute(
        text(
            "UPDATE bronze_events SET payload = :payload, payload_bytes = :payload_bytes, "
            "payload_sha256 = :payload_sha256 WHERE id = :i"
        ),
        {**_forged_values(), "i": sealed.id},
    )
    await session.execute(text("SET LOCAL session_replication_role = origin"))
    await session.execute(text("SET LOCAL ROLE app_rw"))

    response = await client.get(f"/signals/{sealed.id}/raw")
    assert response.status_code == 409, response.text
    assert response.json()["details"] == {"reason": "bronze_integrity"}
    for value in ("FABRICATED", LEAK_VALUE, HR_VALUE):
        assert value not in response.text
    failures = await outbox(session, INTEGRITY)
    assert len(failures) == 1
    assert failures[0].payload["check"] == "seal_root"
    assert failures[0].payload["sourceId"] == sealed.source_id
    assert failures[0].actor_id == "rkeller"
    assert await outbox(session, VIEWED) == []


async def test_a_row_added_to_a_sealed_hour_answers_409(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    sealed = by_key("sealed")
    other = by_key("unlinked")
    await _system(session, on=True)
    try:
        await session.execute(
            insert(db.BronzeEvent).values(
                **_raw_values(
                    other,
                    source_id=sealed.source_id,
                    received_at=sealed.received_at.replace(second=5),
                )
            )
        )
    finally:
        await _system(session, on=False)
    response = await client.get(f"/signals/{sealed.id}/raw")
    assert response.status_code == 409, response.text
    failures = await outbox(session, INTEGRITY)
    assert [f.payload["check"] for f in failures] == ["seal_count"]
    assert await outbox(session, VIEWED) == []
