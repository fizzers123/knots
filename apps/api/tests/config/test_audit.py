"""Every mutating route writes exactly one audit record and no activity entry: there is
no work item to note it on (BD-001). From deploy-test on the record carries the
justification (C7). Refusals write nothing."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.activation import ensure_baseline
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_db import models as db

from .conftest import (
    JUSTIFICATION,
    NOW,
    PROMOTION,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from .helpers import (
    HR_AFTER,
    HR_BEFORE,
    STATS_GONE,
    STATS_LINE,
    approve_owner,
    complete_shadow,
    deploy,
    promote,
    sync,
    version,
)


async def _one(
    session: AsyncSession, before: int, event_type: str, *, justification: str | None
) -> db.OutboxEvent:
    """One event, one audit record, no activity entry; the justification it carries."""
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [event_type]
    [(kind, entries, records)] = await records_and_notes(session, events)
    assert (kind, entries, records) == (event_type, 0, 1)
    payload = events[0].payload
    assert "ticketId" not in payload
    assert payload.get("justification") == justification
    record = await session.scalar(
        select(db.AuditRecord.details).where(
            db.AuditRecord.details["eventId"].astext == str(events[0].event_id)
        )
    )
    assert record is not None
    stored = record["payload"]
    assert isinstance(stored, dict)
    assert stored.get("justification") == justification
    return events[0]


async def test_each_step_writes_one_record_and_from_deploy_on_the_justification(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """v2 widens and is promoted; v3 narrows, is promoted, marked degraded and rolled
    back: each step one record, carrying the version's justification."""
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("v2")
    caller.use("admin1")

    before = await outbox_count(session)
    [registered] = await sync(client)
    event = await _one(session, before, "config.versions_synced", justification=None)
    first = event.payload["registered"]
    assert isinstance(first, list)
    assert isinstance(first[0], dict)
    assert first[0]["status"] == "validated"
    number = int(str(registered["version"]))
    compiled = (await version(client, number))["version"]
    assert isinstance(compiled, dict)

    before = await outbox_count(session)
    response = await client.post(
        f"/config/rbac/versions/{number}/access-test-runs",
        json={"compiledSha256": compiled["compiledSha256"]},
    )
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "passed"
    await _one(session, before, "config.access_tests_run", justification=None)

    before = await outbox_count(session)
    assert (await deploy(client, number)).status_code == 200
    await _one(session, before, "config.deployed_to_test", justification=JUSTIFICATION)

    before = await outbox_count(session)
    response = await client.post(
        f"/config/rbac/versions/{number}/access-test-runs",
        json={"compiledSha256": compiled["compiledSha256"]},
    )
    assert response.status_code == 202
    await _one(session, before, "config.access_tests_run", justification=JUSTIFICATION)

    before = await outbox_count(session)
    assert (await client.post(f"/config/rbac/versions/{number}/impact")).status_code == 200
    await _one(session, before, "config.impact_computed", justification=JUSTIFICATION)

    caller.later(minutes=1)
    caller.use("sbrunner")
    before = await outbox_count(session)
    assert (await approve_owner(client, number)).status_code == 200
    await _one(session, before, "config.owner_approved", justification=JUSTIFICATION)

    shadow = await complete_shadow(session, number, caller.now)
    caller.use("admin2")
    before = await outbox_count(session)
    assert (await promote(client, number, [shadow])).status_code == 200
    event = await _one(session, before, "config.promoted_to_prod", justification=PROMOTION)
    assert (event.payload["peopleGaining"], event.payload["peopleLosing"]) == (3, 0)

    caller.later(hours=1)
    repo.edit("roles", STATS_LINE, STATS_GONE)
    repo.commit("v3")
    caller.use("admin1")
    [registered] = await sync(client)
    v3 = int(str(registered["version"]))
    assert (await deploy(client, v3)).status_code == 200
    shadow = await complete_shadow(session, v3, caller.now)
    caller.use("admin2")
    assert (await promote(client, v3, [shadow])).status_code == 200

    caller.use("pfrei")
    before = await outbox_count(session)
    response = await client.post(
        f"/config/rbac/versions/{v3}/mark-degraded", json={"reason": "SOC leads lost stats"}
    )
    assert response.status_code == 200
    await _one(session, before, "config.degraded", justification=JUSTIFICATION)

    caller.use("admin1")
    before = await outbox_count(session)
    response = await client.post(
        "/config/rbac/rollback",
        json={"fromVersion": v3, "toVersion": number, "reason": "restore the statistics"},
    )
    assert response.status_code == 200, response.text
    await _one(session, before, "config.rolled_back", justification=JUSTIFICATION)


async def test_refusals_write_nothing(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.commit("v2")
    [registered] = await sync(client)
    number = int(str(registered["version"]))
    before = await outbox_count(session)
    assert (await deploy(client, number, "Too short.")).status_code == 422
    assert (await deploy(client, number, None)).status_code == 422
    caller.use("lmeier")
    assert (await client.post("/config/rbac/sync")).status_code == 403
    assert (await outbox_count(session)) == before


async def test_the_baseline_activation_is_audited_once_with_its_hash(
    session: AsyncSession,
) -> None:
    """A second ``ensure_baseline`` finds the baseline active and does nothing. Outside a
    request nothing binds the version: the record names the code baseline that decided
    until then (G10, CF-040)."""
    rows = list(
        await session.execute(
            select(db.ConfigVersion.compiled_sha256).where(
                db.ConfigVersion.version == 1, db.ConfigVersion.domain == ConfigDomainId.RBAC
            )
        )
    )
    [(digest,)] = rows
    before = await outbox_count(session)
    assert await ensure_baseline(session, NOW) == []
    assert await outbox_count(session) == before
    events = [
        e
        for e in await outbox_since(session, 0)
        if e.event_type == "config.baseline_activated" and e.payload["domain"] == "rbac"
    ]
    [event] = events
    assert event.payload["compiledSha256"] == digest
    assert event.actor_id is None
    assert event.payload["policyVersion"] == "code"
