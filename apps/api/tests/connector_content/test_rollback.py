"""Degraded and the bounded rollback (ADR 0018 section 5, step 10), as CN-001's policy
tests: refused when not degraded, not to the immediate predecessor, or past
``restorePrevious: blocked``; allowed otherwise and audited."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db import models as db

from .conftest import Caller, Repo, outbox_count, outbox_since
from .helpers import READ_AFTER, READ_BEFORE, XDR, row, to_prod


async def _degrade(client: httpx.AsyncClient, caller: Caller, number: int, who: str) -> None:
    caller.later(hours=1)
    caller.use(who)
    response = await client.post(
        f"/connectors/{XDR}/versions/{number}/mark-degraded",
        json={"reason": "the canary of the XDR flow failed"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "degraded"


async def _rollback(
    client: httpx.AsyncClient, caller: Caller, frm: int, to: int, who: str = "admin1"
) -> httpx.Response:
    caller.use(who)
    return await client.post(
        f"/connectors/{XDR}/rollback",
        json={"fromVersion": frm, "toVersion": to, "reason": "alerts are missing"},
    )


async def test_rollback_of_a_degraded_version_to_its_predecessor(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """A SOC lead may mark a version degraded; the author may roll it back."""
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_prod(client, session, caller, repo, XDR)
    refused = await _rollback(client, caller, number, 1)
    assert refused.status_code == 409
    assert refused.json()["details"]["reason"] == "not_degraded"

    caller.use("aweber")
    response = await client.post(
        f"/connectors/{XDR}/versions/{number}/mark-degraded", json={"reason": "x"}
    )
    assert response.status_code == 403
    soc_lead = "pfrei"
    await _degrade(client, caller, number, soc_lead)
    summary = (await client.get("/connectors/definitions")).json()
    [xdr] = [d for d in summary if d["connectorId"] == XDR]
    assert xdr["rollbackVersion"] == 1
    assert (await _rollback(client, caller, number, 1, who="pfrei")).status_code == 403

    before = await outbox_count(session)
    author = "admin1"
    done = await _rollback(client, caller, number, 1, who=author)
    assert done.status_code == 200, done.text
    assert done.json()["prod"] == {
        "connectorId": XDR,
        "version": 1,
        "commitSha": None,
        "status": "in_prod",
    }
    [event] = await outbox_since(session, before)
    assert event.event_type == "connector.rolled_back"
    assert (event.payload["fromVersion"], event.payload["toVersion"]) == (number, 1)
    restored = await row(session, XDR, 1)
    assert restored.restored_by == "admin1"
    assert (await row(session, XDR, number)).status.value == "retired"
    kinds = [
        a.kind.value
        for a in await session.scalars(
            select(db.ConnectorActivation)
            .where(db.ConnectorActivation.connector_id == XDR)
            .order_by(db.ConnectorActivation.activated_at, db.ConnectorActivation.id)
        )
    ]
    assert kinds == ["baseline", "promote", "rollback"]


async def test_rollback_goes_to_the_immediate_predecessor_only(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    second = await to_prod(client, session, caller, repo, XDR)
    repo.edit(XDR, "limits: { pageSize: 500", "limits: { pageSize: 400")
    third = await to_prod(client, session, caller, repo, XDR)
    await _degrade(client, caller, third, "admin3")
    skipping = await _rollback(client, caller, third, 1)
    assert skipping.status_code == 409
    assert skipping.json()["details"]["reason"] == "not_immediate_predecessor"
    stale = await _rollback(client, caller, second, 1)
    assert stale.status_code == 409
    assert stale.json()["details"]["reason"] == "version_mismatch"
    assert (await _rollback(client, caller, third, second)).status_code == 200


async def test_a_rolled_back_version_is_never_restored_by_a_second_rollback(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """CN-040 security review (CN-T5): v2 was degraded and rolled back to v1; marking v1
    degraded then must not offer v2 back (the contract refuses a later target, 422; the
    facts no longer name one)."""
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    second = await to_prod(client, session, caller, repo, XDR)
    await _degrade(client, caller, second, "admin1")
    assert (await _rollback(client, caller, second, 1)).status_code == 200
    await _degrade(client, caller, 1, "admin1")
    summary = (await client.get("/connectors/definitions")).json()
    [xdr] = [d for d in summary if d["connectorId"] == XDR]
    assert xdr["rollbackVersion"] is None
    assert (await _rollback(client, caller, 1, second)).status_code == 422
    assert (await row(session, XDR, second)).status.value == "retired"


async def test_rollback_never_passes_restore_previous_blocked(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    repo.edit(XDR, READ_BEFORE, READ_AFTER)
    number = await to_prod(client, session, caller, repo, XDR, restorePrevious="blocked")
    await _degrade(client, caller, number, "admin1")
    response = await _rollback(client, caller, number, 1)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "restore_blocked"


async def test_only_the_prod_version_is_marked_degraded(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The baseline has no predecessor: a fix is a new commit through the life cycle."""
    await _degrade(client, caller, 1, "admin1")
    again = await client.post(
        f"/connectors/{XDR}/versions/1/mark-degraded", json={"reason": "again"}
    )
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "already_degraded"
    response = await _rollback(client, caller, 2, 1)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "version_mismatch"
    response = await client.post(
        f"/connectors/{XDR}/rollback", json={"fromVersion": 1, "toVersion": 1, "reason": "x"}
    )
    assert response.status_code == 422
