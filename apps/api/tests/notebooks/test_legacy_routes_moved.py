"""NB-080, ND16: the old flow and connector routes never change a capability notebook.

A moved flow keeps its ``flows`` row (ND13) and a Bronze or Act notebook keeps its
connector chain (``<capability>--<stem>``), so the old routes found them and changed them
outside the notebook life cycle: ``rollbackFlow`` restored a version past a promotion's
``restorePrevious: blocked`` (the notebook route refuses it), and the connector routes
marked a notebook version degraded or rolled it back with ``connector.*`` records. Each
answers 409 ``moved_to_notebooks`` now, changes nothing and records nothing, and the
canary overview (the home, the capability and the automation pages) and ``getFlow`` no
longer offer ``rollbackFlow`` for such a flow: its card links to the flow, which opens its
notebook page, where the notebook's rollback is."""

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db import models as db

from .conftest import JUSTIFICATION, Caller, Repo
from .content import INTAKE, SILVER
from .helpers import flow_id_of, mark_tested, nb, registered, sync, to_prod
from .test_flow_life_cycle import _change, _degrade, _reason, _two


async def _events(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(db.OutboxEvent)) or 0)


async def test_the_legacy_flow_routes_answer_moved_to_notebooks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The deploy's own rule passes, yet the legacy routes refuse; nothing is restored past
    the blocked promotion, the canary overview offers no legacy rollback (its rollback is the
    notebook's), and the refused calls write no ``flow.*`` record."""
    first, second = await _two(client, session, caller, repo, "blocked")
    await _degrade(session, SILVER, second)
    flow_id = await flow_id_of(session, SILVER)
    before = await _events(session)

    caller.use("admin3")
    rollback = await client.post(
        f"/flows/{flow_id}/rollback",
        json={"fromVersion": second, "toVersion": first, "reason": JUSTIFICATION},
    )
    assert rollback.status_code == 409, rollback.text
    assert _reason(rollback) == "moved_to_notebooks"

    commit = _change(repo, marker="legacy")
    caller.use("admin1")
    [third] = registered(await sync(client), SILVER)
    await mark_tested(session, SILVER, third, caller.now)
    after_sync = await _events(session)
    deployed = await client.post(
        f"/flows/{flow_id}/versions/{third}/deploy-test", json={"commitSha": commit}
    )
    assert (deployed.status_code, _reason(deployed)) == (409, "moved_to_notebooks")
    state = (await client.get(nb(SILVER))).json()
    assert state["prodVersion"] == second
    overview = (await client.get("/canary/overview")).json()
    [item] = [i for i in overview["items"] if i.get("flowId") == flow_id]
    assert item["degraded"] is True
    assert item.get("rollbackVersion") is None
    legacy_view = (await client.get(f"/flows/{flow_id}")).json()
    assert legacy_view.get("rollbackVersion") is None
    assert after_sync >= before
    assert await _events(session) == after_sync


async def test_the_legacy_connector_routes_answer_moved_to_notebooks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    """The source's connector baseline is version 1 (``legacy``), so the notebook's is
    later."""
    number = await to_prod(client, session, caller, INTAKE)
    assert number > 1
    chain = f"detection--{INTAKE}"
    before = await _events(session)

    caller.use("admin2")
    degraded = await client.post(
        f"/connectors/{chain}/versions/{number}/mark-degraded",
        json={"reason": JUSTIFICATION},
    )
    assert degraded.status_code == 409, degraded.text
    assert _reason(degraded) == "moved_to_notebooks"
    rolled = await client.post(
        f"/connectors/{chain}/rollback",
        json={"fromVersion": number, "toVersion": number - 1, "reason": JUSTIFICATION},
    )
    assert rolled.status_code == 409, rolled.text
    assert _reason(rolled) == "moved_to_notebooks"

    version = (await client.get(nb(INTAKE))).json()["versions"][-1]
    assert version["status"] == "in_prod"
    assert await _events(session) == before
