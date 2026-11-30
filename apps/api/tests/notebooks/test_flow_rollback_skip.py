"""NB-080: a flow kind's rollback returns to the immediately previous PROD version only,
and never skips a degraded one to restore an older version that a promotion blocked.

v1 in PROD; v2 promoted with ``restorePrevious: blocked`` (v1 must not come back); v2's
canary fails (degraded); v3 promoted with ``allowed`` (v2 may come back, it is the one it
replaced); v3's canary fails. The rollback of v3 must not land on v1: v2, the immediately
previous version, is degraded, so there is no one-person way back. Before NB-080 the target
was "the most recent retired version that never failed a canary", v1, and only v3's own
``restorePrevious`` was read."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import JUSTIFICATION, Caller, Repo
from .content import SILVER
from .helpers import flow_shadow, flow_to_test, nb, promote, registered, sync
from .test_flow_life_cycle import _change, _degrade, _reason, _two


async def test_a_rollback_never_skips_a_degraded_version_past_a_blocked_restore(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    first, second = await _two(client, session, caller, repo, "blocked")
    await _degrade(session, SILVER, second)
    _change(repo, marker="third")
    caller.use("admin1")
    [third] = registered(await sync(client), SILVER)
    await flow_to_test(client, session, caller, SILVER, number=third)
    shadow = await flow_shadow(session, SILVER, third, second, caller.now)
    caller.use("admin2")
    promoted = await promote(client, SILVER, third, [shadow], restorePrevious="allowed")
    assert promoted.status_code == 200, promoted.text
    await _degrade(session, SILVER, third)

    caller.use("admin3")
    for target in (first, second):
        response = await client.post(
            f"{nb(SILVER)}/rollback",
            json={"fromVersion": third, "toVersion": target, "justification": JUSTIFICATION},
        )
        assert response.status_code == 409, response.text
        assert _reason(response) == "no_previous_version"
    state = (await client.get(nb(SILVER))).json()
    assert state["prodVersion"] == third
