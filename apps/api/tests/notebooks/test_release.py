"""NB-025: a KNOTS release reaches PROD through the propose, test, deploy and promote path.
The release commits ``capabilities/`` as knots@privatbank.example (origin ``upgrade``,
author ``knots``); admin1 deploys it to TEST, admin2 promotes it. The deployer is the
first pair of eyes and never the second (``own_deployment``)."""

from typing import Final

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import facts
from vibesoar_contracts.connector_content import ConnectorVersionOrigin

from .conftest import Caller, Repo
from .content import INTAKE, REQUESTS
from .helpers import complete_shadow, connector_row, promote, registered, sync, to_test

RELEASE: Final = "knots@privatbank.example"


def _as_release(repo: Repo) -> None:
    repo.git("commit", "-q", "--amend", "--no-edit", "--reset-author", email=RELEASE)


async def test_a_release_deployed_by_admin1_is_promoted_by_admin2(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    _as_release(repo)
    caller.use("admin1")
    answer = await sync(client)
    for stem in (INTAKE, REQUESTS):
        [number] = registered(answer, stem)
        number = await to_test(client, session, caller, stem, number=number, deployer="admin1")
        row = await connector_row(session, stem, number)
        assert (row.origin, row.author_id, row.deployed_by) == (
            ConnectorVersionOrigin.UPGRADE,
            "knots",
            "admin1",
        )
        assert await facts.release_facts(session, row) == (True, True)
        shadow = await complete_shadow(session, stem, number, caller.now)
        caller.use("admin1")
        own = await promote(client, stem, number, shadow)
        assert own.status_code == 403
        assert own.json()["details"]["reason"] == "own_deployment"
        caller.use("admin2")
        done = await promote(client, stem, number, shadow)
        assert done.status_code == 200, done.text
        assert done.json()["status"] == "in_prod"


async def test_a_personal_commit_is_no_release(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    legacy: list[str],
) -> None:
    number = await to_test(client, session, caller, INTAKE, deployer="admin1")
    row = await connector_row(session, INTAKE, number)
    assert (row.origin, row.author_id) == (ConnectorVersionOrigin.COMMIT, "admin1")
    assert await facts.release_facts(session, row) == (False, True)
