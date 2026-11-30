"""LY-032: an optional definition (the lakehouse) reaches PROD through the life cycle as
its first version: authored and deployed by admin1, approved by the owner team (it holds
named statements), promoted by a second admin; no PROD to shadow against, nothing retired,
the switch names no previous version."""

import shutil
from pathlib import Path

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db import models as db

from .conftest import Caller, Repo
from .helpers import approve_owner, promote, to_test, version

LAKEHOUSE = "databricks-lakehouse"
SHIPPED = Path(__file__).resolve().parents[4] / "connectors" / LAKEHOUSE


async def test_a_first_version_goes_through_four_eyes_and_the_owner(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    shutil.copytree(SHIPPED, repo.path / "connectors" / LAKEHOUSE)
    number = await to_test(client, session, caller, repo, LAKEHOUSE, message="lakehouse v1")
    current = await version(client, LAKEHOUSE, number)
    assert (number, current["status"], current["ownerApprovalRequired"]) == (1, "in_test", True)

    caller.use("admin2")
    refused = await promote(client, LAKEHOUSE, number, [])
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "owner_approval_missing"
    caller.use("sbrunner")
    approved = await approve_owner(client, LAKEHOUSE, number)
    assert approved.status_code == 200, approved.text
    caller.use("admin1")
    own = await promote(client, LAKEHOUSE, number, [])
    assert own.status_code == 403, own.text

    caller.use("admin2")
    gate = (await client.get(f"/connectors/{LAKEHOUSE}/versions/{number}/promotion-gate")).json()
    [shadow] = [c for c in gate["checks"] if c["name"] == "shadow"]
    assert shadow["waived"]
    promoted = await promote(client, LAKEHOUSE, number, [])
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"
    switch = await session.scalar(
        select(db.ConnectorActivation).where(db.ConnectorActivation.connector_id == LAKEHOUSE)
    )
    assert switch is not None
    assert (switch.kind.value, switch.from_version_id, switch.activated_by) == (
        "promote",
        None,
        "admin2",
    )
