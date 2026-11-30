"""The read routes: a version as reviewers read it, the owner review's read path, the
evidence bundle (audited) and the kernel page."""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_db import models as db

from .conftest import Caller, Repo, outbox_count, outbox_since, records_and_notes
from .content import DET, INTAKE, ISOLATE, REQUESTS, SILVER, intake, notebook
from .helpers import detail, nb, registered, sync, to_prod, to_test


async def test_a_version_as_reviewers_read_it(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    repo.write(
        f"{DET}/{file_of(INTAKE)}",
        notebook(intake(), markdown="# Alerts <script>alert(1)</script> [x](javascript:1)\n"),
    )
    repo.commit("markup in a markdown cell")
    await sync(client)
    response = await client.get(f"{nb(INTAKE)}/versions/1")
    assert response.status_code == 200, response.text
    found = response.json()
    assert found["meta"]["kind"] == "bronze_intake"
    assert sorted(found["meta"]["requests"]) == ["alerts_v2", "health"]
    html = found["notebook"]["cells"][0]["html"]
    assert "<script" not in html
    assert "javascript:" not in html
    assert found["notebook"]["cells"][1]["html"] == ""
    assert found["testSource"].startswith('"""The test')
    version = found["version"]
    for key in ("testSha256", "requestsSha256", "manifestSha256", "codeSha256"):
        assert isinstance(version[key], str), key
        assert len(version[key]) == 64, key
    caller.use("pfrei")
    assert (await client.get(f"{nb(SILVER)}/versions/1")).status_code == 200
    caller.use("lmeier")
    assert (await client.get(f"{nb(INTAKE)}/versions/1")).status_code == 403


async def test_the_owner_reads_exactly_the_version_under_approval(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    number = await to_test(client, session, caller, ISOLATE)
    caller.use("sbrunner")
    assert (await client.get(f"{nb(ISOLATE)}/versions/{number}")).status_code == 200
    assert (await client.get(f"{nb(INTAKE)}/versions/2")).status_code == 404
    assert (await client.get(nb(ISOLATE))).status_code == 403
    assert (await client.get(f"{nb(ISOLATE)}/versions/{number}/promotion-gate")).status_code == 403
    assert (await client.get(f"{nb(ISOLATE)}/versions/{number}/evidence")).status_code == 403
    caller.use("approver2")
    assert (await client.get(f"{nb(ISOLATE)}/versions/{number}")).status_code == 403


async def test_evidence_is_audited(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    number = await to_prod(client, session, caller, INTAKE)
    caller.use("pfrei")
    assert (await client.get(f"{nb(INTAKE)}/versions/{number}/evidence")).status_code == 403
    caller.use("aweber")
    before = await outbox_count(session)
    response = await client.get(f"{nb(INTAKE)}/versions/{number}/evidence")
    assert response.status_code == 200, response.text
    found = response.json()
    assert found["gate"]["allowed"] is True
    assert found["version"]["version"] == number
    assert found["testRunIds"]
    assert found["scenarioRunIds"]
    assert found["shadowRunIds"]
    events = await outbox_since(session, before)
    assert await records_and_notes(session, events) == [("notebook.evidence_read", 0, 1)]


async def test_the_kernel_page(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    await sync(client)
    idle = (await client.get(f"{nb(REQUESTS)}/kernel")).json()
    assert (idle["kernelId"], idle["state"]) == ("requests:defender-endpoint", "stopped")
    assert idle["queueLimit"] == 4
    assert idle["idleStopMinutes"] == 15
    assert (await client.get(f"{nb(SILVER)}/kernel")).status_code == 404
    caller.use("admin1")
    number = await to_prod(client, session, caller, INTAKE, number=2)
    session.add(
        db.KernelLease(
            kernel_id="intake:defender-xdr",
            holder="worker:knots-worker-1:7",
            acquired_at=caller.now - timedelta(minutes=3),
            heartbeat_at=caller.now - timedelta(seconds=2),
        )
    )
    await session.flush()
    running = (await client.get(f"{nb(INTAKE)}/kernel")).json()
    assert (running["state"], running["version"], running["holder"]) == (
        "running",
        number,
        "worker:knots-worker-1:7",
    )
    assert running["memoryLimitBytes"] == 512 * 1024 * 1024
    assert "landlock" in running["confinement"]


async def test_version_detail_needs_the_registered_files(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    [first] = registered(await sync(client), INTAKE)
    version = await detail(client, INTAKE, first)
    assert version["status"] == "validated"
