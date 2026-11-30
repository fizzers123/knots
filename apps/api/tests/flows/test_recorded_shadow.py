"""Recorded shadow runs over HTTP (LY-020, LAYERS L8): the ``recorded`` window of
``startFlowShadowRun``, its audit record, the queued replay, and the gate."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.flows.content_tests import REPLAY_TASK
from vibesoar_contracts.content_tests import ShadowRun, ShadowRunStatus
from vibesoar_db.models import Flow as FlowRow
from vibesoar_db.models import ShadowRun as ShadowRunRow

from .conftest import NOW, Caller, Repo, assert_one_record_each, outbox_count, outbox_since
from .test_content_tests import gate, queued_jobs, second_in_test
from .test_flows import XDR


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow with scenarios")


def window(start: timedelta, end: timedelta) -> dict[str, str]:
    return {"from": (NOW - start).isoformat(), "to": (NOW - end).isoformat()}


async def test_a_recorded_window_starts_a_replay_audited_once_and_queued(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """A disabled flow still has a PROD version to replay against. Completed, the replay counts
    toward the gate and is listed as recorded (L8)."""
    candidate = await second_in_test(client, session, caller, repo)
    caller.use("admin3")
    url = f"/flows/{XDR}/versions/2/shadow-runs"
    too_old = await client.post(
        url,
        json={
            "commitSha": candidate,
            "recorded": window(timedelta(days=7, hours=1), timedelta(days=6)),
        },
    )
    assert (too_old.status_code, too_old.json()["details"]["reason"]) == (409, "recorded_window")
    ahead = await client.post(
        url, json={"commitSha": candidate, "recorded": window(timedelta(hours=2), -timedelta(1))}
    )
    assert ahead.json()["details"]["reason"] == "recorded_window"
    too_long = await client.post(
        url, json={"commitSha": candidate, "recorded": window(timedelta(days=8), timedelta(0))}
    )
    assert too_long.status_code == 422

    await session.execute(update(FlowRow).values(enabled=False))
    before = await outbox_count(session)
    jobs = await queued_jobs(session, REPLAY_TASK)
    response = await client.post(
        url,
        json={
            "commitSha": candidate,
            "batches": 5,
            "recorded": window(timedelta(days=2), timedelta(hours=1)),
        },
    )
    assert response.status_code == 202, response.text
    shadow = ShadowRun.model_validate(response.json())
    assert (shadow.recorded, shadow.window_from, shadow.window_to) == (
        True,
        NOW - timedelta(days=2),
        NOW - timedelta(hours=1),
    )
    assert (shadow.status, shadow.batches_planned, shadow.prod_version) == (
        ShadowRunStatus.RUNNING,
        5,
        1,
    )
    [event] = await outbox_since(session, before)
    assert event.event_type == "flow.replay_started"
    assert (event.payload["windowFrom"], event.payload["sourceId"]) == (
        (NOW - timedelta(days=2)).isoformat(),
        XDR,
    )
    await assert_one_record_each(session, [event])
    assert await queued_jobs(session, REPLAY_TASK) == jobs + 1

    await session.execute(
        update(ShadowRunRow)
        .where(ShadowRunRow.id == shadow.id)
        .values(
            status=ShadowRunStatus.COMPLETED,
            batches=3,
            same=100,
            ended_at=NOW + timedelta(minutes=5),
        )
    )
    check = (await gate(client, 2)).checks[3]
    assert (check.passed, check.shadow_batches) == (True, 3)
    assert check.shadow_run_ids == [shadow.id]
    assert check.recorded_shadow_run_ids == [shadow.id]
    listed = await client.get(url)
    assert listed.json()["items"][0]["recorded"] is True


async def test_a_flow_without_bronze_batches_has_no_recorded_window(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    candidate = await second_in_test(client, session, caller, repo)
    caller.use("admin3")
    await session.execute(update(FlowRow).values(source_id="portal"))
    refused = await client.post(
        f"/flows/{XDR}/versions/2/shadow-runs",
        json={"commitSha": candidate, "recorded": window(timedelta(days=1), timedelta(0))},
    )
    assert (refused.status_code, refused.json()["details"]["reason"]) == (409, "not_recorded")
