"""A recorded shadow run plans at most 50 batches (LY-T2, LAYERS L8, LY-040): a request
for 51 is refused before anything is stored, audited or queued; 50 is accepted."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.flows.content_tests import REPLAY_TASK
from vibesoar_contracts.content_tests import MAX_SHADOW_BATCHES, ShadowRun

from .conftest import NOW, Caller, Repo, outbox_count
from .test_content_tests import queued_jobs, second_in_test
from .test_flows import XDR


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow with scenarios")


async def test_a_recorded_shadow_run_plans_at_most_50_batches(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    del xdr
    candidate = await second_in_test(client, session, caller, repo)
    caller.use("admin3")
    url = f"/flows/{XDR}/versions/2/shadow-runs"
    recorded = {
        "from": (NOW - timedelta(days=2)).isoformat(),
        "to": (NOW - timedelta(hours=1)).isoformat(),
    }
    assert MAX_SHADOW_BATCHES == 50
    before, jobs = await outbox_count(session), await queued_jobs(session, REPLAY_TASK)

    refused = await client.post(
        url, json={"commitSha": candidate, "batches": 51, "recorded": recorded}
    )

    assert refused.status_code == 422, refused.text
    assert await outbox_count(session) == before, "nothing audited"
    assert await queued_jobs(session, REPLAY_TASK) == jobs, "no replay queued"
    assert (await client.get(url)).json()["items"] == [], "no run stored"

    accepted = await client.post(
        url, json={"commitSha": candidate, "batches": 50, "recorded": recorded}
    )
    assert accepted.status_code == 202, accepted.text
    assert ShadowRun.model_validate(accepted.json()).batches_planned == 50
    assert await queued_jobs(session, REPLAY_TASK) == jobs + 1
