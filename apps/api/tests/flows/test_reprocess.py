"""Reprocess requests over HTTP (LY-020, LAYERS L9, BD-001): a platform admin requests with
a justification, a SOC lead who is not the requester approves or rejects; one audit record
per step and no activity entry; the approval queues the worker."""

import uuid
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_api.flows.reprocess import REPROCESS_TASK
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Role
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep, ReprocessRun, ReprocessStatus
from vibesoar_layers.bronze import BronzeItem, BronzeWriter
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.settings import BronzeSettings

from .conftest import NOW, Caller, Repo, assert_one_record_each, make_principal, outbox_since
from .test_content_tests import queued_jobs, second_in_test
from .test_flows import XDR, flow, promote_body, shadow_reviewed

JUSTIFICATION = "Defender XDR v1 rejected medium alerts after the vendor's schema change"
DUAL = make_principal("dual", Role.PLATFORM_ADMIN, Role.SOC_LEAD)
"""Holds both roles: the four-eyes rule, not the role table, stops them approving."""


@pytest.fixture
def xdr(repo: Repo) -> str:
    repo.copy_flow(XDR)
    return repo.commit("Defender XDR flow with scenarios")


async def rejected_items(session: AsyncSession, received: datetime, count: int, tag: str) -> None:
    """Items the PROD version 1 rejected, written to Bronze as the intake does (system
    scope only for the write, in a savepoint)."""
    items = [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=XDR,
            event_kind="alert",
            occurred_at=received - timedelta(minutes=5),
            received_at=received,
            outcome=BronzeOutcome.REJECTED,
            step=BronzeStep.FLOW,
            transport_id=f"x-{tag}-{i}",
            payload={"id": f"da-{tag}-{i}", "severity": "medium"},
            reason="schema",
            flow_id=XDR,
            flow_version=1,
        )
        for i in range(count)
    ]
    savepoint = await session.begin_nested()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await BronzeWriter(BronzeSettings(enabled=True)).write(session, items)
    await savepoint.commit()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def fixed_in_prod(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """Version 1 (the one that rejected items) retired, version 2 in PROD."""
    await second_in_test(client, session, caller, repo)
    second = (await flow(client)).versions[1]
    caller.use("admin3")
    shadow = await shadow_reviewed(session, 2, 1)
    promoted = await client.post(
        f"/flows/{XDR}/versions/2/promote-prod", json=promote_body(second, shadow=(shadow,))
    )
    assert promoted.status_code == 200, promoted.text
    assert (await flow(client)).prod_version == 2


def body(start: timedelta, end: timedelta, **changes: object) -> dict[str, object]:
    return {
        "window": {"from": (NOW - start).isoformat(), "to": (NOW - end).isoformat()},
        "reasonCode": "vendor_schema_change",
        "justification": JUSTIFICATION,
        "flowVersion": 2,
        **changes,
    }


async def test_request_approve_and_reject_with_four_eyes_and_one_record_each(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """The requester holding both roles still cannot decide their own request. The list is
    newest first; both runs were requested at ``NOW``, so by id."""
    await fixed_in_prod(client, session, caller, repo)
    await rejected_items(session, NOW - timedelta(hours=2), 3, "in")
    await rejected_items(session, NOW - timedelta(days=19, hours=12), 1, "old")
    url = f"/flows/{XDR}/reprocess-runs"
    recent = body(timedelta(hours=3), timedelta(0))

    for name in ("lmeier", "pfrei", "aweber"):
        caller.use(name)
        refused = await client.post(url, json=recent)
        assert refused.status_code == 403, name
    caller.use("admin1")
    stale = await client.post(url, json={**recent, "flowVersion": 1})
    assert (stale.status_code, stale.json()["details"]["reason"]) == (409, "prod_changed")
    nothing = await client.post(url, json=body(timedelta(days=10), timedelta(days=9)))
    assert nothing.json()["details"]["reason"] == "prod_not_newer"
    expired = await client.post(url, json=body(timedelta(days=20), timedelta(days=19)))
    assert expired.json()["details"]["reason"] == "window_outside_retention"
    short = await client.post(url, json={**recent, "justification": "too short"})
    assert short.status_code == 422

    before = await outbox_since(session, 0)
    created = await client.post(url, json=recent)
    assert created.status_code == 201, created.text
    run = ReprocessRun.model_validate(created.json())
    assert (run.status, run.flow_version, run.requested_by, run.justification) == (
        ReprocessStatus.REQUESTED,
        2,
        "admin1",
        JUSTIFICATION,
    )
    [requested] = (await outbox_since(session, len(before)))[:1]
    assert requested.event_type == "flow.reprocess_requested"
    assert requested.payload["justification"] == JUSTIFICATION
    assert requested.payload["rejectingVersions"] == [{"version": 1, "items": 3}]
    await assert_one_record_each(session, [requested])

    caller.principal = DUAL
    own = ReprocessRun.model_validate((await client.post(url, json=recent)).json())
    decided = await client.post(f"/reprocess-runs/{own.id}/approve", json={"flowVersion": 2})
    assert (decided.status_code, decided.json()["details"]["reason"]) == (403, "own_request")
    caller.use("admin2")
    assert (
        await client.post(f"/reprocess-runs/{run.id}/approve", json={"flowVersion": 2})
    ).status_code == 403

    caller.use("pfrei")
    wrong = await client.post(f"/reprocess-runs/{run.id}/approve", json={"flowVersion": 1})
    assert wrong.json()["details"]["reason"] == "prod_changed"
    jobs = await queued_jobs(session, REPROCESS_TASK)
    count = len(await outbox_since(session, 0))
    approved = await client.post(
        f"/reprocess-runs/{run.id}/approve", json={"flowVersion": 2, "note": "Checked the fix"}
    )
    assert approved.status_code == 200, approved.text
    done = ReprocessRun.model_validate(approved.json())
    assert (done.status, done.decided_by, done.decided_at) == (
        ReprocessStatus.APPROVED,
        "pfrei",
        NOW,
    )
    assert await queued_jobs(session, REPROCESS_TASK) == jobs + 1
    [event] = await outbox_since(session, count)
    assert (event.event_type, event.payload["justification"]) == (
        "flow.reprocess_approved",
        JUSTIFICATION,
    )
    await assert_one_record_each(session, [event])
    again = await client.post(f"/reprocess-runs/{run.id}/approve", json={"flowVersion": 2})
    assert again.json()["details"]["reason"] == "not_requested"

    caller.use("mlead")
    count = len(await outbox_since(session, 0))
    rejected = await client.post(f"/reprocess-runs/{own.id}/reject", json={"flowVersion": 2})
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["status"] == "rejected"
    [event] = await outbox_since(session, count)
    assert event.event_type == "flow.reprocess_rejected"
    await assert_one_record_each(session, [event])
    missing = await client.post(
        "/reprocess-runs/00000000-0000-4000-8000-000000000000/reject", json={"flowVersion": 2}
    )
    assert missing.status_code == 404

    caller.use("aweber")
    listed = Page[ReprocessRun].model_validate((await client.get(url)).json())
    assert [r.id for r in listed.items] == sorted([run.id, own.id], reverse=True)
    first = Page[ReprocessRun].model_validate((await client.get(url, params={"limit": 1})).json())
    assert first.next_cursor is not None
    caller.use("lmeier")
    assert (await client.get(url)).status_code == 403


async def sealed_rejected_items(session: AsyncSession, received: datetime, count: int) -> None:
    """Items a broker sealed (ND3) and the intake then recorded as rejected by the PROD
    version 1 in ``bronze_outcomes`` (NB-021): the Bronze rows carry no outcome."""
    candidates = [
        SealCandidate(
            event_kind="alert",
            occurred_at=received - timedelta(minutes=5),
            size=40,
            transport_id=f"x-sealed-{i}",
            payload={"id": f"da-sealed-{i}", "severity": "medium"},
        )
        for i in range(count)
    ]
    savepoint = await session.begin_nested()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    writer = BronzeSealWriter(
        async_sessionmaker(),
        item_id=lambda source, transport: uuid.uuid5(uuid.NAMESPACE_URL, f"{source}/{transport}"),
        settings=BronzeSettings(enabled=True),
        clock=lambda: received,
    )
    receipts, _ = await writer.write(
        session, SealContext(XDR, "alerts", BronzeStep.INTAKE, connector_version=1), candidates
    )
    await record_outcomes(
        session,
        [
            ItemOutcome(
                r.received_at,
                r.item_id,
                BronzeOutcome.REJECTED,
                BronzeStep.FLOW,
                reason="schema",
                flow_id=XDR,
                flow_version=1,
            )
            for r in receipts
        ],
    )
    await savepoint.commit()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def test_a_request_counts_what_the_flow_rejected_of_sealed_items(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, xdr: str
) -> None:
    """NB-026: on notebooks the rejection of a sealed item is its ``bronze_outcomes`` row."""
    await fixed_in_prod(client, session, caller, repo)
    await sealed_rejected_items(session, NOW - timedelta(hours=2), 2)
    caller.use("admin1")
    before = await outbox_since(session, 0)
    created = await client.post(
        f"/flows/{XDR}/reprocess-runs", json=body(timedelta(hours=3), timedelta(0))
    )
    assert created.status_code == 201, created.text
    [requested] = (await outbox_since(session, len(before)))[:1]
    assert requested.payload["rejectingVersions"] == [{"version": 1, "items": 2}]
