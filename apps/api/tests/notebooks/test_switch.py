"""The capability switch (ND11) and its equivalence runs: a second platform admin, a passing
run of exactly the PROD Gold version within 24 hours, ``legacy`` at once."""

import uuid
from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.notebooks import EquivalenceRunStatus
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, Caller, outbox_count, outbox_since, records_and_notes
from .content import GOLD
from .helpers import flow_to_prod

BASE = "/capabilities/detection"


def _reason(response: httpx.Response) -> str:
    reason = response.json()["details"]["reason"]
    assert isinstance(reason, str)
    return reason


async def _run(
    session: AsyncSession,
    caller: Caller,
    version: int,
    *,
    by: str = "admin1",
    status: EquivalenceRunStatus = EquivalenceRunStatus.PASSED,
    hours: float = 1,
) -> str:
    """A finished equivalence run, as the worker writes it (NB-034)."""
    passed = status is EquivalenceRunStatus.PASSED
    row = db.GoldEquivalenceRunRow(
        id=uuid.uuid4(),
        capability="detection",
        gold_version=version,
        requested_by=by,
        justification=JUSTIFICATION,
        started_at=caller.now - timedelta(hours=hours + 1),
        ended_at=caller.now - timedelta(hours=hours),
        status=status,
        consumers=["correlation"],
        compared=10,
        differing=0 if passed else 1,
        differing_consumers=[] if passed else ["correlation"],
    )
    session.add(row)
    await session.flush()
    return str(row.id)


async def test_equivalence_runs(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """The runs are listed newest first."""
    caller.use("admin1")
    none = await client.post(
        f"{BASE}/equivalence-runs", json={"goldVersion": 1, "justification": JUSTIFICATION}
    )
    assert (none.status_code, _reason(none)) == (409, "version_mismatch")
    version = await flow_to_prod(client, session, caller, GOLD)
    caller.use("lmeier")
    denied = await client.post(
        f"{BASE}/equivalence-runs", json={"goldVersion": version, "justification": JUSTIFICATION}
    )
    assert (denied.status_code, _reason(denied)) == (403, "no_rule")
    caller.use("admin1")
    orchestration = await client.post(
        "/capabilities/orchestration/equivalence-runs",
        json={"goldVersion": 1, "justification": JUSTIFICATION},
    )
    assert (orchestration.status_code, _reason(orchestration)) == (409, "no_contract")
    before = await outbox_count(session)
    started = await client.post(
        f"{BASE}/equivalence-runs", json={"goldVersion": version, "justification": JUSTIFICATION}
    )
    assert started.status_code == 202, started.text
    assert (started.json()["status"], started.json()["requestedBy"]) == ("running", "admin1")
    events = await outbox_since(session, before)
    assert await records_and_notes(session, events) == [("capability.equivalence_requested", 0, 1)]
    run = await _run(session, caller, version, hours=0.5)
    caller.use("aweber")
    listed = (await client.get(f"{BASE}/equivalence-runs")).json()
    assert listed[0]["id"] == run


async def test_the_switch(client: httpx.AsyncClient, session: AsyncSession, caller: Caller) -> None:
    version = await flow_to_prod(client, session, caller, GOLD)
    passed = await _run(session, caller, version, by="admin1")
    failed = await _run(session, caller, version, by="admin1", status=EquivalenceRunStatus.FAILED)
    stale = await _run(session, caller, version, by="admin1", hours=30)

    def body(run: str | None, gold: int | None = version, mode: str = "gold") -> dict[str, object]:
        return {
            "mode": mode,
            "goldVersion": gold,
            "equivalenceRunId": run,
            "justification": JUSTIFICATION,
        }

    caller.use("pfrei")
    lead = await client.post(f"{BASE}/switch", json=body(passed))
    assert (lead.status_code, _reason(lead)) == (403, "no_rule")
    caller.use("admin1")
    own = await client.post(f"{BASE}/switch", json=body(passed))
    assert (own.status_code, _reason(own)) == (403, "same_person")
    caller.use("admin2")
    for run, reason in (
        (failed, "equivalence_failed"),
        (stale, "equivalence_stale"),
        (str(uuid.uuid4()), "equivalence_missing"),
    ):
        response = await client.post(f"{BASE}/switch", json=body(run))
        assert (response.status_code, _reason(response)) == (409, reason)
    mismatch = await client.post(f"{BASE}/switch", json=body(passed, gold=version + 1))
    assert (mismatch.status_code, _reason(mismatch)) == (409, "version_mismatch")
    missing = await client.post(f"{BASE}/switch", json=body(None, gold=None))
    assert missing.status_code == 422
    before = await outbox_count(session)
    ok = await client.post(f"{BASE}/switch", json=body(passed))
    assert ok.status_code == 200, ok.text
    assert (ok.json()["mode"], ok.json()["switchedBy"]) == ("gold", "admin2")
    events = await outbox_since(session, before)
    assert await records_and_notes(session, events) == [("capability.switched", 0, 1)]
    again = await client.post(f"{BASE}/switch", json=body(passed))
    assert (again.status_code, _reason(again)) == (409, "already_in_mode")
    caller.use("admin1")
    back = await client.post(f"{BASE}/switch", json=body(None, gold=None, mode="legacy"))
    assert back.status_code == 200, back.text
    assert back.json()["mode"] == "legacy"
    orchestration = await client.post(
        "/capabilities/orchestration/switch", json=body(None, gold=None, mode="legacy")
    )
    assert (orchestration.status_code, _reason(orchestration)) == (409, "no_contract")


async def test_a_failed_runs_code_is_listed_unchanged(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """AN-043: the worker's code of a failed run that compared nothing reaches the list as
    written; a run that found differences and an older row carry none."""
    version = await flow_to_prod(client, session, caller, GOLD)
    differing = await _run(session, caller, version, status=EquivalenceRunStatus.FAILED, hours=3)
    row = db.GoldEquivalenceRunRow(
        id=uuid.uuid4(),
        capability="detection",
        gold_version=version,
        requested_by="admin1",
        justification=JUSTIFICATION,
        started_at=caller.now - timedelta(hours=2),
        ended_at=caller.now - timedelta(hours=1),
        status=EquivalenceRunStatus.FAILED,
        consumers=["correlation"],
        code="gold_not_current",
    )
    session.add(row)
    await session.flush()
    caller.use("aweber")
    listed = {r["id"]: r for r in (await client.get(f"{BASE}/equivalence-runs")).json()}
    current = listed[str(row.id)]
    assert (current["status"], current["code"], current["compared"]) == (
        "failed",
        "gold_not_current",
        0,
    )
    assert "code" not in listed[differing] or listed[differing]["code"] is None
