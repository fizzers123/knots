"""Steps of the connector life cycle as the tests drive them: through the API, and, where
the worker does the work (CN-021, CN-022, CN-023), by writing its results the way the
worker will (``app_rw`` may only update the result columns of a running row)."""

from datetime import datetime, timedelta

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorShadowKind,
    ConnectorShadowStatus,
)
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, PROMOTION, Caller, Repo

XDR = "defender-xdr"
MDE = "defender-endpoint"
MDO = "defender-office"
READ_BEFORE = 'payload: { from: "", drop: [/@knots.event] }'
READ_AFTER = 'payload: { from: "" }'
"""A read-only change of Defender XDR: the alert payload keeps the annotation."""
ISOLATE = "    endpoint.isolate: { request: action }\n"
BLOCK_BEFORE = "endpoint.block_ioc: { request: action }"
BLOCK_AFTER = "endpoint.block_ioc: { request: action, riskClass: critical }"
"""An action change of Defender for Endpoint: the IOC block raised to critical."""
PURGE_BEFORE = "mail.purge: { request: action }"
PURGE_AFTER = "mail.purge: { request: action, riskClass: critical }"


async def row(session: AsyncSession, connector_id: str, number: int) -> db.ConnectorVersion:
    found = await session.scalar(
        select(db.ConnectorVersion)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.version == number,
        )
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


async def sync(client: httpx.AsyncClient) -> list[dict[str, object]]:
    response = await client.post("/connectors/definitions/sync")
    assert response.status_code == 200, response.text
    registered: list[dict[str, object]] = response.json()["registered"]
    return registered


async def version(client: httpx.AsyncClient, connector_id: str, number: int) -> dict[str, object]:
    response = await client.get(f"/connectors/{connector_id}/versions/{number}")
    assert response.status_code == 200, response.text
    found: dict[str, object] = response.json()["version"]
    return found


async def pass_tests(
    session: AsyncSession, connector_id: str, number: int, now: datetime, *, passed: bool = True
) -> None:
    """The worker's replay and script tests (CN-022, CN-023) on the queued runs."""
    target = await row(session, connector_id, number)
    await session.execute(
        update(db.ConnectorTestRun)
        .where(
            db.ConnectorTestRun.version_id == target.id,
            db.ConnectorTestRun.status == ConnectorRunStatus.RUNNING,
        )
        .values(
            status=ConnectorRunStatus.PASSED if passed else ConnectorRunStatus.FAILED,
            tests_total=4,
            tests_passed=4 if passed else 3,
            tests_failed=0 if passed else 1,
            failed_test_ids=[] if passed else ["replay:alerts_v2"],
            finished_at=now + timedelta(seconds=5),
        )
        .execution_options(synchronize_session=False)
    )
    session.add(
        db.ConnectorCheck(
            version_id=target.id,
            kind=ConnectorCheckKind.REPLAY,
            passed=passed,
            compiled_sha256=target.compiled_sha256,
            failures=[] if passed else [{"testId": "replay:alerts_v2", "reason": "mismatch"}],
            failure_count=0 if passed else 1,
            checked_at=now + timedelta(seconds=5),
        )
    )
    await session.flush()


async def pass_scenarios(
    session: AsyncSession,
    connector_id: str,
    number: int,
    now: datetime,
    *,
    failing: ConnectorScenarioCheck | None = None,
) -> None:
    """The worker's generated checks and author scenarios in a TEST tenant (CN-022)."""
    target = await row(session, connector_id, number)
    runs = await session.scalars(
        select(db.ConnectorScenarioRun).where(
            db.ConnectorScenarioRun.version_id == target.id,
            db.ConnectorScenarioRun.status == ConnectorRunStatus.RUNNING,
        )
    )
    for run in list(runs):
        fails = run.check is failing
        await session.execute(
            update(db.ConnectorScenarioRun)
            .where(db.ConnectorScenarioRun.id == run.id)
            .values(
                status=ConnectorRunStatus.FAILED if fails else ConnectorRunStatus.PASSED,
                failures=[{"expectationId": "purity", "reason": "state_changed"}] if fails else [],
                finished_at=now + timedelta(seconds=30),
            )
            .execution_options(synchronize_session=False)
        )
    await session.flush()


async def complete_shadow(
    session: AsyncSession,
    connector_id: str,
    number: int,
    now: datetime,
    *,
    polls: int = 3,
    missing: int = 0,
) -> list[str]:
    """The worker's read shadow (CN-021) after ``polls`` polls; returns the run ids."""
    target = await row(session, connector_id, number)
    runs = list(
        await session.scalars(
            select(db.ConnectorShadowRun).where(
                db.ConnectorShadowRun.version_id == target.id,
                db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
            )
        )
    )
    for run in runs:
        values: dict[str, object] = {
            "status": ConnectorShadowStatus.COMPLETED,
            "ended_at": now + timedelta(hours=1),
        }
        if run.kind is ConnectorShadowKind.READ:
            values |= {"polls": polls, "same_count": 40 * polls, "missing_count": missing}
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == run.id)
            .values(values)
            .execution_options(synchronize_session=False)
        )
    await session.flush()
    return [str(r.id) for r in runs]


async def deploy(
    client: httpx.AsyncClient,
    connector_id: str,
    number: int,
    justification: str | None = JUSTIFICATION,
) -> httpx.Response:
    current = await version(client, connector_id, number)
    body: dict[str, object] = {
        "commitSha": current["commitSha"],
        "contentSha256": current["contentSha256"],
        "note": "change",
    }
    if justification is not None:
        body["justification"] = justification
    return await client.post(f"/connectors/{connector_id}/versions/{number}/deploy-test", json=body)


async def approve_owner(
    client: httpx.AsyncClient,
    connector_id: str,
    number: int,
    current: dict[str, object] | None = None,
) -> httpx.Response:
    """As the caller; ``current`` is the version as an admin saw it (else read now)."""
    if current is None:
        current = await version(client, connector_id, number)
    return await client.post(
        f"/connectors/{connector_id}/versions/{number}/approve-owner",
        json={
            "contentSha256": current["contentSha256"],
            "compiledSha256": current["compiledSha256"],
            "scriptHashes": current["scriptHashes"],
            "note": "the CISO office agrees with the action change",
        },
    )


def promote_body(
    current: dict[str, object], shadow: list[str], **overrides: object
) -> dict[str, object]:
    body: dict[str, object] = {
        "commitSha": current["commitSha"],
        "contentSha256": current["contentSha256"],
        "compiledSha256": current["compiledSha256"],
        "scriptHashes": current["scriptHashes"],
        "reviewedShadowRunIds": shadow,
        "justification": PROMOTION,
        "restorePrevious": "allowed",
        "note": "reviewed the diff, the tests and the shadow",
    }
    body.update(overrides)
    return body


async def promote(
    client: httpx.AsyncClient,
    connector_id: str,
    number: int,
    shadow: list[str],
    **overrides: object,
) -> httpx.Response:
    current = await version(client, connector_id, number)
    return await client.post(
        f"/connectors/{connector_id}/versions/{number}/promote-prod",
        json=promote_body(current, shadow, **overrides),
    )


async def to_test(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    connector_id: str,
    *,
    message: str = "connector change",
    author: str = "admin1",
    deployer: str | None = None,
) -> int:
    """Commit what ``repo`` holds, sync, pass the tests, deploy and pass the scenarios."""
    repo.commit(message, email=f"{author}@privatbank.example")
    caller.use(author)
    registered = [r for r in await sync(client) if r["connectorId"] == connector_id]
    entry = registered[-1]
    number = entry["version"]
    assert isinstance(number, int)
    assert entry["status"] == "validated", await version(client, connector_id, number)
    await pass_tests(session, connector_id, number, caller.now)
    caller.use(deployer or author)
    response = await deploy(client, connector_id, number)
    assert response.status_code == 200, response.text
    await pass_scenarios(session, connector_id, number, caller.now)
    return number


async def to_prod(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    connector_id: str,
    *,
    owner: bool = False,
    promoter: str = "admin2",
    **overrides: object,
) -> int:
    number = await to_test(client, session, caller, repo, connector_id)
    if owner:
        caller.use("sbrunner")
        approved = await approve_owner(client, connector_id, number)
        assert approved.status_code == 200, approved.text
    shadow = await complete_shadow(session, connector_id, number, caller.now)
    caller.use(promoter)
    response = await promote(client, connector_id, number, shadow, **overrides)
    assert response.status_code == 200, response.text
    return number
