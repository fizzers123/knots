"""Steps of the notebook life cycle as the tests drive them: through the API, and, where
the worker does the work (NB-016, NB-023), by writing its results the way the worker will
(``app_rw`` may only update the result columns of a running row)."""

import uuid
from datetime import datetime, timedelta
from decimal import Decimal

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorShadowStatus,
)
from vibesoar_contracts.content_tests import ScenarioRunStatus, ShadowRunStatus
from vibesoar_contracts.flows import FlowRunStatus, FlowVersionStatus, RunEnvironment
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, PROMOTION, Caller, Repo

DET = "detection"
Json = dict[str, object]


def nb(stem: str, capability: str = DET) -> str:
    return f"/capabilities/{capability}/notebooks/{stem}"


async def sync(client: httpx.AsyncClient) -> Json:
    response = await client.post("/notebooks/sync")
    assert response.status_code == 200, response.text
    found: Json = response.json()
    return found


def registered(answer: Json, stem: str, capability: str = DET) -> list[int]:
    refs = answer["registered"]
    assert isinstance(refs, list)
    return [r["version"] for r in refs if r["notebookId"] == f"{capability}/{stem}"]


def refusals(answer: Json) -> set[tuple[str, str]]:
    refused = answer["refused"]
    assert isinstance(refused, list)
    return {(r["path"], r["reason"]) for r in refused}


async def detail(client: httpx.AsyncClient, stem: str, number: int, capability: str = DET) -> Json:
    response = await client.get(f"{nb(stem, capability)}/versions/{number}")
    assert response.status_code == 200, response.text
    found: Json = response.json()["version"]
    return found


async def connector_row(session: AsyncSession, stem: str, number: int) -> db.ConnectorVersion:
    found = await session.scalar(
        select(db.ConnectorVersion)
        .where(
            db.ConnectorVersion.connector_id == f"{DET}--{stem}",
            db.ConnectorVersion.version == number,
        )
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


async def pass_tests(
    session: AsyncSession,
    stem: str,
    number: int,
    now: datetime,
    *,
    passed: bool = True,
    coverage: float = 100.0,
) -> None:
    """The worker's notebook test, replays and generated checks on the running runs
    (NB-016): tests, coverage of every code cell, and the replay check."""
    target = await connector_row(session, stem, number)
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
            script_coverage_percent=100.0 if passed else coverage,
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
    session: AsyncSession, stem: str, number: int, now: datetime, *, failing: bool = False
) -> None:
    """The worker's generated checks and author scenarios in a TEST tenant (NB-016)."""
    target = await connector_row(session, stem, number)
    runs = list(
        await session.scalars(
            select(db.ConnectorScenarioRun).where(
                db.ConnectorScenarioRun.version_id == target.id,
                db.ConnectorScenarioRun.status == ConnectorRunStatus.RUNNING,
            )
        )
    )
    for run in runs:
        await session.execute(
            update(db.ConnectorScenarioRun)
            .where(db.ConnectorScenarioRun.id == run.id)
            .values(
                status=ConnectorRunStatus.FAILED if failing else ConnectorRunStatus.PASSED,
                failures=[{"expectationId": "purity", "reason": "state_changed"}]
                if failing
                else [],
                finished_at=now + timedelta(seconds=30),
            )
            .execution_options(synchronize_session=False)
        )
    await session.flush()


async def complete_shadow(
    session: AsyncSession,
    stem: str,
    number: int,
    now: datetime,
    *,
    polls: int = 3,
    missing: int = 0,
) -> list[str]:
    """The worker's read or plan shadow (NB-023) after ``polls`` polls; the run ids."""
    target = await connector_row(session, stem, number)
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
        else:
            values |= {"plan_runs": polls, "plan_same": polls}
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
    stem: str,
    number: int,
    justification: str | None = JUSTIFICATION,
    *,
    capability: str = DET,
    **overrides: object,
) -> httpx.Response:
    current = await detail(client, stem, number, capability)
    body: dict[str, object] = {
        "commitSha": current["commitSha"],
        "notebookSha256": current["notebookSha256"],
        "note": "change",
    }
    if justification is not None:
        body["justification"] = justification
    body.update(overrides)
    return await client.post(f"{nb(stem, capability)}/versions/{number}/deploy-test", json=body)


def promote_body(current: Json, shadow: list[str], **overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "commitSha": current["commitSha"],
        "notebookSha256": current["notebookSha256"],
        "testSha256": current["testSha256"],
        "requestsSha256": current.get("requestsSha256"),
        "reviewedShadowRunIds": shadow,
        "justification": PROMOTION,
        "restorePrevious": "allowed",
        "note": "reviewed the diff, the tests and the shadow",
    }
    body.update(overrides)
    return body


async def promote(
    client: httpx.AsyncClient,
    stem: str,
    number: int,
    shadow: list[str],
    *,
    capability: str = DET,
    extra: dict[str, object] | None = None,
    **overrides: object,
) -> httpx.Response:
    current = await detail(client, stem, number, capability)
    return await client.post(
        f"{nb(stem, capability)}/versions/{number}/promote-prod",
        json=promote_body(current, shadow, **(extra or {}), **overrides),
    )


async def approve_owner(
    client: httpx.AsyncClient, stem: str, number: int, current: Json, **overrides: object
) -> httpx.Response:
    body: dict[str, object] = {
        "notebookSha256": current["notebookSha256"],
        "requestsSha256": current["requestsSha256"],
        "codeSha256": current["codeSha256"],
        "justification": "The CISO office agrees with the action change, CHG-60015.",
        "note": "approved",
    }
    body.update(overrides)
    return await client.post(f"{nb(stem)}/versions/{number}/approve-owner", json=body)


async def to_test(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    stem: str,
    *,
    number: int | None = None,
    deployer: str = "admin1",
) -> int:
    """Sync (if ``number`` is not known yet), pass the tests, deploy, pass the scenarios and
    the TEST pipeline run."""
    caller.use(deployer)
    if number is None:
        [number] = registered(await sync(client), stem)
    await pass_tests(session, stem, number, caller.now)
    response = await deploy(client, stem, number)
    assert response.status_code == 200, response.text
    await pass_scenarios(session, stem, number, caller.now)
    await pass_tests(session, stem, number, caller.now)
    return number


async def to_prod(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    stem: str,
    *,
    number: int | None = None,
    promoter: str = "admin2",
    owner: bool = False,
    **overrides: object,
) -> int:
    number = await to_test(client, session, caller, stem, number=number)
    current = await detail(client, stem, number)
    if owner:
        caller.use("sbrunner")
        approved = await approve_owner(client, stem, number, current)
        assert approved.status_code == 200, approved.text
    shadow = await complete_shadow(session, stem, number, caller.now)
    caller.use(promoter)
    response = await promote(client, stem, number, shadow, extra=overrides)
    assert response.status_code == 200, response.text
    return number


async def flow_id_of(session: AsyncSession, stem: str, capability: str = DET) -> str:
    found = await session.scalar(
        select(db.Flow.id).where(db.Flow.notebook_stem == stem, db.Flow.capability_id == capability)
    )
    assert found is not None
    return found


async def mark_tested(
    session: AsyncSession,
    stem: str,
    number: int,
    now: datetime,
    *,
    coverage: float = 100.0,
    passed: bool = True,
    capability: str = DET,
) -> None:
    """What the worker's test job stores for a flow kind (NB-016, as ``store_report``)."""
    flow_id = await flow_id_of(session, stem, capability)
    sufficient = passed and coverage >= 100
    await session.execute(
        update(db.FlowVersion)
        .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == number)
        .values(
            test_passed=passed,
            tests_run=4,
            tests_failed=0 if passed else 1,
            coverage_percent=Decimal(str(coverage)),
            test_ran_at=now,
            test_summary="PASSED",
            status=FlowVersionStatus.TESTED if sufficient else FlowVersionStatus.DRAFT,
        )
    )
    await session.flush()


async def flow_passed(
    session: AsyncSession,
    stem: str,
    number: int,
    now: datetime,
    *,
    scenarios: bool = True,
    pipeline: FlowRunStatus = FlowRunStatus.SUCCEEDED,
    capability: str = DET,
) -> None:
    """The worker's scenario runs and TEST pipeline run of a flow-kind version."""
    flow_id = await flow_id_of(session, stem, capability)
    if scenarios:
        runs = list(
            await session.scalars(
                select(db.ScenarioRun).where(
                    db.ScenarioRun.flow_id == flow_id,
                    db.ScenarioRun.version == number,
                    db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
                )
            )
        )
        for run in runs:
            await session.execute(
                update(db.ScenarioRun)
                .where(db.ScenarioRun.id == run.id)
                .values(status=ScenarioRunStatus.PASSED, ended_at=now + timedelta(seconds=30))
                .execution_options(synchronize_session=False)
            )
    session.add(
        db.FlowRun(
            id=uuid.uuid4(),
            flow_id=flow_id,
            version=number,
            environment=RunEnvironment.TEST,
            started_at=now,
            ended_at=now + timedelta(seconds=1),
            status=pipeline,
            input_count=10,
            output_count=10,
            rejected_count=0,
        )
    )
    await session.flush()


async def flow_shadow(
    session: AsyncSession, stem: str, candidate: int, prod: int, now: datetime
) -> str:
    """A completed flow shadow run of 3 batches, all records the same."""
    flow_id = await flow_id_of(session, stem)
    commit = await session.scalar(
        select(db.FlowVersion.commit_sha).where(
            db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == candidate
        )
    )
    assert commit is not None
    row = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=flow_id,
        candidate_version=candidate,
        candidate_commit_sha=commit,
        prod_version=prod,
        status=ShadowRunStatus.COMPLETED,
        started_at=now - timedelta(minutes=30),
        ended_at=now - timedelta(minutes=5),
        batches_planned=3,
        batches=3,
        same=120,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
    )
    session.add(row)
    await session.flush()
    return str(row.id)


async def flow_to_test(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    stem: str,
    *,
    number: int | None = None,
    deployer: str = "admin1",
    capability: str = DET,
) -> int:
    caller.use(deployer)
    if number is None:
        [number] = registered(await sync(client), stem, capability)
    await mark_tested(session, stem, number, caller.now, capability=capability)
    response = await deploy(client, stem, number, capability=capability)
    assert response.status_code == 200, response.text
    await flow_passed(session, stem, number, caller.now, capability=capability)
    return number


async def flow_to_prod(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    stem: str,
    *,
    number: int | None = None,
    promoter: str = "admin2",
    shadow_of: int | None = None,
) -> int:
    number = await flow_to_test(client, session, caller, stem, number=number)
    shadow = (
        []
        if shadow_of is None
        else [await flow_shadow(session, stem, number, shadow_of, caller.now)]
    )
    overrides: dict[str, object] = {}
    if stem == "gold":
        overrides["equivalenceRunId"] = await equivalence_passed(session, number, caller.now)
    caller.use(promoter)
    response = await promote(client, stem, number, shadow, extra=overrides)
    assert response.status_code == 200, response.text
    return number


def commit_change(
    repo: Repo, path: str, data: bytes, *, email: str = "admin1@privatbank.example"
) -> str:
    repo.write(path, data)
    return repo.commit(f"change {path}", email=email)


async def equivalence_passed(
    session: AsyncSession, version: int, now: datetime, *, by: str = "admin1", hours: float = 1
) -> str:
    """A passing equivalence run of the Gold version, as the worker writes it (NB-034)."""
    row = db.GoldEquivalenceRunRow(
        id=uuid.uuid4(),
        capability="detection",
        gold_version=version,
        requested_by=by,
        justification=JUSTIFICATION,
        started_at=now - timedelta(hours=hours + 1),
        ended_at=now - timedelta(hours=hours),
        status="passed",
        consumers=["correlation"],
        compared=10,
        differing=0,
        differing_consumers=[],
    )
    session.add(row)
    await session.flush()
    return str(row.id)
