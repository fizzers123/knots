"""SM-001: the decision runner, its fallback (S4) and held batches (LR-7), with real flow
runs in the sandbox."""

import json
import uuid
from datetime import UTC, datetime

import pytest
from pydantic import JsonValue
from sqlalchemy import select, update

from vibesoar_contracts.decisions import (
    AUDIT_DECISION_RECORDED,
    DecisionStatus,
    FallbackReason,
    Verdict,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.flows import DecisionPoint, FlowRunStatus, RunEnvironment
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings

from .conftest import Repo, Sessions, decision_notebook, register

POINT = DecisionPoint.SAMPLE_SCORE
NOW = datetime(2026, 10, 31, 9, tzinfo=UTC)
GOOD = """
import knots

for item in knots.batch():
    context = item["context"]
    n = context.get("n", 0) if isinstance(context, dict) else 0
    knots.emit_score(
        str(item["subject"]),
        n,
        [{"name": "failed_sign_ins", "weight": 100.0, "value": float(n), "points": float(n)}],
        verdict="review" if n >= 60 else "low_risk",
    )
"""


def runner_for(sessions: Sessions, repo: Repo, **settings: float) -> decisions.DecisionRunner:
    flows = FlowRunner(sessions, repo.repository(), SandboxSettings(), now=lambda: NOW)
    return decisions.DecisionRunner(flows, decisions.DecisionSettings.model_validate(settings))


async def ask(
    sessions: Sessions,
    subject: str,
    context: dict[str, JsonValue],
    point: DecisionPoint = POINT,
) -> uuid.UUID:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        return await decisions.request(session, point, subject, context, now=NOW)


async def row_of(owner: Sessions, decision_id: uuid.UUID) -> db.Decision:
    async with owner() as session, session.begin():
        row = await session.get(db.Decision, decision_id, populate_existing=True)
        assert row is not None
        return row


async def events(owner: Sessions) -> list[db.OutboxEvent]:
    async with owner() as session, session.begin():
        return list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == AUDIT_DECISION_RECORDED)
            )
        )


def flow(repo: Repo, flow_id: str, code: str, **meta: str) -> str:
    repo.write(flow_id, "flow.ipynb", decision_notebook(code, **meta))
    repo.write(flow_id, "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    return repo.commit(f"{flow_id}")


async def test_without_a_flow_the_knots_default_decides_and_says_so(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """The context is kept only while pending; the event carries ids and statuses, no values."""
    decision_id = await ask(sessions, "user:sample-a", {"failedSignIns": 3, "newCountries": 1})
    assert (await row_of(owner, decision_id)).status is DecisionStatus.PENDING

    assert await runner_for(sessions, repo).decide_pending(POINT) == 1

    row = await row_of(owner, decision_id)
    view = decisions.decision_of(row)
    assert (view.status, view.fallback_reason) == (DecisionStatus.FALLBACK, FallbackReason.NO_FLOW)
    assert view.decided_by is None
    assert view.score is not None
    assert (view.score.score, view.score.verdict) == (32, Verdict.LOW_RISK)
    assert row.input is None
    [event] = await events(owner)
    assert event.payload["status"] == "fallback"
    assert event.payload["fallbackReason"] == "no_flow"
    assert "failedSignIns" not in json.dumps(event.payload)


async def test_an_unsafe_point_without_a_flow_fails_closed(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    point = DecisionPoint.FIREWALL_CHANGE_RISK
    decision_id = await ask(sessions, "ticket:FW-CHG-48250", {"ruleId": 88}, point)
    await runner_for(sessions, repo).decide_pending(point)
    view = decisions.decision_of(await row_of(owner, decision_id))
    assert view.status is DecisionStatus.FALLBACK
    assert view.assessment is not None
    assert (view.assessment.verdict, view.assessment.risk_class) == (
        Verdict.UNKNOWN,
        RiskClass.HIGH,
    )
    assert [f.message_key for f in view.assessment.findings] == ["decision.fallback.no_flow"]


async def test_a_score_without_a_registered_default_fails(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    point = DecisionPoint.UEBA_USER_RISK
    decision_id = await ask(sessions, "user:jmeier", {}, point)
    await runner_for(sessions, repo).decide_pending(point)
    view = decisions.decision_of(await row_of(owner, decision_id))
    assert (view.status, view.fallback_reason, view.score) == (
        DecisionStatus.FAILED,
        FallbackReason.NO_FLOW,
        None,
    )


async def test_the_prod_flow_decides_and_names_its_version(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    commit = flow(repo, "sample-a", GOOD)
    await register(owner, repo, "sample-a", commit)
    quiet = await ask(sessions, "user:sample-q", {"n": 10})
    loud = await ask(sessions, "user:sample-l", {"n": 70})

    assert await runner_for(sessions, repo).decide_pending(POINT) == 2

    for decision_id, verdict in ((quiet, Verdict.LOW_RISK), (loud, Verdict.REVIEW)):
        view = decisions.decision_of(await row_of(owner, decision_id))
        assert view.status is DecisionStatus.DECIDED
        assert view.decided_by is not None
        assert (view.decided_by.flow_id, view.decided_by.version) == ("sample-a", 1)
        assert view.decided_by.commit_sha == commit
        assert view.score is not None
        assert view.score.verdict is verdict
    async with owner() as session, session.begin():
        [run] = list(
            await session.scalars(
                select(db.FlowRun).where(
                    db.FlowRun.flow_id == "sample-a",
                    db.FlowRun.environment == RunEnvironment.PROD,
                )
            )
        )
    assert (run.environment, run.status, run.input_count) == (
        RunEnvironment.PROD,
        FlowRunStatus.SUCCEEDED,
        2,
    )


@pytest.mark.parametrize(
    ("code", "fields"),
    [
        (
            GOOD.replace('"failed_sign_ins"', '"made_up_factor"'),
            ["factors.0.name"],
        ),
        (GOOD.replace("n,\n", "str(n),\n"), ["score"]),
        (GOOD.replace('"review" if', '"malicious" if'), ["verdict"]),
    ],
    ids=["outside-the-catalog", "broken-schema", "verdict-of-another-point"],
)
async def test_a_rejected_record_falls_back_naming_fields_only(
    owner: Sessions, sessions: Sessions, repo: Repo, code: str, fields: list[str]
) -> None:
    commit = flow(repo, "sample-b", code)
    await register(owner, repo, "sample-b", commit)
    decision_id = await ask(sessions, "user:sample-r", {"n": 70})
    await runner_for(sessions, repo).decide_pending(POINT)
    view = decisions.decision_of(await row_of(owner, decision_id))
    assert (view.status, view.fallback_reason) == (
        DecisionStatus.FALLBACK,
        FallbackReason.RECORD_REJECTED,
    )
    [event] = await events(owner)
    assert event.payload["rejectedFields"] == fields


async def test_skipped_and_silent_items_fall_back(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    code = """
import knots

for item in knots.batch():
    if item["subject"] == "user:sample-skip":
        knots.skip(str(item["id"]))
"""
    commit = flow(repo, "sample-c", code)
    await register(owner, repo, "sample-c", commit)
    skipped = await ask(sessions, "user:sample-skip", {})
    silent = await ask(sessions, "user:sample-silent", {})
    await runner_for(sessions, repo).decide_pending(POINT)
    reasons = [
        decisions.decision_of(await row_of(owner, i)).fallback_reason for i in (skipped, silent)
    ]
    assert reasons == [FallbackReason.SKIPPED, FallbackReason.NO_RECORD]


async def test_a_failing_run_holds_its_batch_then_falls_back(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """The batch is held with a backoff, nothing lost (LR-7); after the retries the KNOTS
    default decides."""
    commit = flow(repo, "sample-d", "raise ValueError('broken')")
    await register(owner, repo, "sample-d", commit)
    decision_id = await ask(sessions, "user:sample-h", {"failedSignIns": 1})

    await runner_for(sessions, repo, max_attempts=3, retry_seconds=60).decide_pending(POINT)
    held = await row_of(owner, decision_id)
    assert (held.status, held.attempts) == (DecisionStatus.PENDING, 1)
    assert held.not_before is not None
    assert held.not_before > NOW
    assert held.input is not None

    async with owner() as session, session.begin():
        await session.execute(
            update(db.Decision).where(db.Decision.id == decision_id).values(not_before=None)
        )
    await runner_for(sessions, repo, max_attempts=2, retry_seconds=0).decide_pending(POINT)
    view = decisions.decision_of(await row_of(owner, decision_id))
    assert (view.status, view.fallback_reason) == (
        DecisionStatus.FALLBACK,
        FallbackReason.RUN_FAILED,
    )
    assert view.score is not None


async def test_one_bad_item_does_not_take_the_batch_down(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    code = GOOD.replace(
        "for item in knots.batch():\n",
        "for item in knots.batch():\n    if item['subject'] == 'user:sample-bad':\n"
        "        raise ValueError('bad')\n",
    )
    commit = flow(repo, "sample-e", code)
    await register(owner, repo, "sample-e", commit)
    good = await ask(sessions, "user:sample-good", {"n": 5})
    bad = await ask(sessions, "user:sample-bad", {"n": 5})
    await runner_for(sessions, repo, max_attempts=2, retry_seconds=0).decide_pending(POINT)
    statuses = [decisions.decision_of(await row_of(owner, i)).status for i in (good, bad)]
    assert statuses == [DecisionStatus.DECIDED, DecisionStatus.FALLBACK]


async def test_two_flows_for_one_point_run_neither(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    await register(owner, repo, "sample-f", flow(repo, "sample-f", GOOD))
    await register(owner, repo, "sample-g", flow(repo, "sample-g", GOOD))
    decision_id = await ask(sessions, "user:sample-x", {"n": 70})
    await runner_for(sessions, repo).decide_pending(POINT)
    view = decisions.decision_of(await row_of(owner, decision_id))
    assert view.fallback_reason is FallbackReason.AMBIGUOUS_FLOWS
    async with owner() as session, session.begin():
        prod_runs = select(db.FlowRun).where(db.FlowRun.environment == RunEnvironment.PROD)
        assert list(await session.scalars(prod_runs)) == []


async def test_a_pending_request_is_reused_and_wrong_subjects_are_refused(
    owner: Sessions, sessions: Sessions
) -> None:
    first = await ask(sessions, "user:sample-y", {"n": 1})
    again = await ask(sessions, "user:sample-y", {"n": 2})
    assert first == again
    row = await row_of(owner, first)
    assert row.input == {"context": {"n": 2}}
    with pytest.raises(decisions.DecisionRequestError):
        await ask(sessions, "ticket:FW-CHG-48250", {}, POINT)
    with pytest.raises(decisions.DecisionRequestError):
        await ask(sessions, "user:sample-z", {"blob": "x" * 70_000})
