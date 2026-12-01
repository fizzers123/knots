"""CF-021: shadow evaluation. The candidate in TEST decides every ``authorize()`` next to
PROD; only counts reach ``config_shadow_evaluations``."""

import asyncio
import statistics
import time
from contextlib import suppress
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vibesoar_api.authz.guard import authorize
from vibesoar_api.config_runtime.core import context as shadow_context
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.shadow import (
    MAX_BREAKDOWN,
    Change,
    ShadowBatch,
    ShadowKey,
    ShadowRecorder,
    change,
    merge_breakdown,
    primary_role,
)
from vibesoar_api.config_runtime.core.state import (
    Availability,
    Candidate,
    LoadedVersion,
    Snapshot,
)
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigProcessKind,
    ShadowBreakdown,
    ShadowCounts,
    ShadowEvaluation,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_db.models import ConfigShadowEvaluation
from vibesoar_policy.active import active_policy
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.engine import can
from vibesoar_policy.model import (
    Action,
    Context,
    Decision,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    allow,
    deny,
)

from .conftest import World, compiled_without_gp009

BASE = compile_baseline()

L1 = Principal(
    user_id="lmeier",
    display_name="L1",
    roles=frozenset({Role.ANALYST_L1, Role.EMPLOYEE}),
    group_ids=frozenset({"soc-l1"}),
    max_classification=Classification.CONFIDENTIAL,
)
L2 = Principal(
    user_id="rkeller",
    display_name="L2",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CONFIDENTIAL,
)
FW_REQUEST = Resource(
    kind=ResourceKind.TICKET,
    id="FW-REQ-31402",
    ticket_id="FW-REQ-31402",
    ticket_type=TicketType.FIREWALL_REQUEST,
    state="waiting_for_approval",
    classification=Classification.INTERNAL,
    assignment_group_id="network-security",
    requester_id="hmueller",
)
INCIDENT = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48213",
    ticket_id="SEC-INC-48213",
    ticket_type=TicketType.INCIDENT,
    state="contained",
    classification=Classification.CONFIDENTIAL,
    assignment_group_id="soc-l2",
)


def _loader(world: World, settings: ConfigRuntimeSettings | None = None) -> ConfigLoader:
    return ConfigLoader(
        sessions=world.sessions(),
        kind=ConfigProcessKind.API,
        settings=settings or ConfigRuntimeSettings(),
        content=NoContent(),
        instance="api:shadow:1",
    )


def _decide_many(loader: ConfigLoader, rounds: int) -> int:
    """Requests under the loader's snapshot; returns how many decisions were made."""
    decisions = 0
    for _ in range(rounds):
        with activate(loader.snapshot()):
            for principal in (L1, L2):
                for action in (Action.TICKET_READ, Action.TICKET_UPDATE, Action.TICKET_COMMENT):
                    for resource in (FW_REQUEST, INCIDENT):
                        decisions += 1
                        with suppress(ApiError):
                            authorize(principal, action, resource)
    return decisions


def _evaluation(world: World) -> ShadowEvaluation:
    with Session(world.owner) as s:
        row = s.execute(select(ConfigShadowEvaluation)).scalar_one()
        return ShadowEvaluation(
            id=str(row.id),
            domain=ConfigDomainId.RBAC,
            version=2,
            prod_version=1,
            status=row.status,
            started_at=row.started_at,
            ended_at=row.ended_at,
            counts=ShadowCounts(
                same=row.same, newly_allowed=row.newly_allowed, newly_denied=row.newly_denied
            ),
            breakdown=[ShadowBreakdown.model_validate(b) for b in row.breakdown],
        )


async def test_an_unchanged_candidate_reports_100_percent_same(world: World) -> None:
    world.baseline(BASE)
    world.candidate(BASE)
    loader = _loader(world)
    await loader.start()
    assert loader.snapshot().candidate is not None
    made = _decide_many(loader, 20)
    await loader.flush()
    evaluation = _evaluation(world)
    assert evaluation.status is ShadowEvaluationStatus.RUNNING
    assert evaluation.counts.same == made
    assert evaluation.counts.newly_allowed == evaluation.counts.newly_denied == 0
    assert sum(b.counts.decisions for b in evaluation.breakdown) == made
    assert {b.role for b in evaluation.breakdown} == {Role.ANALYST_L1, Role.ANALYST_L2}


async def test_gp009_removed_shows_l1_newly_denied_on_firewall_requests(world: World) -> None:
    """What is stored are counts only: no user, ticket or value."""
    world.baseline(BASE)
    world.candidate(compiled_without_gp009())
    loader = _loader(world)
    await loader.start()
    made = _decide_many(loader, 3)
    await loader.flush()
    evaluation = _evaluation(world)
    assert evaluation.counts.decisions == made
    assert evaluation.counts.newly_denied > 0
    assert evaluation.counts.newly_allowed == 0
    denied = {
        (b.role, b.action, b.ticket_type) for b in evaluation.breakdown if b.counts.newly_denied
    }
    assert (Role.ANALYST_L1, "ticket.read", TicketType.FIREWALL_REQUEST) in denied
    (entry,) = [
        b
        for b in evaluation.breakdown
        if (b.role, b.action, b.ticket_type)
        == (Role.ANALYST_L1, "ticket.read", TicketType.FIREWALL_REQUEST)
    ]
    assert (entry.prod_reason, entry.candidate_reason) == ("allowed", "out_of_scope")
    stored = str([b.model_dump(mode="json") for b in evaluation.breakdown])
    for value in ("lmeier", "rkeller", "FW-REQ-31402", "SEC-INC-48213", "network-security"):
        assert value not in stored


async def test_two_processes_add_to_one_evaluation(world: World) -> None:
    world.baseline(BASE)
    world.candidate(BASE)
    first, second = _loader(world), _loader(world)
    second.instance = "api:shadow:2"
    for loader in (first, second):
        await loader.start()
    made = _decide_many(first, 2) + _decide_many(second, 3)
    await first.flush()
    await second.flush()
    assert _evaluation(world).counts.same == made


async def test_counts_for_an_ended_evaluation_are_dropped(world: World) -> None:
    world.baseline(BASE)
    world.candidate(BASE)
    loader = _loader(world)
    await loader.start()
    _decide_many(loader, 1)
    with Session(world.owner) as s:
        s.execute(
            text("UPDATE config_shadow_evaluations SET status = 'completed', ended_at = now()")
        )
        s.commit()
    await loader.flush()
    assert _evaluation(world).counts.decisions == 0


async def test_without_a_running_window_the_loader_opens_none_and_drops_the_counts(
    world: World,
) -> None:
    """The life cycle opens the first window at deploy-test (CF-020), never the loader."""
    world.baseline(BASE)
    world.candidate(BASE, shadow=False)
    loader = _loader(world)
    await loader.start()
    assert loader.snapshot().candidate is not None
    _decide_many(loader, 2)
    await loader.flush()
    assert world.scalar("SELECT count(*) FROM config_shadow_evaluations") == 0


YOUNG_FOR_AN_HOUR = 1.0
"""A minimum window age no loaded machine reaches between a window's start and the early
flush (AN-121: with 0.5 s, a slow early phase completed the window too soon)."""
SHORT_WINDOW_SECONDS = 0.5


async def window_older_than(world: World, seconds: float) -> None:
    """Until the database clock, the one the flush reads, puts the running window past
    ``seconds``."""
    deadline = time.monotonic() + 30
    query = (
        "SELECT extract(epoch FROM now() - started_at) FROM config_shadow_evaluations"
        " WHERE status = 'running'"
    )
    while float(str(world.scalar(query))) <= seconds:
        assert time.monotonic() < deadline, "the window never got old enough"
        await asyncio.sleep(0.05)


async def test_a_full_window_is_completed_and_the_next_one_opens(world: World) -> None:
    """The early 24 decisions find the window too young; once it is old and full enough the
    next flush completes it, and the decisions after it count in the next window. The
    minimum age is an hour for the early flush and half a second after it, as if the
    process restarted with the shorter setting, so neither depends on how fast the
    machine runs (AN-121)."""
    world.baseline(BASE)
    world.candidate(BASE)
    settings = ConfigRuntimeSettings(
        config_shadow_min_hours=YOUNG_FOR_AN_HOUR, config_shadow_min_decisions=20
    )
    loader = _loader(world, settings)
    await loader.start()
    early = _decide_many(loader, 2)
    await loader.flush()
    assert world.scalar("SELECT count(*) FROM config_shadow_evaluations") == 1
    loader.settings = settings.model_copy(
        update={"config_shadow_min_hours": SHORT_WINDOW_SECONDS / 3600}
    )
    await window_older_than(world, SHORT_WINDOW_SECONDS)
    late = _decide_many(loader, 1)
    await loader.flush()
    after = _decide_many(loader, 1)
    await loader.flush()
    with Session(world.owner) as s:
        rows = list(
            s.execute(
                select(ConfigShadowEvaluation).order_by(ConfigShadowEvaluation.started_at)
            ).scalars()
        )
    assert [r.status for r in rows] == [
        ShadowEvaluationStatus.COMPLETED,
        ShadowEvaluationStatus.RUNNING,
    ]
    assert rows[0].same == early + late
    assert rows[0].ended_at is not None
    assert rows[1].same == after
    assert rows[1].started_at == rows[0].ended_at


async def test_a_candidate_that_raises_counts_as_error_and_never_fails_the_request(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.baseline(BASE)
    world.candidate(compiled_without_gp009())
    loader = _loader(world)
    await loader.start()
    candidate = loader.snapshot().candidate
    assert candidate is not None

    def broken(
        subject: Subject, action: Action, resource: Resource, ctx: Context | None = None
    ) -> Decision:
        if active_policy() is candidate.compiled.policy:
            raise RuntimeError("candidate broke")
        return can(subject, action, resource, ctx)

    monkeypatch.setattr(shadow_context, "can", broken)
    with activate(loader.snapshot()):
        assert authorize(L1, Action.TICKET_READ, FW_REQUEST).allowed
    await loader.flush()
    evaluation = _evaluation(world)
    assert evaluation.counts.newly_denied == 1
    assert [b.candidate_reason for b in evaluation.breakdown] == ["error"]


@pytest.mark.serial
def test_the_latency_overhead_of_shadow_evaluation_is_under_2_ms_at_p95() -> None:
    """Benchmark: ``authorize()`` with and without a candidate in TEST, p95 per call. A
    first plain run warms up."""
    recorder = ShadowRecorder()
    loaded = LoadedVersion(
        version_id=uuid4(),
        version=1,
        compiled_sha256=BASE.sha256(),
        compiled=BASE,
        commit_sha=None,
    )
    candidate = Candidate(loaded.version_id, 2, compiled_without_gp009(), recorder)
    plain = Snapshot(Availability.READY, loaded, None)
    shadowed = Snapshot(Availability.READY, loaded, candidate)

    def p95(snapshot: Snapshot) -> float:
        times: list[float] = []
        with activate(snapshot):
            for _ in range(3000):
                started = time.perf_counter()
                authorize(L1, Action.TICKET_READ, FW_REQUEST)
                times.append(time.perf_counter() - started)
        return statistics.quantiles(times, n=20)[18]

    p95(plain)
    without, with_shadow = p95(plain), p95(shadowed)
    overhead_ms = (with_shadow - without) * 1000
    print(  # noqa: T201 - the benchmark of the report
        f"authorize p95: {without * 1e6:.1f} us plain, {with_shadow * 1e6:.1f} us with shadow, "
        f"overhead {overhead_ms * 1000:.1f} us"
    )
    assert overhead_ms < 2
    assert recorder.pending() == 3000


@pytest.mark.parametrize(
    ("prod", "candidate", "expected"),
    [
        (allow(), allow(), Change.SAME),
        (deny(Reason.NO_RULE), deny(Reason.OUT_OF_SCOPE), Change.SAME),
        (deny(Reason.NO_RULE), allow(), Change.NEWLY_ALLOWED),
        (allow(Reason.ALLOWED_MASKED), allow(), Change.NEWLY_ALLOWED),
        (allow(), allow(Reason.ALLOWED_MASKED), Change.NEWLY_DENIED),
        (allow(), deny(Reason.OUT_OF_SCOPE), Change.NEWLY_DENIED),
        (allow(), None, Change.NEWLY_DENIED),
        (deny(Reason.NO_RULE), None, Change.SAME),
    ],
)
def test_change_compares_outcomes(
    prod: Decision, candidate: Decision | None, expected: Change
) -> None:
    assert change(prod, candidate) is expected


def test_the_primary_role_is_the_most_privileged_role_held() -> None:
    order = BASE.policy.role_order
    assert primary_role({Role.EMPLOYEE, Role.ANALYST_L1}, order) is Role.ANALYST_L1
    assert primary_role({Role.EMPLOYEE}, order) is Role.EMPLOYEE
    assert primary_role(set(), order) is None


def _key(n: int) -> ShadowKey:
    return ShadowKey(Role.ANALYST_L1, "ticket.read", None, "allowed", f"r{n:04d}")


def test_merge_adds_to_stored_pairs_keeps_unknown_entries_and_bounds_the_size() -> None:
    batch = ShadowBatch()
    batch.add(_key(1), Change.SAME, 3)
    batch.add(_key(2), Change.NEWLY_DENIED, 2)
    stored: list[object] = [
        {
            "role": "analyst_l1",
            "action": "ticket.read",
            "ticketType": None,
            "prodReason": "allowed",
            "candidateReason": "r0001",
            "counts": {"same": 4, "newlyAllowed": 0, "newlyDenied": 0},
        },
        {"unexpected": "kept as it is"},
    ]
    merged, overflow = merge_breakdown(stored, batch)
    assert overflow == 0
    assert merged[1] == {"unexpected": "kept as it is"}
    first = ShadowBreakdown.model_validate(merged[0])
    assert first.counts.same == 7
    added = ShadowBreakdown.model_validate(merged[2])
    assert added.counts.newly_denied == 2

    full = ShadowBatch()
    for n in range(MAX_BREAKDOWN):
        full.add(_key(n), Change.SAME)
    merged, overflow = merge_breakdown([], full)
    assert len(merged) == MAX_BREAKDOWN
    more = ShadowBatch()
    more.add(_key(MAX_BREAKDOWN + 1), Change.SAME, 5)
    merged, overflow = merge_breakdown(merged, more)
    assert (len(merged), overflow) == (MAX_BREAKDOWN, 5)


def test_a_recorder_keeps_counts_that_could_not_be_flushed() -> None:
    recorder = ShadowRecorder()
    recorder.record(Role.ANALYST_L1, "ticket.read", None, allow(), allow())
    batch = recorder.drain()
    recorder.record(Role.ANALYST_L1, "ticket.read", None, allow(), None)
    recorder.restore(batch)
    again = recorder.drain()
    assert (again.decisions, again.errors) == (2, 1)
    assert recorder.drain().decisions == 0
