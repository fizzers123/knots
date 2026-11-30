"""AN-064: a suppression change is committed before the answer leaves.

AN-090 step B, run 3: ``21-suppressions`` read ``SUP-7`` as its approver right after
A. Vogel created it and got 404; alone the spec passed. The request's session commits after
the response is sent (``kernel/db.py``), and the create only flushed, so under load the
approver's read on another connection came before the commit and found no row. Each
changing suppression route now commits inside the route.

Unlike the other tests here, these requests commit for real: the production
``get_session`` and ``get_authorized_session`` on a scratch database of their own, as
``app_rw`` (row level security applies), the routes without the app's middleware, so the
order is exact (``committing.post_and_read``). The worker's review sweep runs beside them on
its own connection, and what it suspends, expires or lets lapse stays readable with its
state (never 404).
"""

import asyncio
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.suppressions import routes
from vibesoar_api.tickets.deps import get_now
from vibesoar_db.models import SuppressionMatch, User
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.settings import sqlalchemy_url
from vibesoar_worker.suppressions.review import review_on_true_positive
from vibesoar_worker.suppressions.sweep import SweepReport, sweep

from .committing import (
    USER_HEADER,
    Answer,
    Read,
    get,
    post_and_read,
    scratch_database,
    value_at,
)
from .conftest import HOME, NOW, PEOPLE, PRINTER, V1, _seed

ROUNDS = 200
"""The acceptance of AN-064: 200 rounds in a row, each read right after its change."""
PRINTER_IP = "ip:198.51.100.110"
SCOPE: dict[str, object] = {
    "sourceId": "fortianalyzer",
    "kinds": ["alert"],
    "severities": ["medium"],
    "detection": {"category": "network-anomaly", "titlePrefix": "tcp_port_scan"},
    "entities": [PRINTER_IP, PRINTER],
}
REASON = "Printer discovery of PRT-ZH-01 every hour, reported as a port scan."
END = {"reason": "The printer discovery was switched off today."}
NOTE = "The high alert was the patch run on the print server, not an attack."
UNLIMITED = RateLimiter(
    limits={routes.READ: 100_000, routes.MUTATE: 100_000, routes.PREVIEW: 100_000}
)
"""The rate limits are proven in ``test_routes.py``; here they would only stop the loop."""


@dataclass
class Clock:
    now: datetime = NOW


@pytest.fixture(scope="module")
def committing_url() -> Iterator[str]:
    yield from scratch_database("an064")


@pytest.fixture
async def engine(
    committing_url: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[AsyncEngine]:
    """The production session dependency on its own database as ``app_rw``, seeded once
    by the owner."""
    owner = create_async_engine(sqlalchemy_url(committing_url), poolclass=NullPool)
    try:
        async with AsyncSession(owner, expire_on_commit=False) as s:
            if await s.scalar(select(User.id).where(User.id == "avogel")) is None:
                await _seed(s)
                await s.commit()
    finally:
        await owner.dispose()
    created = create_async_engine(
        sqlalchemy_url(committing_url),
        poolclass=NullPool,
        connect_args={"options": "-c role=app_rw"},
    )
    monkeypatch.setattr(kernel_db, "_engine", created)
    try:
        yield created
    finally:
        await created.dispose()


@pytest.fixture
def clock() -> Clock:
    return Clock()


def caller(request: Request) -> Principal:
    return PEOPLE[request.headers[USER_HEADER]]


@pytest.fixture
def app(engine: AsyncEngine, clock: Clock) -> FastAPI:
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(routes.router)
    application.dependency_overrides[get_principal] = caller
    application.dependency_overrides[get_now] = lambda: clock.now
    application.dependency_overrides[routes.get_guardrails] = lambda: V1
    application.dependency_overrides[routes.get_rate_limiter] = lambda: UNLIMITED
    return application


def request(now: datetime, days: int = 7) -> dict[str, object]:
    return {
        "ticketId": HOME,
        "reason": REASON,
        "scope": SCOPE,
        "expiresAt": (now + timedelta(days=days)).isoformat(),
    }


def detail_of(app: FastAPI, who: str, path: str = "") -> Read:
    """Reads the answered suppression's detail as ``who`` (``path``: its id, when the
    answer is not the suppression)."""

    async def read(answer: object) -> Answer:
        sid = path or str(value_at(answer, "id"))
        return await get(app, f"/suppressions/{sid}", who)

    return read


def state_seen(seen: Answer) -> object:
    status, body = seen
    assert status == 200, f"the read right after the answer got {status}"
    return value_at(body, "suppression", "state")


def approval(detail: object, step: str = "peer") -> dict[str, object]:
    """The decision on the waiting revision, bound to its hashes (as the UI sends it)."""
    pending = value_at(detail, "pendingRevision")
    waiting = pending if pending is not None else value_at(detail, "suppression", "revision")
    revisions = value_at(detail, "revisions")
    assert isinstance(revisions, list)
    revision = next(r for r in revisions if value_at(r, "revision") == waiting)
    return {
        "revision": waiting,
        "step": step,
        "decision": "approve",
        "scopeSha256": value_at(revision, "scopeSha256"),
        "previewSha256": value_at(revision, "previewSha256"),
    }


async def worker_sweep(engine: AsyncEngine, now: datetime) -> SweepReport:
    """One run of the worker's sweep, in its own transaction on its own connection."""
    async with AsyncSession(engine, expire_on_commit=False) as s, s.begin():
        return await sweep(s, now, V1.guardrails)


async def true_positive(engine: AsyncEngine, ref: str, now: datetime) -> list[str]:
    """A high alert on the printer, as the detection path reviews it (system scope)."""
    async with AsyncSession(engine, expire_on_commit=False) as s, s.begin():
        await apply_system_scope(s)
        return await review_on_true_positive(s, entity_refs=[PRINTER_IP], trigger_ref=ref, now=now)


async def add_match(engine: AsyncEngine, suppression_id: str, at: datetime) -> int:
    async with AsyncSession(engine, expire_on_commit=False) as s, s.begin():
        await apply_system_scope(s)
        match = SuppressionMatch(
            suppression_id=suppression_id,
            revision=1,
            source_id="fortianalyzer",
            external_id=f"fa-{suppression_id}",
            kind="alert",
            severity="medium",
            observed_at=at,
            matched_at=at,
            entity_ids=[PRINTER],
            classification="confidential",
            outcome="suppressed",
        )
        s.add(match)
        await s.flush()
        return match.id


async def created_and_read(app: FastAPI, now: datetime) -> tuple[str, Answer]:
    """A. Vogel requests; R. Keller, her peer, reads it while the answer is being sent."""
    status, answer, seen = await post_and_read(
        app, "/suppressions", request(now), "avogel", detail_of(app, "rkeller")
    )
    assert status == 201, answer
    return str(value_at(answer, "id")), seen


async def test_a_suppression_is_read_right_after_each_change_200_times_beside_the_sweep(
    app: FastAPI, engine: AsyncEngine
) -> None:
    """The e2e path of spec 21 in a loop: create, the approver reads; approve, the creator
    reads; a true positive suspends it, it stays readable; the creator ends it, the peer
    reads. The worker's sweep runs beside every creation."""
    for n in range(ROUNDS):
        (sid, seen), _ = await asyncio.gather(created_and_read(app, NOW), worker_sweep(engine, NOW))
        assert state_seen(seen) == "requested", f"round {n}: {sid}"

        status, answer, seen = await post_and_read(
            app,
            f"/suppressions/{sid}/decision",
            approval(seen[1]),
            "rkeller",
            detail_of(app, "avogel"),
        )
        assert status == 200, answer
        assert state_seen(seen) == "active", f"round {n}: {sid}"

        assert sid in await true_positive(engine, f"signal:an064-{n}", NOW)
        suspended = await get(app, f"/suppressions/{sid}", "rkeller")
        assert state_seen(suspended) == "suspended", f"round {n}: {sid}"
        assert value_at(suspended[1], "suppression", "reviewReason") == "review_required"

        status, answer, seen = await post_and_read(
            app, f"/suppressions/{sid}/end", END, "avogel", detail_of(app, "rkeller")
        )
        assert status == 200, answer
        assert state_seen(seen) == "ended", f"round {n}: {sid}"


async def test_every_other_changing_route_commits_before_it_answers(
    app: FastAPI, engine: AsyncEngine, clock: Clock
) -> None:
    """Withdraw, renew, flag, review (resume and end) and the kill switch, each read by
    another person while its answer is being sent.

    In order: the creator withdraws and the peer reads it withdrawn; the creator renews a day
    later and the peer reads the waiting revision; the peer flags a match and the creator reads
    it suspended; the owner team's SOC lead resumes it and the creator reads it active; the kill
    switch, and the creator reads it suspended (``suspended_all``); the review ends it and the
    creator reads it ended."""
    sid, _ = await created_and_read(app, NOW)
    status, answer, seen = await post_and_read(
        app, f"/suppressions/{sid}/withdrawal", {}, "avogel", detail_of(app, "rkeller")
    )
    assert status == 200, answer
    assert state_seen(seen) == "withdrawn"

    sid, seen = await created_and_read(app, NOW)
    status, answer, _ = await post_and_read(
        app, f"/suppressions/{sid}/decision", approval(seen[1]), "rkeller", detail_of(app, "avogel")
    )
    assert status == 200, answer
    clock.now = NOW + timedelta(days=1)
    status, answer, seen = await post_and_read(
        app,
        f"/suppressions/{sid}/renewal",
        {"expiresAt": (clock.now + timedelta(days=7)).isoformat()},
        "avogel",
        detail_of(app, "rkeller"),
    )
    assert status == 200, answer
    assert value_at(seen[1], "pendingRevision") == 2, "the renewal is read at once"
    status, answer, seen = await post_and_read(
        app, f"/suppressions/{sid}/decision", approval(seen[1]), "rkeller", detail_of(app, "avogel")
    )
    assert status == 200, answer
    assert value_at(seen[1], "suppression", "renewals") == 1, "the renewed record is read at once"

    match_id = await add_match(engine, sid, clock.now + timedelta(minutes=5))
    status, answer, seen = await post_and_read(
        app,
        f"/suppressions/{sid}/matches/{match_id}/flag",
        {"note": "This sweep came from a host that is not the print server."},
        "rkeller",
        detail_of(app, "avogel"),
    )
    assert status == 200, answer
    assert state_seen(seen) == "suspended"

    status, answer, seen = await post_and_read(
        app,
        f"/suppressions/{sid}/review",
        {"decision": "resume", "note": NOTE},
        "kzimmermann",
        detail_of(app, "avogel"),
    )
    assert status == 200, answer
    assert state_seen(seen) == "active"

    status, answer, seen = await post_and_read(
        app,
        "/suppressions/suspend-all",
        {"reason": "Major incident: every suppression stops at once."},
        "kzimmermann",
        detail_of(app, "avogel", sid),
    )
    assert status == 200, answer
    assert sid in str(value_at(answer, "suspendedIds"))
    assert state_seen(seen) == "suspended"
    assert value_at(seen[1], "suppression", "reviewReason") == "suspended_all"

    status, answer, seen = await post_and_read(
        app,
        f"/suppressions/{sid}/review",
        {"decision": "end", "note": NOTE},
        "kzimmermann",
        detail_of(app, "avogel"),
    )
    assert status == 200, answer
    assert state_seen(seen) == "ended"


async def test_what_the_sweep_lapses_or_expires_stays_readable_with_its_state(
    app: FastAPI, engine: AsyncEngine
) -> None:
    """The sweep changes a suppression's state, never its creating ticket: a lapsed request
    and an expired suppression answer 200 with their state to the creator and the peer."""
    waiting, _ = await created_and_read(app, NOW)
    expiring, seen = await created_and_read(app, NOW)
    status, answer, _ = await post_and_read(
        app,
        f"/suppressions/{expiring}/decision",
        approval(seen[1]),
        "rkeller",
        detail_of(app, "avogel"),
    )
    assert status == 200, answer
    report = await worker_sweep(engine, NOW + timedelta(hours=73))
    assert waiting in report.lapsed
    report = await worker_sweep(engine, NOW + timedelta(days=8))
    assert expiring in report.expired
    for who in ("avogel", "rkeller"):
        assert state_seen(await get(app, f"/suppressions/{waiting}", who)) == "lapsed"
        assert state_seen(await get(app, f"/suppressions/{expiring}", who)) == "expired"
