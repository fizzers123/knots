"""AN-066: every changing route commits before it answers.

AN-064 found that the request's session committed only after the response had been sent
(``kernel/db.py``): a 201 could reach the client before its ``COMMIT``, so a read on another
connection missed the row, and a failed commit left the client told about a change, with its
audit record and activity entry, that never existed (NFR-06).

The requests run through the whole app (``create_app``) on a scratch database seeded with
the demo scenario, with the production session dependency (``answering.spy``). For every
changing contract route (``POST``, ``PUT``, ``PATCH``, ``DELETE`` of
``vibesoar_contracts.routes``), each request must:

- open a session (never vacuous: a route that answers before it reaches the database
  proves nothing here, and fails until its request reaches it);
- have ended every session's teardown (commit or rollback) when the answer's first byte
  left;
- leave no write pending behind the answer: a transaction still open when the route was
  done is ``committed`` when another connection looks at the answer's last body chunk,
  and never ``aborted`` behind a 2xx.

An error answer never told the difference: its session's teardown runs while the error
propagates, before the error answer is built, on main as well. A success did: the closing
commit ran after the answer was sent. So :data:`STEPS`, the seeded 2xx subset, must answer
2xx with its write pending at the route's end, where the commit before the answer is what
makes the change readable (AN-064's 404). Every other route is swept with a valid body and
proves that its request reaches the session dependency, whose scope is then the same for
every route (``test_session_scope.py``).

A commit that fails after the route returned answers 500 with the generic body, and leaves
no outbox event, activity entry or audit record (NFR-06); its log line names no SQL, no
constraint and nothing of the change (NFR-15).
"""

import re
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
import structlog
from fastapi import FastAPI
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.config_editor.writer import STATE_KEY, EditorOn, WriteRefusedError, Written
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_audit.writer import append_all
from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline as privacy_baseline
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.fixtures import VALID
from vibesoar_contracts.routes import ROUTES, Route
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import GroupMember, InsiderCaseRecord, User
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline as insider_baseline

from .answering import Answer, Spy, call, scratch_database, spy

NEXT_RBAC = Path(__file__).resolve().parents[4] / "config" / "rbac" / "next"
CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SWEPT: tuple[Route, ...] = tuple(r for r in ROUTES if r.method in CHANGING)
BY_ID = {r.operation_id: r for r in SWEPT}


def stepped_up_caller() -> Principal:
    """One caller: a responder of soc-l2, soc-leads and insider-risk, stepped up when the
    request comes. A step-up is good for five minutes (``STEP_UP_MAX_AGE``), and a long
    suite may run the sweep later than that after this module was imported (AN-121)."""
    return Principal(
        user_id="pfrei",
        display_name="P. Frei",
        roles=frozenset({Role.ANALYST_L2, Role.INCIDENT_RESPONDER}),
        group_ids=frozenset({"soc-l2", "soc-leads", "insider-risk"}),
        max_classification=Classification.CONFIDENTIAL,
        step_up_at=datetime.now(UTC),
    )


INCIDENT: dict[str, object] = {
    "type": "incident",
    "title": "Credential stealer beacon on LAPTOP-ZH-0412",
    "priority": "high",
    "assignmentGroupId": "soc-l2",
}
COMMENT = "The C2 203.0.113.47 is blocked at the proxy since 09:40."


@dataclass(frozen=True)
class Step:
    """One request of the 2xx subset. ``{name}`` in ``path`` comes from an earlier answer."""

    operation_id: str
    path: str
    body: object | None = None
    keeps: Mapping[str, str] = field(default_factory=dict)
    """Ids to keep from the answer: ``{name: json key}``."""


SWEPT_INSIDER_CASE = "SEC-ITP-48203"
"""The seeded insider case the sweep comments on (Legal's request, ``investigating``)."""
REVIEW_AHEAD = timedelta(days=30)
"""How far ahead of the wall clock the sweep puts that case's review (AN-102): the seed's
review date is fixed (``DEMO_DAY``) and passed on 2026-11-27, after which the route answers
409 ``review_overdue`` (a rule ``insider_cases/test_workflow.py`` proves), not 2xx."""


STEPS: tuple[Step, ...] = (
    Step("createTicket", "/tickets", INCIDENT, {"ticketId": "id"}),
    Step("createComment", "/tickets/{ticketId}/comments", {"textMd": COMMENT}, {"entryId": "id"}),
    Step("updateComment", "/tickets/{ticketId}/comments/{entryId}", {"textMd": "Confirmed."}),
    Step("assignTicket", "/tickets/{ticketId}/assignment", {"assigneeId": "pfrei"}),
    Step("updateTicket", "/tickets/{ticketId}", {"priority": "critical"}),
    Step("transitionTicket", "/tickets/{ticketId}/transitions", {"toState": "in_progress"}),
    Step("watchTicket", "/tickets/{ticketId}/watch"),
    Step("unwatchTicket", "/tickets/{ticketId}/watch"),
    Step("addTicketTag", "/tickets/{ticketId}/tags", {"tagId": "third-party"}),
    Step("removeTicketTag", "/tickets/{ticketId}/tags/third-party"),
    Step(
        "createChildTicket",
        "/tickets/{ticketId}/children",
        {
            "type": "threat_hunt",
            "title": "Other clients beaconing to 203.0.113.47",
            "priority": "high",
            "assignmentGroupId": "soc-l2",
        },
    ),
    Step(
        "addInsiderCaseComment",
        f"/insider-cases/{SWEPT_INSIDER_CASE}/comments",
        {"textMd": "Subject A's badge log matches the USB copy."},
    ),
)
"""The seeded 2xx subset, in order: routes without a commit of their own (AN-064's
analysis), each answering 2xx with its write pending at the route's end."""
FAILS_AT_COMMIT = "an066 refuses this commit"
_LEAKS = re.compile(r"an066|outbox|commit|constraint|trigger|psycopg|sqlalchemy|insert", re.I)


@pytest.fixture(autouse=True)
def _limits_for_the_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sweep sends a few hundred writes from one address in a minute: the limits of
    NFR-11 would answer 429 before the route did (they are tested elsewhere)."""
    for name in ("MUTATIONS_PER_WINDOW", "MUTATIONS_PER_ADDRESS_PER_WINDOW"):
        monkeypatch.setenv(f"VIBESOAR_SECURITY_RATE_LIMIT_{name}", "100000")


@pytest.fixture(autouse=True)
def _domains() -> Iterator[None]:
    """The demo's next ``rbac`` version (the insider cases, the breaches) and the
    ``privacy`` and ``insider`` baselines: without them the breach and insider routes answer
    404 or 503 before they reach the database."""
    rbac = compile_rbac({p.stem: p.read_bytes() for p in sorted(NEXT_RBAC.glob("*.yaml"))})
    with (
        use_policy(rbac.policy),
        use_attributes(rbac.attributes),
        use_privacy(privacy_baseline()),
        use_insider(insider_baseline()),
    ):
        yield


@pytest.fixture(scope="module")
def sweep_url() -> Iterator[str]:
    """The demo scenario on a scratch database, every login signed in once (C12)."""
    for url in scratch_database("an066"):
        engine = sync_engine(url)
        try:
            with Session(engine) as s, s.begin():
                run_scenario("demo", s)
            with Session(engine) as s, s.begin():
                members: dict[str, list[str]] = {}
                for member in s.query(GroupMember).all():
                    members.setdefault(member.user_id, []).append(member.group_id)
                for user_id, groups in members.items():
                    s.execute(
                        update(User)
                        .where(User.id == user_id)
                        .values(group_ids=sorted(groups), clearance=Classification.CONFIDENTIAL)
                    )
                s.execute(
                    update(InsiderCaseRecord)
                    .where(InsiderCaseRecord.ticket_id == SWEPT_INSIDER_CASE)
                    .values(review_at=datetime.now(UTC) + REVIEW_AHEAD)
                )
        finally:
            engine.dispose()
        yield url


@pytest.fixture
async def engine(sweep_url: str, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncEngine]:
    """The production engine of ``kernel.db`` on the scratch database, as ``app_rw``."""
    created = create_async_engine(
        sqlalchemy_url(sweep_url),
        poolclass=NullPool,
        connect_args={"options": "-c role=app_rw"},
    )
    monkeypatch.setattr(kernel_db, "_engine", created)
    try:
        yield created
    finally:
        await created.dispose()


class _RefusingWriter:
    """The config editor's switch on, its git writer refusing: the route reaches its
    session, and nothing is written to any repository."""

    def write(
        self,
        *,
        base_commit: str,
        documents: Mapping[str, bytes],
        existing: frozenset[str],
        message: str,
        author_name: str,
        author_email: str,
        proposal_id: str,
        at: datetime,
    ) -> Written:
        raise WriteRefusedError("repository_unavailable")


def _refusing(_: FlowApiSettings) -> _RefusingWriter:
    return _RefusingWriter()


@dataclass
class Harness:
    app: FastAPI
    watch: Spy
    observer: str

    async def call(self, route: Route, path: str, body: object | None) -> Answer:
        return await call(self.app, self.watch, self.observer, route.method, f"/api/v1{path}", body)


@pytest.fixture
def harness(engine: AsyncEngine, sweep_url: str) -> Harness:
    application = create_app()
    setattr(application.state, STATE_KEY, EditorOn(_refusing))
    watch = Spy()
    application.dependency_overrides[get_session] = spy(watch)
    application.dependency_overrides[get_principal] = stepped_up_caller
    return Harness(application, watch, sweep_url)


def _faults(operation_id: str, answer: Answer) -> list[str]:
    faults: list[str] = []
    if answer.opened == 0:
        faults.append(f"{operation_id}: answered {answer.status} without opening a session")
    if answer.open_at_first_byte:
        faults.append(
            f"{operation_id}: answered {answer.status} before its session's commit"
            f" ({answer.open_at_first_byte} of {answer.opened} still open)"
        )
    for status in answer.pending:
        if status != "committed" and (status != "aborted" or answer.status < 400):
            faults.append(f"{operation_id}: answered {answer.status}, its write {status}")
    return faults


def _fill(path: str, ids: Mapping[str, str]) -> str:
    for name, value in ids.items():
        path = path.replace("{" + name + "}", value)
    assert "{" not in path, path
    return path


def _swept_path(route: Route, ticket_id: str) -> str:
    path = route.path
    for name in route.path_params:
        value = ticket_id if name == "ticketId" else str(uuid.uuid4())
        path = path.replace("{" + name + "}", value)
    return path


def _body(route: Route) -> object | None:
    if route.body is None:
        return None
    examples = next((v for k, v in VALID.items() if k is route.body), None)
    assert examples, f"{route.operation_id}: no valid example of {route.body.__name__}"
    return examples[0]


def test_the_sweep_covers_every_changing_contract_route() -> None:
    assert len(SWEPT) >= 149
    assert {s.operation_id for s in STEPS} <= set(BY_ID)


async def test_every_changing_route_commits_before_it_answers(harness: Harness) -> None:
    faults: list[str] = []
    ids: dict[str, str] = {}
    for step in STEPS:
        answer = await harness.call(BY_ID[step.operation_id], _fill(step.path, ids), step.body)
        faults += _faults(step.operation_id, answer)
        if not 200 <= answer.status < 300:
            faults.append(f"{step.operation_id}: answered {answer.status} {answer.body[:300]!r}")
            continue
        if answer.pending != ["committed"]:
            faults.append(f"{step.operation_id}: its write at the last chunk {answer.pending}")
        answered = answer.json()
        assert isinstance(answered, dict)
        ids |= {name: str(answered[key]) for name, key in step.keeps.items()}
    assert "ticketId" in ids, faults

    subset = {s.operation_id for s in STEPS}
    for route in SWEPT:
        if route.operation_id in subset:
            continue
        answer = await harness.call(route, _swept_path(route, ids["ticketId"]), _body(route))
        faults += _faults(route.operation_id, answer)
    assert faults == [], "\n".join(faults)


@pytest.fixture
def failing_commit(sweep_url: str) -> Iterator[None]:
    """Every outbox event of the caller fails at ``COMMIT`` (a deferred constraint trigger),
    after the route has returned its answer."""
    with psycopg.connect(sweep_url, autocommit=True) as owner:
        owner.execute(
            "CREATE FUNCTION an066_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN"
            f" RAISE EXCEPTION '{FAILS_AT_COMMIT} %', NEW.aggregate_id; END $$"
        )
        owner.execute(
            "CREATE CONSTRAINT TRIGGER an066_refuse AFTER INSERT ON outbox"
            " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW"
            " WHEN (NEW.actor_id = 'pfrei') EXECUTE FUNCTION an066_refuse()"
        )
    try:
        yield
    finally:
        with psycopg.connect(sweep_url, autocommit=True) as owner:
            owner.execute("DROP TRIGGER IF EXISTS an066_refuse ON outbox")
            owner.execute("DROP FUNCTION IF EXISTS an066_refuse()")


async def _drain(engine: AsyncEngine) -> None:
    """The activity consumer and the audit writer, over every event so far."""
    async with AsyncSession(engine) as s, s.begin():
        await process_pending(s, limit=1000)
    async with AsyncSession(engine) as s, s.begin():
        await apply_system_scope(s)
        await s.run_sync(lambda sync: append_all(sync))


def _count(url: str, query: str, value: str) -> int:
    with psycopg.connect(url) as owner:
        row = owner.execute(query, (value,)).fetchone()
    return int(row[0]) if row else 0


async def test_a_failed_commit_answers_500_and_leaves_no_trace(
    harness: Harness, engine: AsyncEngine, sweep_url: str, failing_commit: None
) -> None:
    """A commit that fails after the route returned. The log's chain and frames name code
    (qualified classes, module:line), so they may name sqlalchemy and psycopg; their shape
    admits nothing else (AN-069). Once the consumers ran, nothing of the refused change
    exists anywhere (NFR-06)."""
    title = f"Refused at commit {uuid.uuid4()}"
    events = "SELECT count(*) FROM outbox WHERE actor_id = %s"
    records = "SELECT count(*) FROM audit_log WHERE actor_id = %s"
    await _drain(engine)
    events_before = _count(sweep_url, events, "pfrei")
    records_before = _count(sweep_url, records, "pfrei")
    with structlog.testing.capture_logs() as logs:
        answer = await harness.call(BY_ID["createTicket"], "/tickets", {**INCIDENT, "title": title})

    assert answer.status == 500, answer.body
    assert answer.json() == {
        "code": "internal",
        "message": "Internal server error",
        "details": {},
    }, "the generic body: no SQL, no constraint name, no exception text"
    assert answer.open_at_first_byte == 0
    assert answer.pending == ["aborted"], "the refused write was rolled back before the answer"
    unhandled = [line for line in logs if line.get("event") == "unhandled error"]
    assert len(unhandled) == 1, logs
    (error_line,) = unhandled
    assert set(error_line) == {
        "event",
        "log_level",
        "error",
        "chain",
        "frames",
        "request_id",
        "method",
        "route",
    }, unhandled
    assert re.fullmatch(r"[A-Za-z]+Error", str(error_line["error"])), unhandled
    chain = error_line["chain"]
    frames = error_line["frames"]
    assert isinstance(chain, list), unhandled
    assert isinstance(frames, list), unhandled
    assert all(re.fullmatch(r"[A-Za-z_][\w.]*", str(name)) for name in chain), chain
    for places in frames:
        assert isinstance(places, list), frames
        assert all(re.fullmatch(r"[A-Za-z_<>][\w.<>-]*:\d+", str(p)) for p in places), places
    assert answer.raised is None, "the error never reaches the server (AN-069)"
    for line in logs:
        values = {k: v for k, v in line.items() if k not in {"chain", "frames"}}
        rendered = " ".join(f"{k}={v}" for k, v in values.items())
        assert not _LEAKS.search(rendered), rendered
        assert title not in repr(line), line
        assert FAILS_AT_COMMIT not in repr(line), line

    await _drain(engine)
    assert _count(sweep_url, events, "pfrei") == events_before
    assert _count(sweep_url, records, "pfrei") == records_before
    assert _count(sweep_url, "SELECT count(*) FROM tickets WHERE title = %s", title) == 0
