"""AN-111: the demo seed moves a work item's ``updatedAt`` the way the product does.

The seed's rule (``model.moves_ticket``, ``model.MOVING_WRITES``, ``tags.tagged_at``) is
checked twice:

- over the scenario: every work item's ``updatedAt`` is the latest event that moves it,
  ``null`` when nothing did after its creation, in the rows and in the seeded database;
- against the product: on a scratch database seeded with ``vs-db seed demo``, one probe per
  kind of event the seeded history uses runs the product's own writer through the API (or
  the worker's, for an alert) and observes whether ``tickets.updated_at`` moved. Before
  each probe the work item's ``updated_at`` is set to a sentinel as the owner, so a write
  the trigger ``tickets_track_changes`` moves shows as moved even within one transaction.
  The whole probe runs in one transaction that is rolled back. A kind the history uses
  without a probe fails the test, so the seed and the product cannot drift apart again.
"""

import dataclasses
import functools
import os
import secrets
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_compliance import DEFAULT_DATA_DIR, CatalogCache
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline as privacy_baseline
from vibesoar_contracts.enums import ApprovalDecision, Classification, Priority, TicketType
from vibesoar_contracts.portal import AffectedItem, SecurityReportCategory
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import Ticket
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.seed.demo import breaches, org, rows, tags, tickets
from vibesoar_db.seed.demo.live import HISTORY
from vibesoar_db.seed.demo.model import (
    DEMO_DAY,
    MOVING_WRITES,
    Assign,
    Comment,
    Created,
    Decision,
    Event,
    Note,
    SeedTicket,
    SeedWrite,
    Transition,
    moves_ticket,
    replay,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline as insider_baseline
from vibesoar_worker.detection.models import Alert, AlertSeverity
from vibesoar_worker.detection.routing import Route
from vibesoar_worker.detection.store import create_incident

from .conftest import SeededDatabase, run_cli_seed

ROOT: Final = Path(__file__).resolve().parents[4]
ANALYST_RBAC: Final = ROOT / "config" / "rbac" / "next"
PRIVACY_REGIMES: Final = (
    ROOT / "config" / "compliance" / "demo-v2",
    ROOT / "config" / "compliance" / "demo-v3",
)
USERS: Final = {u.id: u.display_name for u in org.USERS}
GROUPS: Final = {g.id: g.name for g in org.GROUPS}
TEAM_TAG: Final = "team_tag"
"""The kind of a team tag the seed puts on a work item (``tags.TICKET_TAGS``)."""
SAMPLE_AT: Final = DEMO_DAY
SAMPLES: Final[dict[str, Event]] = {
    "Transition": Transition(SAMPLE_AT, "rkeller", "in_progress"),
    "Assign": Assign(SAMPLE_AT, "rkeller", "rkeller"),
    "Decision": Decision(SAMPLE_AT, "msteiner", 1, 1, ApprovalDecision.APPROVE),
    "Comment": Comment(SAMPLE_AT, "rkeller", "A comment."),
}
"""One event of each kind that carries no :class:`SeedWrite`, for the seed's rule."""
SENTINEL: Final = datetime(2001, 1, 1, tzinfo=UTC)
"""An ``updated_at`` no product write sets: a probe's work item carries it before the write."""
START: Final = DEMO_DAY + timedelta(hours=2)
INSIDER_SUBJECT: Final = "user:jmeier"
"""A directory user with the bank's ``company`` (IRG8 needs the subject's legal entity)."""


def kind_of(event: Event) -> str:
    match event:
        case Created() | Note():
            return event.write.value
        case _:
            return type(event).__name__


def used_kinds(tickets: tuple[SeedTicket, ...]) -> set[str]:
    kinds = {kind_of(e) for t in tickets for e in t.events}
    if any(tags.tagged_at(t.id, t.created_at) for t in tickets):
        kinds.add(TEAM_TAG)
    return kinds


def _tagged_ticket() -> SeedTicket:
    return next(t for t in HISTORY if tags.tagged_at(t.id, t.created_at) is not None)


def seed_moves(kind: str) -> bool:
    """Whether the seed's rule moves the work item for ``kind``, read from the seed's code."""
    if kind in SAMPLES:
        return moves_ticket(SAMPLES[kind])
    if kind == TEAM_TAG:
        ticket = _tagged_ticket()
        untouched = dataclasses.replace(replay(ticket, USERS, GROUPS), updated_at=None)
        return rows.updated_at(ticket, untouched) is not None
    return SeedWrite(kind) in MOVING_WRITES


def _moving_times(ticket: SeedTicket) -> list[datetime]:
    moved = [e.at for e in ticket.events if moves_ticket(e)]
    tagged = tags.tagged_at(ticket.id, ticket.created_at)
    return [*moved, *([tagged] if tagged is not None else [])]


def _ticket_rows(scope: rows.Scope) -> dict[str, dict[str, object]]:
    return {str(r["id"]): r for t in rows.build(scope) if t.model is Ticket for r in t.rows}


def test_every_work_item_moves_at_its_latest_moving_event() -> None:
    """Over the whole catalogue: ``updatedAt`` is the latest event that moves the work item
    in the product, never a later comment or note that does not, and ``null`` when only
    its creation happened (the product's creators insert without it)."""
    found = _ticket_rows("catalog")
    for ticket in tickets.TICKETS:
        moving = _moving_times(ticket)
        updated = found[ticket.id]["updated_at"]
        assert updated == max(moving, default=None), ticket.id
        if isinstance(updated, datetime):
            later = [e for e in ticket.events if e.at > updated]
            assert not [e for e in later if moves_ticket(e)], ticket.id


def test_a_breach_never_moves_on_a_notice_or_draft_decision() -> None:
    """AN-107's case: SEC-PDB-48210's last events are its authority report's draft and
    submission and its notice's draft and decision, which the product records without
    moving the breach; its ``updatedAt`` is its move to ``notifying``, before all of them."""
    found = _ticket_rows("history")
    (applicant,) = [t for t in breaches.TICKETS if t.id == "SEC-PDB-48210"]
    kept = [e.at for e in applicant.events if isinstance(e, Note) and not moves_ticket(e)]
    notifying = max(e.at for e in applicant.events if isinstance(e, Transition))
    assert found["SEC-PDB-48210"]["updated_at"] == notifying
    assert applicant.events[-1].at in kept
    assert notifying not in kept


def test_the_writes_follow_the_work_items() -> None:
    """The creation's writer matches the work item: a breach opens through ``createBreach``,
    a portal item through the portal, an alert through detection, an insider case with a
    description moves at its opening and one without does not."""
    for ticket in tickets.TICKETS:
        created = ticket.events[0]
        assert isinstance(created, Created), ticket.id
        if ticket.type is TicketType.DATA_BREACH:
            assert created.write is SeedWrite.BREACH_OPENED, ticket.id
        elif ticket.type is TicketType.INSIDER_CASE:
            described = (
                SeedWrite.INSIDER_CASE_OPENED_WITH_DESCRIPTION
                if ticket.description_md
                else SeedWrite.INSIDER_CASE_OPENED
            )
            assert created.write is described, ticket.id
        elif ticket.portal:
            assert created.write is SeedWrite.PORTAL_ITEM_CREATED, ticket.id
        elif created.verb == "created this ticket from alert":
            assert created.write is SeedWrite.ALERT_INCIDENT, ticket.id
        else:
            assert created.write is SeedWrite.TICKET_CREATED, ticket.id


def test_the_seeded_database_holds_the_times_of_the_rows(demo_db: SeededDatabase) -> None:
    """``vs-db seed demo`` writes every history work item's ``updated_at`` as the rows say
    (null included) and the trigger keeps it."""
    expected = {k: v["updated_at"] for k, v in _ticket_rows("history").items()}
    with demo_db.engine.connect() as connection:
        stored = {
            row.id: row.updated_at
            for row in connection.execute(text("SELECT id, updated_at FROM tickets"))
        }
    assert {k: stored[k] for k in expected} == expected
    assert any(v is None for v in expected.values())


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def probe_url() -> Iterator[str]:
    """A scratch database of its own: the probes draw ticket numbers, which a rolled-back
    transaction does not give back, so the shared seeded database stays as it is."""
    server = _server_url()
    name = f"vibesoar_test_an111_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        run_cli_seed(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture(scope="module")
def compliance(tmp_path_factory: pytest.TempPathFactory) -> CompiledCompliance:
    """The shipped regimes with the demo's privacy regimes (versions 2 and 3), as the
    breach rules run in the demo."""
    target = tmp_path_factory.mktemp("compliance") / "data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    for folder in PRIVACY_REGIMES:
        for path in folder.glob("regime-*.yaml"):
            name = f"{path.stem.removeprefix('regime-')}.yaml"
            (target / "regimes" / name).write_bytes(path.read_bytes())
    return CompiledCompliance.from_catalog(CatalogCache(target).get())


def demo_principal(user_id: str) -> Principal:
    """A demo person with their realm roles and teams, cleared ``confidential``."""
    (user,) = [u for u in org.USERS if u.id == user_id]
    return Principal(
        user_id=user.id,
        display_name=user.display_name,
        roles=frozenset(user.roles),
        group_ids=frozenset(g.id for g in org.GROUPS if user.id in g.members),
        max_classification=Classification.CONFIDENTIAL,
    )


@dataclass
class Probes:
    """The API on the seeded scratch database in one transaction, a frozen clock and what
    each probe observed."""

    client: httpx.AsyncClient
    session: AsyncSession
    caller: list[Principal]
    clock: list[datetime]
    observed: dict[str, bool] = field(default_factory=dict)

    def as_user(self, user_id: str) -> None:
        self.caller[0] = demo_principal(user_id)

    async def updated_at(self, ticket_id: str) -> datetime | None:
        found = await self.session.scalar(
            text("SELECT updated_at FROM tickets WHERE id = :i"), {"i": ticket_id}
        )
        assert found is None or isinstance(found, datetime)
        return found

    async def _mark(self, ticket_id: str) -> None:
        await self.session.execute(text("RESET ROLE"))
        await self.session.execute(
            text("UPDATE tickets SET updated_at = :s WHERE id = :i"),
            {"s": SENTINEL, "i": ticket_id},
        )
        await self.session.execute(text("SET LOCAL ROLE app_rw"))
        self.session.expire_all()
        assert await self.updated_at(ticket_id) == SENTINEL

    def _tick(self) -> None:
        self.clock[0] += timedelta(minutes=7)

    async def write(
        self, kind: str, ticket_id: str, step: Callable[[], Awaitable[httpx.Response]]
    ) -> httpx.Response:
        """Run ``step`` on an existing work item and note whether it moved."""
        await self._mark(ticket_id)
        self._tick()
        response = await step()
        assert response.is_success, (kind, response.status_code, response.text)
        self.note(kind, await self.updated_at(ticket_id) != SENTINEL)
        return response

    async def create(self, kind: str, step: Callable[[], Awaitable[httpx.Response]]) -> str:
        """Run a creation and note whether it left the new work item's ``updatedAt`` set.
        The answer names the work item as ``id`` (a ticket) or ``ticketId`` (the
        requester's or the case's view)."""
        self._tick()
        response = await step()
        assert response.status_code == 201, (kind, response.text)
        answer = response.json()
        ticket_id = str(answer["id"] if "id" in answer else answer["ticketId"])
        self.note(kind, await self.updated_at(ticket_id) is not None)
        return ticket_id

    def note(self, kind: str, moved: bool) -> None:
        assert kind not in self.observed, kind
        self.observed[kind] = moved


@pytest.fixture
async def probes(probe_url: str, compliance: CompiledCompliance) -> AsyncIterator[Probes]:
    rbac = compile_rbac({p.stem: p.read_bytes() for p in sorted(ANALYST_RBAC.glob("*.yaml"))})
    engine = create_async_engine(sqlalchemy_url(probe_url), poolclass=NullPool)
    caller = [demo_principal("rkeller")]
    clock = [START]
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            session = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            await session.execute(text("SET LOCAL ROLE app_rw"))
            application = create_app()

            async def per_request() -> AsyncIterator[AsyncSession]:
                savepoint = await session.begin_nested()
                yield session
                if savepoint.is_active:
                    await savepoint.commit()

            application.dependency_overrides[get_session] = per_request
            application.dependency_overrides[get_principal] = lambda: caller[0]
            application.dependency_overrides[get_now] = lambda: clock[0]
            with (
                use_policy(rbac.policy),
                use_attributes(rbac.attributes),
                use_insider(insider_baseline()),
                use_privacy(privacy_baseline()),
                use_compliance(compliance),
            ):
                transport = httpx.ASGITransport(app=application)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://test/api/v1"
                ) as client:
                    yield Probes(client, session, caller, clock)
            await session.close()
            await transaction.rollback()
    finally:
        await engine.dispose()


BREACH: Final = "SEC-PDB-48212"
"""The new payslip breach of dpo-ch: the probes work it from ``new`` to its notice."""
CONTENT: Final[dict[str, object]] = {
    "breachTypes": ["confidentiality"],
    "occurredFrom": "2026-10-29T09:00:00Z",
    "occurredTo": "2026-10-29T09:05:00Z",
    "dataCategories": ["contact", "account_financial"],
    "subjectCategories": ["employees"],
    "subjectsApprox": {"min": 1, "max": 1, "estimate": False},
    "recordsApprox": {"min": 1, "max": 1, "estimate": False},
    "subjectJurisdictions": ["CH"],
    "dataProtected": "none",
    "consequencesMd": "A colleague read one payslip.",
    "likelyHarms": ["fraud"],
    "measuresMd": "The mail was deleted and the recipient confirmed it.",
    "likelihood": "high",
    "severity": "medium",
    "riskRating": "high",
    "subjectInformationNeeded": "yes",
    "rationaleMd": "Salary and account details were readable by a colleague.",
}
SECTIONS: Final = {
    "breach_type": "Your payslip was sent to a colleague by mistake.",
    "consequences": "A colleague could read your salary and account details.",
    "measures": "The mail was deleted; the colleague confirmed it.",
    "contact": "The data protection officer of the bank.",
}


async def _work_the_breach(p: Probes) -> None:
    """Assign, move, assess, ask, sign off, decide the regimes, draft and approve the
    authority report, record it, draft and approve the notice: each its product writer."""
    c = p.client
    p.as_user("nmarti")
    await p.write(
        "Assign",
        BREACH,
        lambda: c.post(f"/tickets/{BREACH}/assignment", json={"assigneeId": "nmarti"}),
    )
    await p.write(
        "Transition",
        BREACH,
        lambda: c.post(f"/tickets/{BREACH}/transitions", json={"toState": "assessing"}),
    )
    assessed = await p.write(
        SeedWrite.BREACH_ASSESSED,
        BREACH,
        lambda: c.put(
            f"/breaches/{BREACH}/assessment", json={"baseRevision": 0, "content": CONTENT}
        ),
    )
    revision = assessed.json()
    await p.write(
        SeedWrite.SIGN_OFF_ASKED,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/sign-off",
            json={"revision": revision["revision"], "sha256": revision["sha256"]},
        ),
    )
    p.as_user("abrunold")
    await p.write(
        SeedWrite.SIGNED_OFF,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/sign-off/decision",
            json={"decision": "approve", "sha256": revision["sha256"], "note": ""},
        ),
    )
    p.as_user("nmarti")
    await p.write(
        SeedWrite.REGIME_ASSESSED,
        BREACH,
        lambda: c.put(
            f"/tickets/{BREACH}/reporting/fadp-art24/assessment",
            json={
                "applies": True,
                "criteriaMet": ["controller-ch", "high-risk"],
                "rationale": "High risk to the person concerned.",
            },
        ),
    )
    for regime in ("gdpr-art33", "gdpr-art34"):
        decided = await c.put(
            f"/tickets/{BREACH}/reporting/{regime}/assessment",
            json={"applies": False, "criteriaMet": [], "rationale": "Swiss controller only."},
        )
        assert decided.is_success, decided.text
    draft = await p.write(
        SeedWrite.DRAFT_CREATED,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/drafts",
            json={
                "regimeId": "fadp-art24",
                "ruleId": "report",
                "textMd": "A payslip reached a colleague; one person is concerned.",
            },
        ),
    )
    drafted = draft.json()
    p.as_user("abrunold")
    await p.write(
        SeedWrite.DRAFT_APPROVED,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/drafts/{drafted['id']}/decision",
            json={"decision": "approve", "sha256": drafted["sha256"]},
        ),
    )
    p.as_user("nmarti")
    notifying = await c.post(f"/tickets/{BREACH}/transitions", json={"toState": "notifying"})
    assert notifying.is_success, notifying.text
    await p.write(
        SeedWrite.SUBMISSION_RECORDED,
        BREACH,
        lambda: c.post(
            f"/tickets/{BREACH}/reporting/fadp-art24/submissions",
            json={
                "ruleId": "report",
                "submittedAt": p.clock[0].isoformat(),
                "authorityReference": "FDPIC-DEMO-PROBE-1",
            },
        ),
    )
    notice = await p.write(
        SeedWrite.NOTICE_CREATED,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/notices",
            json={
                "templateId": "letter",
                "sections": [{"section": k, "textMd": v} for k, v in SECTIONS.items()],
            },
        ),
    )
    noticed = notice.json()
    p.as_user("abrunold")
    await p.write(
        SeedWrite.NOTICE_APPROVED,
        BREACH,
        lambda: c.post(
            f"/breaches/{BREACH}/notices/{noticed['id']}/decision",
            json={"decision": "approve", "sha256": noticed["sha256"]},
        ),
    )


async def _work_the_tickets(p: Probes) -> None:
    """A comment, a team tag, an advisory check and a service request's decision (any
    approver, ``config/rbac/next/approvals.yaml``) on seeded work items."""
    c = p.client
    hunt = "SEC-HUN-47555"
    p.as_user("rkeller")
    await p.write(
        "Comment",
        hunt,
        lambda: c.post(f"/tickets/{hunt}/comments", json={"textMd": "Checked again, nothing new."}),
    )
    await p.write(
        TEAM_TAG, hunt, lambda: c.post(f"/tickets/{hunt}/tags", json={"tagId": "false-positive"})
    )
    advisory = "SEC-ADV-48105"
    await p.write(
        SeedWrite.ADVISORY_CHECKED,
        advisory,
        lambda: c.post(f"/advisories/{advisory}/applicability"),
    )
    request = "SVC-REQ-48150"
    p.as_user("rhuber")
    await p.write(
        "Decision",
        request,
        lambda: c.post(
            f"/tickets/{request}/decision",
            json={"decision": "approve", "noteMd": "Approved for the EU clients."},
        ),
    )


async def _create(p: Probes) -> None:
    """Every creator the history uses, through the product."""
    c = p.client
    p.as_user("rkeller")
    await p.create(
        SeedWrite.TICKET_CREATED,
        lambda: c.post(
            "/tickets",
            json={
                "type": TicketType.THREAT_HUNT.value,
                "title": "Probe hunt",
                "priority": Priority.LOW.value,
                "classification": Classification.INTERNAL.value,
                "assignmentGroupId": "soc-l2",
            },
        ),
    )
    p.as_user("jmeier")
    await p.create(
        SeedWrite.PORTAL_ITEM_CREATED,
        lambda: c.post(
            "/portal/security-reports",
            json={
                "category": SecurityReportCategory.PHISHING_MAIL.value,
                "occurredAt": p.clock[0].isoformat(),
                "affected": [AffectedItem.MY_MAIL.value],
                "description": "A mail asked me to confirm my password.",
            },
        ),
    )
    p.as_user("nmarti")
    await p.create(
        SeedWrite.BREACH_OPENED,
        lambda: c.post(
            "/breaches",
            json={
                "controllerId": "example-privatbank-ag",
                "title": "Probe: a letter sent to an old address",
                "discoveredAt": p.clock[0].isoformat(),
                "discoveredRationale": "The returned letter reached the DPO office today.",
            },
        ),
    )
    p.as_user("pfrei")
    for kind, description in (
        (SeedWrite.INSIDER_CASE_OPENED, ""),
        (SeedWrite.INSIDER_CASE_OPENED_WITH_DESCRIPTION, "Opened from the whistleblowing report."),
    ):
        await p.create(kind, functools.partial(_open_insider_case, c, description))


async def _open_insider_case(client: httpx.AsyncClient, description: str) -> httpx.Response:
    """``openInsiderCase`` from a whistleblowing report, as the seeded SEC-ITP-48201."""
    return await client.post(
        "/insider-cases",
        json={
            "trigger": {
                "kind": "whistleblowing_report",
                "reference": f"WB-PROBE-{len(description)}",
                "summary": "A report about shared credentials in a branch team.",
            },
            "subjectEntityId": INSIDER_SUBJECT,
            "assignmentGroupId": "insider-risk",
            "classification": Classification.CONFIDENTIAL.value,
            "triggerClassification": Classification.CONFIDENTIAL.value,
            "descriptionMd": description,
        },
    )


async def _raise_an_alert(p: Probes) -> None:
    """Detection's creator, as the worker runs it in system scope (last: the scope stays
    for the rest of the transaction)."""
    await apply_system_scope(p.session)
    now = p.clock[0] + timedelta(minutes=7)
    alert = Alert(
        provider="defender-endpoint",
        external_id="an111-probe",
        via="defender-endpoint",
        title="Probe alert",
        severity=AlertSeverity.LOW,
        occurred_at=now,
    )
    route = Route(
        group_id="soc-l1",
        priority=Priority.LOW,
        classification=Classification.INTERNAL,
        rule_index=None,
    )
    ticket_id = await create_incident(
        p.session, alert, route, entity_ids=[], keys=[], via_label="Defender", now=now
    )
    p.note(SeedWrite.ALERT_INCIDENT, await p.updated_at(ticket_id) is not None)


async def test_the_product_moves_updated_at_as_the_seed_says(probes: Probes) -> None:
    await _create(probes)
    await _work_the_tickets(probes)
    await _work_the_breach(probes)
    await _raise_an_alert(probes)

    used = used_kinds(HISTORY)
    assert used <= probes.observed.keys(), sorted(used - probes.observed.keys())
    assert {k: probes.observed[k] for k in used} == {k: seed_moves(k) for k in used}
