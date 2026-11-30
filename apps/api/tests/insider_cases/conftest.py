"""AN-022 test world: a throwaway database per test session, one rolled-back transaction per
test, requests under row level security as ``app_rw`` (the pattern of AN-024's tests).

The case roles are not in the demo realm yet (AN-026): the people here are built from the
contract roles, and the tests decide under the demo's insider ``rbac`` version
(``config/rbac/next/``) and the shipped ``insider`` version 1 (:func:`world`).
The keyed hash's key comes from a test secrets provider with a key made per run (never a
literal). Fictional: the demo DLP story ``SEC-INC-48198`` and its subject ``u10227``
("Demo Employee C"), documentation addresses and ``.example`` domains only.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from pydantic import JsonValue, SecretStr
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.insider_cases.subject_key import SubjectKeys, get_subject_keys
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import SecretRedactor
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    Edge,
    Entity,
    EntityAlias,
    GroupMember,
    OutboxEvent,
    Signal,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline

NOW = datetime(2026, 11, 17, 10, 0, tzinfo=UTC)


def frozen_now() -> datetime:
    """A clock frozen a minute before the database's: ``insider_subject_reveal`` checks a
    reveal against the database's ``now()`` too, so a reveal approved at this time is
    begun and not ended for the database while the test moves its own clock."""
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)


REPO = Path(__file__).resolve().parents[4]
DEMO = REPO / "config" / "rbac" / "next"

DLP = "SEC-INC-48198"
"""The DLP incident of the demo story, team ``insider-risk``; its signal names the subject."""
UEBA_INCIDENT = "SEC-INC-48300"
"""An incident ``openUserRiskCase`` opened from a UEBA score (its title says so)."""
OTHER_INCIDENT = "SEC-INC-48301"
"""An incident whose signal names someone else (IRG4)."""
SUBJECT = "user:u10227"
LU_SUBJECT = "user:u20431"
CONTRACTOR = "user:x90001"
DEVICE = "device:laptop-zh-0322"
SUBJECT_ALIASES = (
    "u10227",
    "u10227@privatbank.example",
    "Demo Employee C",
    "Demo Employee C (u10227)",
    "user:u10227",
    "LAPTOP-ZH-0322",
    "laptop-zh-0322.corp.privatbank.example",
)
"""Every name of the subject (and their device) the directory knows: what no reader
without a reveal may ever read."""
SIGNAL_ID = uuid.UUID("0b6f6c8e-5d0a-4a52-9a3e-2b5f3f2b9a24")
SUMMARY = "Subject A copied a client list to a USB stick, per the DLP alert of the incident."
REASON = "HR needs to know whether the DLP alert matches its open referral of the same person."


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.CID,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


PRINCIPALS: dict[str, Principal] = {
    "pfrei": make_principal("pfrei", Role.ANALYST_L2, groups=("insider-risk",)),
    "irt2": make_principal("irt2", Role.ANALYST_L2, groups=("insider-risk",)),
    "irt3": make_principal("irt3", Role.INCIDENT_RESPONDER, groups=("insider-risk",)),
    "svc-playbook": make_principal("svc-playbook", Role.ANALYST_L2, groups=("insider-risk",)),
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "hbaer": make_principal("hbaer", Role.HR_CASE_OFFICER, groups=("hr-er",)),
    "hstutz": make_principal("hstutz", Role.HR_CASE_OFFICER, groups=("hr-er",)),
    "hr-outsider": make_principal("hr-outsider", Role.HR_CASE_OFFICER, groups=("hr-other",)),
    "ylang": make_principal("ylang", Role.LEGAL_COUNSEL, groups=("legal",)),
    "mkessler": make_principal("mkessler", Role.LEGAL_COUNSEL, groups=("legal",)),
    "aweber": make_principal("aweber", Role.AUDITOR),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN),
    "nmarti": make_principal("nmarti", Role.APPROVER, groups=("dpo-ch",)),
    "irtlegal": make_principal(
        "irtlegal", Role.ANALYST_L2, Role.LEGAL_COUNSEL, groups=("insider-risk", "legal")
    ),
    "esutter": make_principal("esutter", Role.ANALYST_L2, groups=("insider-risk",)),
    "irtconf": make_principal(
        "irtconf", Role.ANALYST_L2, groups=("insider-risk",), clearance=Classification.CONFIDENTIAL
    ),
}
"""``irtlegal`` is a team member who is also Legal (AN-044's four-eyes test): never decides
their own ask. AN-047: ``esutter`` is the demo's cid-cleared investigator, ``irtconf`` a team
member at confidential."""
MEMBERS = {
    "insider-risk": ("pfrei", "irt2", "irt3", "svc-playbook", "irtlegal", "esutter", "irtconf"),
    "soc-l2": ("rkeller",),
    "hr-er": ("hbaer", "hstutz"),
    "hr-other": ("hr-outsider",),
    "legal": ("ylang", "mkessler", "irtlegal"),
    "dpo-ch": ("nmarti",),
}


@cache
def demo() -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(DEMO.glob("*.yaml"))})


@contextmanager
def world() -> Iterator[None]:
    """The demo's insider ``rbac`` version and ``insider`` version 1."""
    compiled = demo()
    with (
        use_policy(compiled.policy),
        use_attributes(compiled.attributes),
        use_insider(compile_baseline()),
    ):
        yield


class MemorySecrets:
    """The test secrets provider: values made per run, never written anywhere."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = values
        self._redactor = SecretRedactor()

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    async def get(self, reference: str) -> SecretStr:
        if reference not in self._values:
            raise SecretNotFoundError("secret reference not found")
        return SecretStr(self._values[reference])


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_an022_{secrets.token_hex(4)}"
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
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _incident(ticket_id: str, title: str, group: str = "insider-risk") -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.INCIDENT,
        title=title,
        state="in_progress",
        priority=Priority.HIGH,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=group,
        created_at=datetime(2026, 10, 27, 8, tzinfo=UTC),
    )


def _signal(ticket_id: str, source: str, refs: list[str], number: int) -> Signal:
    return Signal(
        id=SIGNAL_ID if number == 1 else uuid.uuid4(),
        source_id=source,
        external_id=f"{source}-{number:04d}",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.HIGH,
        title="DLP logged: Client data - removable media, by u10227 on LAPTOP-ZH-0322",
        observed_at=datetime(2026, 10, 27, 8, 10, tzinfo=UTC),
        received_at=datetime(2026, 10, 27, 8, 11, tzinfo=UTC),
        entity_refs=refs,
        ticket_id=ticket_id,
        disposition=SignalDisposition.CORRELATED,
        classification=Classification.CONFIDENTIAL,
    )


def _person(login: str, name: str, company: str, **extra: str) -> Entity:
    mail = f"{login}@privatbank.example"
    return Entity(
        id=f"user:{login}",
        kind=EntityKind.USER,
        display_name=name,
        attributes={
            "classification": "internal",
            "sAMAccountName": login,
            "userPrincipalName": mail,
            "mail": mail,
            "department": "Client Advisory ZH",
            "company": company,
            **extra,
        },
        sources=["active-directory", "entra-id"],
    )


async def _seed(s: AsyncSession) -> None:
    roles = {u: [r.value for r in p.roles] for u, p in PRINCIPALS.items()}
    s.add_all(
        User(
            id=u,
            display_name=u.capitalize(),
            roles=roles[u],
            clearance=p.max_classification,
            group_ids=sorted(p.group_ids),
        )
        for u, p in PRINCIPALS.items()
    )
    s.add_all(
        [
            User(id="u10227", display_name="Demo Employee C"),
            User(id="u20431", display_name="Demo Employee L"),
            User(id="x90001", display_name="Demo Contractor X"),
        ]
    )
    groups = {
        "insider-risk": Capability.UEBA,
        "soc-l2": Capability.DETECTION,
        "hr-er": Capability.TICKETING,
        "hr-other": Capability.TICKETING,
        "legal": Capability.TICKETING,
        "dpo-ch": Capability.TICKETING,
    }
    s.add_all(AssignmentGroup(id=g, name=g, capability=c) for g, c in groups.items())
    await s.flush()
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in MEMBERS.items() for u in users)
    s.add_all(
        [
            _person("u10227", "Demo Employee C (u10227)", "Example Privatbank AG"),
            _person("u20431", "Demo Employee L", "Example Privatbank (Europe) S.A."),
            _person("x90001", "Demo Contractor X", "Demo Staffing Ltd"),
            Entity(
                id=DEVICE,
                kind=EntityKind.DEVICE,
                display_name="LAPTOP-ZH-0322",
                attributes={"classification": "internal"},
                sources=["defender-endpoint"],
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            EntityAlias(alias="u10227@privatbank.example", entity_id=SUBJECT, source="entra-id"),
            EntityAlias(
                alias="laptop-zh-0322.corp.privatbank.example", entity_id=DEVICE, source="ad"
            ),
            Edge(from_id=SUBJECT, to_id=DEVICE, kind=EdgeKind.LOGGED_ON_TO),
        ]
    )
    s.add_all(
        [
            _incident(DLP, "DLP and UEBA: departing relationship manager exported a client list"),
            _incident(UEBA_INCIDENT, "UEBA risk: Demo Employee C scores 88 of 100 (high)"),
            _incident(OTHER_INCIDENT, "DLP logged: a file copied to USB"),
        ]
    )
    await s.flush()
    s.add_all(
        [
            _signal(DLP, "dlp-gateway", [SUBJECT, DEVICE, LU_SUBJECT, CONTRACTOR], 1),
            _signal(UEBA_INCIDENT, "ueba", [SUBJECT], 2),
            _signal(OTHER_INCIDENT, "dlp-gateway", ["user:somebody"], 3),
        ]
    )
    await s.flush()


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            db = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _seed(db)
                await db.execute(text("SET LOCAL ROLE app_rw"))
                yield db
            finally:
                await db.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["pfrei"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def subject_keys() -> SubjectKeys:
    return SubjectKeys(
        MemorySecrets({"insider/subject-key": secrets.token_hex(32)}), "insider/subject-key"
    )


@pytest.fixture
def app(session: AsyncSession, caller: Caller, subject_keys: SubjectKeys) -> FastAPI:
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        if savepoint.is_active:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_subject_keys] = lambda: subject_keys
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer, then drop system scope again."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
        await session.execute(
            text("SELECT set_config('vibesoar.max_classification', 'internal', true)")
        )


async def outbox_count(session: AsyncSession) -> int:
    [count] = await system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


async def assert_one_entry_and_record(session: AsyncSession, events: list[OutboxEvent]) -> None:
    """Run the real activity consumer and audit writer: the call's one event is one audit
    record and one activity entry."""
    assert len(events) == 1, [e.event_type for e in events]
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    [event] = events
    entries = await session.scalar(
        select(func.count())
        .select_from(ActivityEntry)
        .where(ActivityEntry.event_ref == str(event.event_id))
    )
    records = await session.scalar(
        select(func.count())
        .select_from(AuditRecord)
        .where(AuditRecord.details["eventId"].astext == str(event.event_id))
    )
    assert (event.event_type, entries, records) == (event.event_type, 1, 1)


SAME = "same"
"""``open_case``'s default declaration: a trigger outside KNOTS declares the case's own
classification (``triggerClassification``, AN-047); an incident trigger declares none."""
OUTSIDE_TRIGGERS = frozenset({"hr_referral", "whistleblowing_report", "legal_request"})


async def open_case(
    client: httpx.AsyncClient,
    caller: Caller,
    *,
    subject: str = SUBJECT,
    trigger: dict[str, str] | None = None,
    description: str = "",
    who: str = "pfrei",
    classification: str | None = "cid",
    trigger_classification: str | None = SAME,
) -> httpx.Response:
    """``openInsiderCase``. ``classification=None`` leaves it out (the trigger's then
    counts); ``trigger_classification=None`` declares nothing, :data:`SAME` declares the
    case's own for a trigger outside KNOTS (and nothing for an incident)."""
    caller.use(who)
    chosen = trigger or {"kind": "dlp_incident", "reference": DLP, "summary": SUMMARY}
    trigger_body: dict[str, JsonValue] = {key: value for key, value in chosen.items()}
    body: dict[str, JsonValue] = {
        "trigger": trigger_body,
        "subjectEntityId": subject,
        "assignmentGroupId": "insider-risk",
        "descriptionMd": description,
    }
    if classification is not None:
        body["classification"] = classification
    if trigger_classification == SAME:
        if chosen["kind"] in OUTSIDE_TRIGGERS:
            body["triggerClassification"] = classification or "confidential"
    elif trigger_classification is not None:
        body["triggerClassification"] = trigger_classification
    return await client.post("/insider-cases", json=body)
