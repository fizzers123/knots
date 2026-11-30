"""AN-026: what the demo's processes do with the seeded insider cases, on a database of its
own (the sweep deletes, and a hold is never deleted, so the shared demo database of
``conftest.py`` stays as the seed left it).

- The reset's first step activates version 1 of every domain
  (``vibesoar_api.config.activation.ensure_baseline``, ``scripts/demo_config.py`` step 2):
  ``insider`` version 1 is in PROD, so the sweep has its configuration (IR8: it never
  deletes on an unknown one).
- The worker's daily retention sweep (``vibesoar.insider.retention``) deletes the HR
  referral case closed ``no_finding`` 31 days before the demo's day, and only it: the
  referred case is kept (2 years, and held), the open ones are not closed.
- The worker's reveal sweep ends the reveal of SEC-ITP-48199 (14 days from Legal's step).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.config import activation, store
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_contracts.config import ConfigDomainId, ConfigVersionStatus
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.seed.demo import insider
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline
from vibesoar_policy.masking import CID_MASK
from vibesoar_worker.insider import retention

from .conftest import run_cli_seed

Sessions = async_sessionmaker[AsyncSession]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def live_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_an026_{secrets.token_hex(4)}"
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


@pytest.fixture
async def app_rw(live_url: str) -> AsyncIterator[Sessions]:
    """System sessions as ``app_rw``, as the worker's tasks run."""
    engine = async_engine(live_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


@pytest.fixture
async def owner(live_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(live_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def _linked(owner: Sessions, case_id: str) -> bool:
    async with owner() as session:
        found = await session.execute(
            text("SELECT pseudonym_id FROM insider_subject_pseudonym(:c)"), {"c": case_id}
        )
        return found.first() is not None


async def test_the_reset_runs_insider_version_1_in_prod(owner: Sessions) -> None:
    now = datetime.now(UTC)
    async with owner() as session, session.begin():
        await activation.ensure_baseline(session, now)
    async with owner() as session:
        prod = await store.prod_row(session, ConfigDomainId.INSIDER)
    assert prod is not None
    assert (prod.version, prod.status) == (1, ConfigVersionStatus.IN_PROD)


async def test_the_closed_and_the_overdue_case_keep_their_intended_state(
    api: tuple[httpx.AsyncClient, dict[str, Principal]],
) -> None:
    """AN-103: the seed extends no review date. SEC-ITP-48199 (review 2026-11-25) is overdue
    on purpose and refuses new evidence to the investigator who works it; SEC-ITP-48153 is
    closed. Runs before the retention sweep below deletes SEC-ITP-48153 (then a 404)."""
    client, caller = api
    caller["now"] = INVESTIGATOR
    overdue = await client.post(
        f"/insider-cases/{insider.DLP_CASE}/comments",
        json={"textMd": "The HR file is still open; no new finding."},
    )
    assert overdue.status_code == 409, overdue.text
    assert overdue.json()["details"]["reason"] == "review_overdue", overdue.text
    caller["now"] = READERS["pfrei"]
    closed = await client.post(
        f"/insider-cases/{insider.HR_CASE}/comments",
        json={"textMd": "One more note on the portfolio migration."},
    )
    assert closed.status_code == 409, closed.text
    assert closed.json()["details"]["reason"] == "case_closed", closed.text


async def test_the_retention_sweep_deletes_the_no_finding_case_only(
    live_url: str, owner: Sessions, app_rw: Sessions
) -> None:
    """The deleted case leaves a stub that keeps its trigger kind."""
    for case in insider.CASES:
        assert await _linked(owner, case.ticket.id), case.ticket.id
    async with app_rw() as session, session.begin():
        report = await retention.sweep(session, datetime.now(UTC), compile_baseline())
    assert report.deleted == [insider.HR_CASE]
    assert not await _linked(owner, insider.HR_CASE)
    for case in insider.CASES:
        if case.ticket.id != insider.HR_CASE:
            assert await _linked(owner, case.ticket.id), case.ticket.id
    async with owner() as session:
        record = await session.scalar(
            select(db.InsiderCaseRecord).where(db.InsiderCaseRecord.ticket_id == insider.HR_CASE)
        )
        assert record is not None
        assert record.deleted_at is not None
        assert record.trigger_kind == "hr_referral"
        assert record.outcome_kind == "no_finding"
        assert record.trigger_summary is None
        assert record.outcome_rationale is None
        events = list(
            await session.scalars(
                select(db.OutboxEvent.event_type).where(
                    db.OutboxEvent.aggregate_id == insider.HR_CASE
                )
            )
        )
        assert events == ["insider.deleted"]
    await _assert_a_later_seed_never_writes_the_deleted_link_again(live_url, owner)


async def _assert_a_later_seed_never_writes_the_deleted_link_again(
    live_url: str, owner: Sessions
) -> None:
    run_cli_seed(live_url)
    assert not await _linked(owner, insider.HR_CASE)


async def test_the_reveal_of_the_dlp_case_has_ended(owner: Sessions, app_rw: Sessions) -> None:
    async with app_rw() as session, session.begin():
        ended = await retention.end_reveals(session, datetime.now(UTC))
    assert ended == [str(insider.DLP_REVEAL.id)]
    async with owner() as session:
        status = await session.scalar(
            select(db.InsiderReveal.status).where(db.InsiderReveal.id == insider.DLP_REVEAL.id)
        )
    assert status == "expired"


def _principal(user_id: str, roles: set[Role], groups: set[str]) -> Principal:
    """A reader at the realm's clearance of each of them, ``confidential``."""
    return Principal(
        user_id=user_id,
        display_name=user_id,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )


READERS = {
    "pfrei": _principal("pfrei", {Role.ANALYST_L2}, {"soc-l2", "soc-leads", "insider-risk"}),
    "auditor1": _principal("auditor1", {Role.AUDITOR}, {"internal-audit"}),
    "hbaer": _principal("hbaer", {Role.HR_CASE_OFFICER}, {"hr-er"}),
    "ylang": _principal("ylang", {Role.LEGAL_COUNSEL}, {"legal"}),
}
"""Readers of the DLP case: hbaer decided its HR step, ylang its Legal step."""
NOT_READERS = {
    "rkeller": _principal("rkeller", {Role.ANALYST_L2}, {"soc-l2", "malware-analysis"}),
    "mkessler": _principal("mkessler", {Role.LEGAL_COUNSEL}, {"legal"}),
    "admin1": _principal("admin1", {Role.PLATFORM_ADMIN}, {"platform"}),
}
"""Not readers of the DLP case: mkessler is a counsel named on nothing of it."""
INVESTIGATOR = Principal(
    user_id="esutter",
    display_name="esutter",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({"insider-risk"}),
    max_classification=Classification.CID,
)
"""E. Sutter, the cid-cleared investigator who opened and works SEC-ITP-48199 (AN-047), at
the realm's clearance ``cid``."""
ANALYST = Path(__file__).resolve().parents[4] / "config" / "rbac" / "next"


@pytest.fixture
async def api(live_url: str) -> AsyncIterator[tuple[httpx.AsyncClient, dict[str, Principal]]]:
    """The API on the seeded database (one transaction, rolled back), under the analyst
    rbac version and insider version 1, with the caller chosen per request."""
    compiled = compile_rbac({p.stem: p.read_bytes() for p in sorted(ANALYST.glob("*.yaml"))})
    engine = create_async_engine(sqlalchemy_url(live_url), poolclass=NullPool)
    caller: dict[str, Principal] = {"now": READERS["pfrei"]}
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
        application.dependency_overrides[get_principal] = lambda: caller["now"]
        with (
            use_policy(compiled.policy),
            use_attributes(compiled.attributes),
            use_insider(compile_baseline()),
        ):
            transport = httpx.ASGITransport(app=application)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test/api/v1"
            ) as client:
                yield client, caller
        await session.close()
        await transaction.rollback()
    await engine.dispose()


async def test_the_api_serves_the_seeded_case_to_its_readers_masked(
    api: tuple[httpx.AsyncClient, dict[str, Principal]],
) -> None:
    """``getInsiderCase`` serves the seeded cid case. Readers cleared for confidential see
    its free text masked (NFR-07); AN-047: its cid-cleared opener reads it in full,
    pseudonymised (her reveal ended)."""
    client, caller = api
    for name, principal in READERS.items():
        caller["now"] = principal
        answer = await client.get(f"/insider-cases/{insider.DLP_CASE}")
        assert answer.status_code == 200, (name, answer.text)
        case = answer.json()
        assert case["ticketId"] == insider.DLP_CASE
        assert case["state"] == "referred"
        assert case["pseudonym"]["label"].startswith("Subject ")
        assert case["descriptionMd"] == CID_MASK, name
        folded = answer.text.casefold()
        assert not [a for a in insider.SUBJECT_ALIASES if a.casefold() in folded], name
    for name, principal in NOT_READERS.items():
        caller["now"] = principal
        answer = await client.get(f"/insider-cases/{insider.DLP_CASE}")
        assert answer.status_code == 404, (name, answer.text)
    caller["now"] = INVESTIGATOR
    answer = await client.get(f"/insider-cases/{insider.DLP_CASE}")
    assert answer.status_code == 200, answer.text
    case = answer.json()
    assert case["openedBy"] == "esutter"
    assert case["assigneeId"] == "esutter"
    assert case["descriptionMd"] == insider.DLP_CASE_TICKET.description_md
    assert case["reveal"] is None
    folded = answer.text.casefold()
    assert not [a for a in insider.SUBJECT_ALIASES if a.casefold() in folded]
    caller["now"] = NOT_READERS["rkeller"]
    stub = await client.get(f"/insider-cases/{insider.DLP_CASE}/stub")
    assert stub.status_code == 200, stub.text
    assert stub.json()["title"] == "Insider risk case"
    assert not [a for a in insider.SUBJECT_ALIASES if a.casefold() in stub.text.casefold()]
