"""``scripts/demo_config.py --breach-rules`` and ``--breach-stories`` (AN-015, ADR 0028 PD7,
PD9) on a scratch database seeded with ``vs-db seed demo``. A scratch database only,
dropped at the end.

The reset stages C14 (rbac v2) in TEST; the breach rules come after it. Here the test
stands in for the live parts that need time or a browser, and nothing else:

- the shadow windows (24 h, 1000 decisions) are recorded as completed, as the loaders of
  every process leave them after a window;
- C14's owner approval and promotion are the reset's own helpers (``Setup._approve`` and
  ``Setup._promote``), as ``e2e/src/config.ts`` makes them in the web app;
- the two live incidents of the stories are inserted as the operators would leave them.

Everything else is the scripts' steps through the API's service layer: the owner approval
of the breach rules by sbrunner is accepted (the approver floor, AN-015), the DPOs gain
their work, the stories end where the data says, and a second run changes nothing.
"""

import importlib.util
import os
import secrets
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_api.config import service as config_service
from vibesoar_api.config import store
from vibesoar_contracts.config import (
    AccessImpact,
    ConfigDomainId,
    ConfigVersionStatus,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import (
    ActivityKind,
    ActivityVisibility,
    ApprovalSubjectType,
    Classification,
    Priority,
    Role,
    TicketType,
)
from vibesoar_db import cli
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import as_system_writer
from vibesoar_db.seed.demo import breaches
from vibesoar_db.settings import DbSettings
from vibesoar_policy.config.impact import gainers

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config"
RBAC = ConfigDomainId.RBAC


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "demo_config", ROOT / "scripts" / "demo_config.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_config"] = module
    spec.loader.exec_module(module)
    return module


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_demobreach_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        admin.execute(
            sql.SQL("COMMENT ON DATABASE {} IS 'knots-demo'").format(sql.Identifier(name))
        )
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VIBESOAR_DATABASE_URL", url)
            cli.main(["seed", "demo"])
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _sync(url: str) -> Session:
    return Session(create_engine(make_url(url).set(drivername="postgresql+psycopg")))


def _status(url: str, number: int) -> ConfigVersionStatus:
    with _sync(url) as session:
        found = session.scalar(
            select(db.ConfigVersion.status).where(
                db.ConfigVersion.domain == RBAC, db.ConfigVersion.version == number
            )
        )
    assert found is not None
    return found


def _live_parents(url: str) -> None:
    """SEC-INC-48213 and SEC-INC-48226 as the reset and its operators leave them: the
    first in SOC L2 with R. Keller, the second in SOC Leads with K. Zimmermann, who records
    the processor's confirmation."""
    now = datetime.now(UTC)
    with _sync(url) as session, session.begin(), as_system_writer(session):
        for ticket_id, group, assignee in (
            ("SEC-INC-48213", "soc-l2", "rkeller"),
            ("SEC-INC-48226", "soc-leads", "kzimmermann"),
        ):
            session.add(
                db.Ticket(
                    id=ticket_id,
                    type=TicketType.INCIDENT,
                    title=f"Live incident {ticket_id}",
                    state="in_progress",
                    priority=Priority.HIGH,
                    classification=Classification.CONFIDENTIAL,
                    cid_fields=[],
                    assignment_group_id=group,
                    assignee_id=assignee,
                    requester_id=assignee,
                    created_by=assignee,
                    discovered_at=now - timedelta(hours=3),
                    created_at=now - timedelta(hours=3),
                )
            )
        session.flush()
        session.add(
            db.ActivityEntry(
                id=uuid.uuid4(),
                ticket_id="SEC-INC-48226",
                kind=ActivityKind.COMMENT,
                actor_id="kzimmermann",
                text_md="The provider confirmed exfiltration of print spool files.",
                classification=Classification.CONFIDENTIAL,
                contains_cid=False,
                visibility=ActivityVisibility.INTERNAL,
                version=1,
                created_at=now - timedelta(hours=1),
            )
        )


async def _complete_shadow(sessions: async_sessionmaker[AsyncSession], number: int) -> None:
    async def record(session: AsyncSession) -> None:
        candidate = await store.version_row(session, RBAC, number)
        running = await store.prod_row(session, RBAC)
        assert running is not None
        now = datetime.now(UTC)
        session.add(
            db.ConfigShadowEvaluation(
                id=uuid.uuid4(),
                version_id=candidate.id,
                prod_version_id=running.id,
                status=ShadowEvaluationStatus.COMPLETED,
                started_at=now - timedelta(hours=25),
                ended_at=now,
                same=1200,
                newly_allowed=0,
                newly_denied=0,
                breakdown=[],
            )
        )
        await session.flush()

    async with sessions() as session, session.begin():
        await record(session)


def _the_mailbox_story_ended(session: Session, mailbox: db.Ticket) -> None:
    assert (mailbox.state, mailbox.assignment_group_id) == ("closed", "dpo-ch")
    assert mailbox.created_by == "rkeller"
    assert mailbox.assignee_id == "nmarti"
    sent = session.scalars(
        select(db.BreachNoticeRow).where(db.BreachNoticeRow.ticket_id == mailbox.id)
    ).one()
    assert (sent.sent_channel, sent.sent_recipient_count) == ("letter", 350)
    submission = session.scalars(
        select(db.ReportSubmission).where(db.ReportSubmission.ticket_id == mailbox.id)
    ).one()
    assert (submission.regime_id, submission.rule_id) == ("fadp-art24", "report")
    assert submission.submitted_by == "nmarti"
    signed = session.scalars(
        select(db.Approval).where(
            db.Approval.subject_type == ApprovalSubjectType.BREACH_ASSESSMENT,
            db.Approval.subject_id == f"{mailbox.id}:1",
        )
    ).one()
    assert signed.approver_id == "abrunold"


def _the_spool_story_ran_to_its_end(session: Session, spool: db.Ticket) -> None:
    """48226 (AN-046): the dpo-eu people hold cid, so the story runs to its end."""
    assert (spool.state, spool.assignee_id) == ("closed", "lschmit")
    assert spool.classification is Classification.CID
    assert spool.created_by == "kzimmermann"
    assert spool.discovered_at is not None
    revision = session.scalars(
        select(db.BreachAssessmentRevision).where(db.BreachAssessmentRevision.ticket_id == spool.id)
    ).one()
    assert revision.assessed_by == "lschmit"
    spool_signed = session.scalars(
        select(db.Approval).where(
            db.Approval.subject_type == ApprovalSubjectType.BREACH_ASSESSMENT,
            db.Approval.subject_id == f"{spool.id}:1",
        )
    ).one()
    assert spool_signed.approver_id == "pwagner"
    notified = session.scalars(
        select(db.ReportSubmission).where(db.ReportSubmission.ticket_id == spool.id)
    ).one()
    assert (notified.regime_id, notified.rule_id) == ("gdpr-art33", "notification")
    assert notified.submitted_by == "lschmit"
    letter = session.scalars(
        select(db.BreachNoticeRow).where(db.BreachNoticeRow.ticket_id == spool.id)
    ).one()
    assert (letter.sent_channel, letter.sent_recipient_count) == ("letter", 140)


async def test_the_breach_rules_come_after_c14_and_the_stories_after_them(
    demo_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C14 waits live in TEST, and nothing is committed meanwhile (one version in TEST at a
    time); the stories wait for the rules too. Once C14 is in PROD, admin1 commits, syncs
    and deploys the breach rules. Internal audit reads the register; the DPOs' teams arrive
    with their sign-in (the directory cache), so their gains show once the report is
    computed again live, and the approver floor gives sbrunner no breach work outside a DPO
    team. While in TEST a rerun commits and deploys nothing again; sbrunner's owner approval
    is accepted. The stories run after the operators left the two live incidents, and a
    second run changes nothing."""
    demo_config = _script()
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", demo_url)
    monkeypatch.delenv("DEMO_CONTENT_PUSH", raising=False)
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    demo_config.commit_content(repo, CONFIG)
    assert await demo_config.run(demo_url, repo, demo_config.change_commit(repo)) == 0
    assert _status(demo_url, 2) is ConfigVersionStatus.IN_TEST

    assert await demo_config.run_breach_rules(demo_url, repo, CONFIG) == demo_config.WAITING_FOR_C14
    assert demo_config.breach_commit(repo) is None
    assert await demo_config.run_breach_stories(demo_url, repo) == demo_config.WAITING_FOR_C14

    engine = demo_config.async_engine(demo_url)
    try:
        sessions = demo_config.async_sessionmaker(
            engine, expire_on_commit=False, sync_session_class=demo_config.AppRoleSession
        )
        setup = demo_config.Setup(
            engine=engine,
            sessions=sessions,
            flows=demo_config.FlowApiSettings(repository=repo),
            settings=demo_config.ConfigApiSettings(),
            author=await demo_config.principal_of(sessions, "admin1", Role.PLATFORM_ADMIN),
            problems=[],
        )
        owner = await demo_config.principal_of(sessions, "sbrunner", Role.APPROVER)
        promoter = await demo_config.principal_of(sessions, "admin2", Role.PLATFORM_ADMIN)
        change = demo_config.DemoChange("C14", "C14", "sbrunner", Role.APPROVER, "C14 approved")

        async def approve_and_promote(number: int) -> None:
            await setup.as_user(owner, lambda s: setup._approve(s, owner, RBAC, number, change))
            await _complete_shadow(sessions, number)
            repository = demo_config.open_content(setup.flows)
            gate = await setup.as_user(
                promoter,
                lambda s: config_service.promotion_gate(
                    s, promoter, setup.settings, RBAC, number, repository, datetime.now(UTC)
                ),
            )
            assert gate.allowed, [c.name.value for c in gate.checks if not c.passed]
            body = demo_config.ConfigPromote(
                commit_sha=gate.commit_sha,
                compiled_sha256=gate.compiled_sha256,
                impact_sha256=await setup.as_user(promoter, lambda s: _impact(s, number)),
                reviewed_shadow_evaluation_ids=[
                    i for c in gate.checks for i in c.shadow_evaluation_ids
                ],
                justification="Test: the owner approved, the shadow window passed.",
                restore_previous=demo_config.RestorePrevious.ALLOWED,
                note="test",
            )
            await setup.as_user(
                promoter,
                lambda s: config_service.promote(
                    s, promoter, setup.settings, RBAC, number, body, repository, datetime.now(UTC)
                ),
            )

        await approve_and_promote(2)
        assert _status(demo_url, 2) is ConfigVersionStatus.IN_PROD

        assert await demo_config.run_breach_rules(demo_url, repo, CONFIG) == 0
        commit = demo_config.breach_commit(repo)
        assert commit is not None
        row = await setup.version_of(commit)
        assert row is not None
        assert row.status is ConfigVersionStatus.IN_TEST
        number = row.version
        assert number == 3
        report = await setup.as_user(owner, lambda s: _report(s, number))
        gained = gainers(AccessImpact.model_validate(report))
        assert "auditor1" in gained
        assert "sbrunner" not in gained
        assert await demo_config.run_breach_rules(demo_url, repo, CONFIG) == 0
        assert demo_config.breach_commit(repo) == commit

        await approve_and_promote(number)
        assert _status(demo_url, number) is ConfigVersionStatus.IN_PROD
        assert await demo_config.run_breach_rules(demo_url, repo, CONFIG) == 0

        _live_parents(demo_url)
        assert await demo_config.run_breach_stories(demo_url, repo) == 0
        with _sync(demo_url) as session:
            found = {
                t.parent_id: t
                for t in session.scalars(
                    select(db.Ticket).where(db.Ticket.parent_id.is_not(None))
                ).all()
                if t.type is TicketType.DATA_BREACH
            }
            mailbox, spool = found["SEC-INC-48213"], found["SEC-INC-48226"]
            _the_mailbox_story_ended(session, mailbox)
            _the_spool_story_ran_to_its_end(session, spool)
            events = {
                e.event_type
                for e in session.scalars(
                    select(db.OutboxEvent).where(db.OutboxEvent.aggregate_id == mailbox.id)
                )
            }
            assert {"breach.created", "breach.assessed", "breach.signed_off"} <= events
            assert {"breach.draft_approved", "breach.notice_recorded"} <= events
        assert await demo_config.run_breach_stories(demo_url, repo) == 0
        with _sync(demo_url) as session:
            again = session.scalars(
                select(db.Ticket).where(db.Ticket.type == TicketType.DATA_BREACH)
            ).all()
            assert len(again) == len(breaches.HISTORY) + 2
    finally:
        await engine.dispose()


async def _report(session: AsyncSession, number: int) -> dict[str, object]:
    row = await store.version_row(session, RBAC, number)
    found = await store.latest_impact(session, row)
    assert found is not None
    return dict(found.report)


async def _impact(session: AsyncSession, number: int) -> str:
    row = await store.version_row(session, RBAC, number)
    found = await store.latest_impact(session, row)
    assert found is not None
    return found.report_sha256
