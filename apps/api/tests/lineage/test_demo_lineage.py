"""The lineage of SEC-INC-48213 on a scratch database with the demo seed (LY-012).

``vs-db seed demo`` writes the bank's history. The live reset then creates SEC-INC-48213
through the worker; here that part is written the way the worker writes it, with the
worker's own code where it decides a lineage field:

- the work item and its ``ticket.created`` event with the Defender alert key (detection);
- the alert's signal, id ``signal_id(source, "alert:<id>")`` (``record_alert_signal``),
  produced by the PROD flow version (``signal_flow_origins``), and its Bronze item through
  ``BronzeWriter`` with the hour sealed (LY-011's intake and seal task);
- a signal of the backfilled history, from before Bronze;
- two decisions requested through ``vibesoar_worker.flows.decisions.request`` (so their
  ``input_refs`` come from the real extraction), one decided by a flow version and one
  fallen back;
- the endpoint context section of a code connector.

The test then reads the lineage as R. Keller (SOC L2) through the API. A second test does
the same on notebooks (NB-024): the Defender alert is the broker's seal with detection's
outcome, and the endpoint section lists the sealed items its requests notebook cited.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.lineage.routes import get_now
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now as tickets_now
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import (
    Classification,
    ContextSectionKind,
    ContextStatus,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint, FlowEnvironment, FlowStage, FlowVersionStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeState, BronzeStep, Lineage
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db import cli
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_layers.bronze import BronzeItem, BronzeWriter
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.seals import seal_hour
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows import decisions

NOW = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
TICKET = "SEC-INC-48213"
SOURCE = "defender-xdr"
ALERT = "da-638650412-credential-stealer"
FLOW = "defender-xdr"
COMMIT = "d" * 40
ALERT_SIGNAL = signal_id(SOURCE, f"alert:{ALERT}")
HISTORY_SIGNAL = signal_id("sentinel", "seed-backfill-48213-proxy")
RKELLER = Principal(
    user_id="rkeller",
    display_name="R. Keller",
    roles=frozenset({Role.ANALYST_L2}),
    group_ids=frozenset({"soc-l2", "malware-analysis"}),
    max_classification=Classification.CONFIDENTIAL,
)
TITLE = "Credential stealer on LAPTOP-ZH-0412"


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_lineage_demo_{secrets.token_hex(4)}"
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
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VIBESOAR_DATABASE_URL", url)
            cli.main(["seed", "demo"])
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


async def _owner_rows(s: AsyncSession) -> None:
    """What the reset's flow sync and detection write before the intake runs."""
    if await s.get(db.Flow, FLOW) is None:
        s.add(
            db.Flow(
                id=FLOW,
                name="Defender XDR",
                stage=FlowStage.NORMALISE,
                source_id=SOURCE,
                repository_path=f"flows/{FLOW}/",
                enabled=True,
            )
        )
        await s.flush()
    if await s.get(db.FlowVersion, (FLOW, 7)) is None:
        s.add(
            db.FlowVersion(
                flow_id=FLOW,
                version=7,
                commit_sha=COMMIT,
                branch="main",
                notebook_sha256="e" * 64,
                test_sha256="f" * 64,
                author_id="pfrei",
                committed_at=NOW - timedelta(days=3),
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=NOW - timedelta(days=3),
                environment=FlowEnvironment.TEST,
                deployed_by="pfrei",
                deployed_at=NOW - timedelta(days=3),
                status=FlowVersionStatus.IN_TEST,
            )
        )
    s.add(
        db.Ticket(
            id=TICKET,
            type=TicketType.INCIDENT,
            title=TITLE,
            state="contained",
            priority=Priority.HIGH,
            classification=Classification.CONFIDENTIAL,
            assignment_group_id="soc-l2",
            assignee_id="rkeller",
            created_by="vibesoar",
            created_at=NOW - timedelta(hours=2),
        )
    )
    await s.flush()
    received = NOW - timedelta(hours=2)
    s.add_all(
        [
            db.Signal(
                id=ALERT_SIGNAL,
                source_id=SOURCE,
                external_id=ALERT,
                kind=SignalKind.ALERT,
                severity=SignalSeverity.HIGH,
                title=TITLE,
                observed_at=received - timedelta(seconds=40),
                received_at=received,
                entity_refs=["device:laptop-zh-0412"],
                ticket_id=TICKET,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            ),
            db.Signal(
                id=HISTORY_SIGNAL,
                source_id="sentinel",
                external_id="seed-backfill-48213-proxy",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.MEDIUM,
                title="Proxy connection to a rare domain",
                observed_at=NOW - timedelta(days=20, seconds=30),
                received_at=NOW - timedelta(days=20),
                entity_refs=["ip:203.0.113.47"],
                ticket_id=TICKET,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            ),
        ]
    )
    await s.flush()
    s.add(db.SignalFlowOrigin(signal_id=ALERT_SIGNAL, flow_id=FLOW, version=7, run_id=uuid.uuid4()))
    await s.flush()


async def _worker_rows(s: AsyncSession) -> None:
    """As the worker: app_rw in system scope."""
    await apply_system_scope(s)
    received = NOW - timedelta(hours=2)
    report = await BronzeWriter().write(
        s,
        [
            BronzeItem(
                id=ALERT_SIGNAL,
                source_id=SOURCE,
                event_kind="alert",
                occurred_at=received - timedelta(seconds=40),
                received_at=received,
                outcome=BronzeOutcome.EMITTED,
                step=BronzeStep.FLOW,
                transport_id=f"alert:{ALERT}",
                payload={"id": ALERT, "title": TITLE, "deviceName": "LAPTOP-ZH-0412"},
                entity_ids=("device:laptop-zh-0412",),
                flow_id=FLOW,
                flow_version=7,
            )
        ],
        now=NOW,
    )
    assert report.stored == 1
    await seal_hour(s, SOURCE, received.replace(minute=0), now=NOW)
    s.add(
        db.OutboxEvent(
            event_type="ticket.created",
            aggregate_type="ticket",
            aggregate_id=TICKET,
            actor_id="vibesoar",
            payload={
                "alertKey": f"{SOURCE}:{ALERT}",
                "alertProvider": SOURCE,
                "alertId": ALERT,
                "connectorId": SOURCE,
                "object": ALERT,
            },
            activity_processed_at=NOW,
            audit_processed_at=NOW,
        )
    )
    triage = await decisions.request(
        s,
        DecisionPoint.PHISHING_TRIAGE,
        f"ticket:{TICKET}",
        {"signals": [f"signal:{ALERT_SIGNAL}"], "device": "device:laptop-zh-0412", "n": 2},
        now=NOW - timedelta(hours=1),
    )
    rule = await decisions.request(
        s,
        DecisionPoint.DETECTION_RULES,
        f"signal:{ALERT_SIGNAL}",
        {"entities": ["device:laptop-zh-0412", "user:jmeier"], "title": TITLE},
        now=NOW - timedelta(hours=1),
    )
    await s.execute(
        update(db.Decision)
        .where(db.Decision.id == triage)
        .values(
            status=DecisionStatus.DECIDED,
            decided_at=NOW - timedelta(minutes=59),
            flow_id="simple-phishing-triage",
            flow_version=4,
            commit_sha=COMMIT,
            record={"subject": f"ticket:{TICKET}"},
            input=None,
        )
    )
    await s.execute(
        update(db.Decision)
        .where(db.Decision.id == rule)
        .values(
            status=DecisionStatus.FALLBACK,
            decided_at=NOW - timedelta(minutes=59),
            fallback_reason=FallbackReason.NO_FLOW,
            record={"detections": []},
            input=None,
        )
    )
    s.add(
        db.ContextSection(
            ticket_id=TICKET,
            kind=ContextSectionKind.ENDPOINT,
            status=ContextStatus.OK,
            source=SOURCE,
            fetched_at=NOW - timedelta(minutes=55),
            data={"isolated": True},
        )
    )
    await s.flush()
    await s.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


@pytest.fixture
async def demo_session(demo_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(demo_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            s = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _owner_rows(s)
                await s.execute(text("SET LOCAL ROLE app_rw"))
                await _worker_rows(s)
                yield s
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
async def demo_client(demo_session: AsyncSession) -> AsyncIterator[httpx.AsyncClient]:
    application: FastAPI = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await demo_session.begin_nested()
        try:
            yield demo_session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        if savepoint.is_active:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: RKELLER
    application.dependency_overrides[get_now] = lambda: NOW
    application.dependency_overrides[tickets_now] = lambda: NOW
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def test_the_lineage_of_sec_inc_48213_after_a_live_reset(
    demo_client: httpx.AsyncClient,
) -> None:
    """The alert's Bronze item comes from a code connector, so it names no connector
    version."""
    response = await demo_client.get(f"/tickets/{TICKET}/lineage")
    assert response.status_code == 200, response.text
    found = Lineage.model_validate(response.json())
    by_id = {s.signal_id: s for s in found.signals}
    assert set(by_id) == {str(ALERT_SIGNAL), str(HISTORY_SIGNAL)}

    alert = by_id[str(ALERT_SIGNAL)]
    assert (alert.source_id, alert.flow_id, alert.flow_version) == (SOURCE, FLOW, 7)
    assert alert.bronze.state is BronzeState.SEALED
    assert alert.bronze.item is not None
    assert (alert.bronze.item.flow_id, alert.bronze.item.flow_version) == (FLOW, 7)
    assert alert.bronze.item.connector_version is None
    assert alert.raw_viewable

    history = by_id[str(HISTORY_SIGNAL)]
    assert history.bronze.state is BronzeState.NOT_RECORDED
    assert history.bronze.item is None
    assert not history.raw_viewable

    assert [a.alert_key for a in found.alerts] == [f"{SOURCE}:{ALERT}"]
    assert found.alerts[0].bronze.state is BronzeState.SEALED

    triage, rule = sorted(found.decisions, key=lambda d: d.point.value != "phishing_triage")
    assert (triage.flow_id, triage.flow_version, triage.fallback_reason) == (
        "simple-phishing-triage",
        4,
        None,
    )
    assert triage.input_refs == [
        f"ticket:{TICKET}",
        "device:laptop-zh-0412",
        f"signal:{ALERT_SIGNAL}",
    ]
    assert rule.flow_version is None
    assert rule.fallback_reason is FallbackReason.NO_FLOW
    assert rule.input_refs == [
        f"signal:{ALERT_SIGNAL}",
        "device:laptop-zh-0412",
        "user:jmeier",
    ]
    assert [(c.kind, c.source, c.connector_version) for c in found.context] == [
        (ContextSectionKind.ENDPOINT, SOURCE, None)
    ]
    assert TITLE not in response.text
    assert "LAPTOP-ZH-0412" not in response.text
    assert "isolated" not in response.text


ENDPOINT_SOURCE = "defender-endpoint"
MACHINE = "machine-laptop-zh-0412"


async def _notebook_rows(s: AsyncSession) -> list[uuid.UUID]:
    """As the worker on notebooks (NB-024; ADR 0021 section 3, ND3, ND8): the broker seals the
    Defender alert (step ``intake``) before detection sees it, detection's tap writes its
    outcome, and the endpoint section is answered by the requests notebook of Defender for
    Endpoint, whose fetches are sealed (step ``request``) and cited. Returns the cited ids."""
    await apply_system_scope(s)
    received = NOW - timedelta(hours=2)
    sink = BronzeSealWriter(async_sessionmaker(), item_id=signal_id, clock=lambda: received)
    [alert], _ = await sink.write(
        s,
        SealContext(SOURCE, "alerts", BronzeStep.INTAKE, connector_version=2),
        [
            SealCandidate(
                event_kind="alert",
                occurred_at=received - timedelta(seconds=40),
                size=80,
                transport_id=ALERT,
                entity_ids=("device:laptop-zh-0412",),
                payload={"id": ALERT, "title": TITLE, "deviceName": "LAPTOP-ZH-0412"},
            )
        ],
    )
    await record_outcomes(
        s,
        [
            ItemOutcome(
                alert.received_at,
                alert.item_id,
                BronzeOutcome.EMITTED,
                BronzeStep.BUILTIN_DETECTION,
            )
        ],
    )
    answered = received + timedelta(minutes=5)
    requests = BronzeSealWriter(async_sessionmaker(), item_id=signal_id, clock=lambda: answered)
    cited, _ = await requests.write(
        s,
        SealContext(ENDPOINT_SOURCE, "machines", BronzeStep.REQUEST, connector_version=4),
        [
            SealCandidate(
                event_kind="record",
                occurred_at=None,
                size=60,
                payload={"id": MACHINE, "computerDnsName": "laptop-zh-0412.privatbank.example"},
            ),
            SealCandidate(
                event_kind="record",
                occurred_at=None,
                size=40,
                payload={"id": MACHINE, "isolation": "Full"},
            ),
        ],
    )
    for source in (SOURCE, ENDPOINT_SOURCE):
        await seal_hour(s, source, received.replace(minute=0), now=NOW)
    s.add(
        db.OutboxEvent(
            event_type="ticket.created",
            aggregate_type="ticket",
            aggregate_id=TICKET,
            actor_id="vibesoar",
            payload={
                "alertKey": f"{SOURCE}:{ALERT}",
                "alertProvider": SOURCE,
                "alertId": ALERT,
                "connectorId": SOURCE,
                "object": ALERT,
            },
            activity_processed_at=NOW,
            audit_processed_at=NOW,
        )
    )
    ids = [r.item_id for r in cited]
    s.add(
        db.ContextSection(
            ticket_id=TICKET,
            kind=ContextSectionKind.ENDPOINT,
            status=ContextStatus.OK,
            source=ENDPOINT_SOURCE,
            fetched_at=answered,
            connector_version=4,
            data={"isolated": True, "machine": MACHINE},
            bronze_refs=ids,
        )
    )
    await s.flush()
    await s.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    return ids


async def test_the_lineage_of_sec_inc_48213_on_notebooks_lists_its_sealed_items(
    demo_url: str,
) -> None:
    engine = create_async_engine(sqlalchemy_url(demo_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            s = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _owner_rows(s)
                await s.execute(text("SET LOCAL ROLE app_rw"))
                cited = await _notebook_rows(s)
                application: FastAPI = create_app()

                async def per_request() -> AsyncIterator[AsyncSession]:
                    yield s

                application.dependency_overrides[get_session] = per_request
                application.dependency_overrides[get_principal] = lambda: RKELLER
                application.dependency_overrides[get_now] = lambda: NOW
                application.dependency_overrides[tickets_now] = lambda: NOW
                transport = httpx.ASGITransport(app=application)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://test/api/v1"
                ) as http:
                    response = await http.get(f"/tickets/{TICKET}/lineage")
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()

    assert response.status_code == 200, response.text
    found = Lineage.model_validate(response.json())
    [alert] = found.alerts
    assert alert.bronze.state is BronzeState.SEALED
    assert alert.bronze.item is not None
    assert (alert.bronze.item.step, alert.bronze.item.outcome) == (
        BronzeStep.BUILTIN_DETECTION,
        BronzeOutcome.EMITTED,
    )
    assert alert.bronze.item.id == str(signal_id(SOURCE, ALERT)), "the broker's seal"
    by_id = {sig.signal_id: sig for sig in found.signals}
    assert by_id[str(ALERT_SIGNAL)].bronze.state is BronzeState.SEALED
    [endpoint] = found.context
    assert (endpoint.kind, endpoint.source, endpoint.connector_version) == (
        ContextSectionKind.ENDPOINT,
        ENDPOINT_SOURCE,
        4,
    )
    assert [(r.id, r.state) for r in endpoint.bronze_refs] == [
        (str(i), BronzeState.SEALED) for i in cited
    ]
    for value in (TITLE, "LAPTOP-ZH-0412", "laptop-zh-0412.privatbank.example", MACHINE, "Full"):
        assert value not in response.text
