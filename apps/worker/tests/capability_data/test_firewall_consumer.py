"""NB-042: the equivalence consumer ``firewall-inventory`` on the demo world. Registered by
its function (never at import); legacy is the firewall gateway over the FortiGate mock,
gold the same inventory from the Gold records ``gold.ipynb`` makes of that read (Bronze,
Silver, Gold as KNOTS runs them, kept in memory as a TEST candidate's are). A passing run
is possible: every output compared, none differs. Synthetic data only."""

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import sha256
from knots.testing import Flow, sealed_item
from pydantic import JsonValue
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import EquivalenceRunStatus, NotebookKind, NotebookMeta
from vibesoar_db import models as db
from vibesoar_layers.datasets import PreparedRecord, RecordWriter
from vibesoar_worker.capability_data import firewall
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.capability_data.equivalence import (
    CandidateGold,
    EquivalenceContext,
    EquivalenceJob,
    compare,
    consumers_of,
    evaluate,
    unregister,
)
from vibesoar_worker.capability_data.store import version_sha256, write_mark
from vibesoar_worker.capability_data.tasks import register_consumers

from .conftest import Sessions

ROOT: Final = Path(__file__).resolve().parents[4]
FOLDER: Final = ROOT / "capabilities" / "firewall_policy"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


@pytest.fixture
def fortigate() -> FortiGateMock:
    return FortiGateMock(now=lambda: NOW)


@pytest.fixture
async def registry(fortigate: FortiGateMock) -> AsyncIterator[ConnectorRegistry]:
    found = ConnectorRegistry(now=lambda: NOW)
    await found.register(fortigate)

    async def factory() -> ConnectorRegistry:
        return found

    firewall.configure(factory)
    yield found
    firewall.configure(None)
    unregister(firewall.CONSUMER)


async def candidate(registry: ConnectorRegistry) -> "PreparedGold":
    """The Gold records of one inventory read, prepared by the Gold writer."""
    items = await registry.runner("fortigate").fetch_inventory()
    sealed = []
    for item in items:
        record: dict[str, JsonValue] = item.model_dump(mode="json", by_alias=True)
        sealed.append(
            sealed_item(record, request="cmdb_firewall_policy", record=record, source="fortigate")
        )
    silver = Flow.load(FOLDER / "silver/silver-fortigate.ipynb").run(
        inputs={"bronze.fortigate": sealed},
        parameters={"observed_at": NOW.isoformat(), "read": "inventory"},
    )
    gold = Flow.load(FOLDER / "gold/gold.ipynb").run(
        inputs={
            "silver.inventory@fortigate": silver.records("silver.inventory"),
            "silver.inventory_reads@fortigate": silver.records("silver.inventory_reads"),
            "silver.nac_observations@fortinac": [],
        }
    )
    meta = NotebookMeta.model_validate(
        json.loads((FOLDER / "gold/gold.ipynb").read_text(encoding="utf-8"))["metadata"]["knots"]
    )
    writer = RecordWriter.for_notebook("firewall_policy/gold", 1, meta)
    view = PreparedGold()
    for written in gold.written:
        prepared = writer.prepare(written.dataset, written.record, observed_at=NOW)
        records: list[ContractModel] = view.by_dataset.setdefault(prepared.target.name, [])
        records.append(prepared.valid.record)
        view.prepared.append(prepared)
    return view


class PreparedGold(CandidateGold):
    """A candidate's view that also keeps the prepared records (to store them)."""

    def __init__(self) -> None:
        super().__init__()
        self.prepared: list[PreparedRecord] = []


def context(view: CandidateGold) -> EquivalenceContext:
    return EquivalenceContext(
        capability=Capability.FIREWALL_POLICY,
        sessions=async_sessionmaker(class_=AsyncSession),
        gold=view,
        now=NOW,
    )


def test_registration_is_a_function_not_an_import() -> None:
    unregister(firewall.CONSUMER)
    assert firewall.CONSUMER not in {c.name for c in consumers_of(Capability.FIREWALL_POLICY)}
    consumer = firewall.register_firewall_inventory()
    assert consumer.name == firewall.CONSUMER
    assert consumers_of(Capability.FIREWALL_POLICY) == [consumer]
    unregister(firewall.CONSUMER)


async def test_a_passing_run_is_possible_on_the_demo_world(registry: ConnectorRegistry) -> None:
    consumer = firewall.register_firewall_inventory()
    run = context(await candidate(registry))
    result = compare(consumer.name, await consumer.legacy(run), await consumer.gold(run))
    assert (result.compared, result.differing, result.fields) == (9, 0, ())


async def test_a_gold_view_that_lost_a_rule_differs(registry: ConnectorRegistry) -> None:
    consumer = firewall.register_firewall_inventory()
    view = await candidate(registry)
    view.by_dataset["firewall_rules"] = view.by_dataset["firewall_rules"][1:]
    run = context(view)
    result = compare(consumer.name, await consumer.legacy(run), await consumer.gold(run))
    assert result.differing > 0
    assert "(missing)" in result.fields


async def test_without_a_read_in_gold_the_run_differs(registry: ConnectorRegistry) -> None:
    consumer = firewall.register_firewall_inventory()
    run = context(CandidateGold())
    result = compare(consumer.name, await consumer.legacy(run), await consumer.gold(run))
    assert result.differing == 8


FLOW_ID: Final = "firewall_policy-gold"
JUSTIFICATION: Final = "NB-042 evidence for switching Firewall policy to Gold"


async def add_prod_gold(owner: Sessions) -> None:
    """``firewall_policy/gold`` version 1 as the life cycle leaves it in PROD; once per
    database."""
    now = datetime(2026, 11, 8, 9, tzinfo=UTC)
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(db.User(id=login, display_name=login, roles=["platform_admin"]))
        if await session.get(db.Flow, FLOW_ID) is None:
            session.add(
                db.Flow(
                    id=FLOW_ID,
                    name="Firewall policy Gold",
                    stage=FlowStage.CORRELATE,
                    repository_path="capabilities/firewall_policy/gold/gold.ipynb",
                    enabled=False,
                    capability_id=Capability.FIREWALL_POLICY,
                    notebook_kind=NotebookKind.GOLD,
                    notebook_stem="gold",
                )
            )
            await session.flush()
        if await session.get(db.FlowVersion, (FLOW_ID, 1)) is not None:
            return
        session.add(
            db.FlowVersion(
                flow_id=FLOW_ID,
                version=1,
                commit_sha=f"{1:040x}",
                branch="main",
                notebook_sha256=sha256((FOLDER / "gold/gold.ipynb").read_bytes()),
                test_sha256="0" * 64,
                author_id="admin3",
                committed_at=now,
                test_passed=True,
                tests_run=11,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=now,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=now,
                status=FlowVersionStatus.IN_TEST,
            )
        )
        await session.flush()
        session.add(
            db.FlowRun(
                flow_id=FLOW_ID,
                version=1,
                environment=RunEnvironment.TEST,
                started_at=now,
                ended_at=now,
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await session.flush()
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW_ID, db.FlowVersion.version == 1)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=now,
            )
        )


async def test_a_real_equivalence_run_finds_the_consumer_and_passes(
    registry: ConnectorRegistry, sessions: Sessions, owner: Sessions
) -> None:
    """The task's hook registers ``firewall-inventory``; a run of the PROD Gold version over
    the stored Gold of the demo world's read passes. The mark is written as the Gold
    runtime's commit writes it: it names the version whose Gold is stored."""
    await add_prod_gold(owner)
    view = await candidate(registry)
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.GoldRecord).where(db.GoldRecord.capability == Capability.FIREWALL_POLICY)
        )
    async with sessions() as session, session.begin():
        await view.prepared[0].origin.write(session, view.prepared, latest_wins=True)
        digest = await version_sha256(session, Capability.FIREWALL_POLICY, 1)
        assert digest is not None
        await write_mark(session, Capability.FIREWALL_POLICY, 1, digest, caught_up=True)
    unregister(firewall.CONSUMER)
    before = {c.name for cap in Capability for c in consumers_of(cap)}
    register_consumers()
    try:
        job = EquivalenceJob.model_validate(
            {
                "runId": str(uuid.uuid4()),
                "capability": "firewall_policy",
                "goldVersion": 1,
                "requestedBy": "admin1",
                "startedAt": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
                "justification": JUSTIFICATION,
            }
        )

        async def no_loader(_id: str, _v: int, _c: str, _d: str) -> GoldNotebook | None:
            return None

        result = await evaluate(job, sessions, no_loader)
        assert result.consumers == (firewall.CONSUMER,)
        assert (result.status, result.compared, result.differing) == (
            EquivalenceRunStatus.PASSED,
            9,
            0,
        )
    finally:
        for name in {c.name for cap in Capability for c in consumers_of(cap)} - before:
            unregister(name)
        async with owner() as session, session.begin():
            await session.execute(
                delete(db.GoldRecord).where(db.GoldRecord.capability == Capability.FIREWALL_POLICY)
            )
