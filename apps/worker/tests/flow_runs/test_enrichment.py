"""The CMDB enrichment flow decides which hosts link a work item to services; the
inventory, never the flow, says which service a host belongs to."""

import pytest
from knots.protocol import Lookup
from pydantic import JsonValue
from sqlalchemy import select, text

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, RunEnvironment
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_db import models as db
from vibesoar_worker.enrichment.pipeline import EnrichmentService
from vibesoar_worker.enrichment.subjects import Subjects
from vibesoar_worker.flows.enrichment import CMDB_SOURCE, FlowServiceLinker
from vibesoar_worker.flows.lookups import database_lookups, scope_for
from vibesoar_worker.flows.runner import FlowRunner

from .conftest import Repo, Sessions, notebook, register

TICKET = "SEC-INC-0001"
HOSTS = ("device:srv-pay-01", "device:srv-pay-t01", "device:laptop-zh-0412")


@pytest.fixture
async def inventory(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        session.add(
            db.Service(
                id="AA-1001",
                name="Payments Hub",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="admin1",
                business_unit="Payments",
            )
        )
        await session.flush()
        session.add_all(
            [
                db.ServiceInstance(
                    id="AT-1001", service_id="AA-1001", environment=Environment.PROD, name="PH PROD"
                ),
                db.ServiceInstance(
                    id="AT-1002", service_id="AA-1001", environment=Environment.TEST, name="PH TEST"
                ),
            ]
        )
        await session.flush()
        session.add_all(
            [
                db.Entity(
                    id=HOSTS[0],
                    kind=EntityKind.DEVICE,
                    display_name="SRV-PAY-01",
                    attributes={"serviceInstanceId": "AT-1001"},
                ),
                db.Entity(
                    id=HOSTS[1],
                    kind=EntityKind.DEVICE,
                    display_name="SRV-PAY-T01",
                    attributes={"serviceInstanceId": "AT-1002"},
                ),
                db.Entity(id=HOSTS[2], kind=EntityKind.DEVICE, display_name="LAPTOP-ZH-0412"),
            ]
        )


async def linked(owner: Sessions) -> list[str]:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        return list(await session.scalars(select(db.TicketService.service_id)))


def service(sessions: Sessions, runner: FlowRunner) -> EnrichmentService:
    return EnrichmentService(
        sessions, ConnectorRegistry(), service_linker=FlowServiceLinker(runner)
    )


async def test_the_promoted_cmdb_flow_links_the_hosts_it_emits(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner, inventory: None
) -> None:
    repo.copy_flow("cmdb-service-context")
    commit = repo.commit("CMDB flow")
    await register(
        owner, repo, "cmdb-service-context", commit, stage=FlowStage.ENRICH, source_id=CMDB_SOURCE
    )
    added = await service(sessions, runner)._link_services(TICKET, Subjects(HOSTS))
    assert added == ["AA-1001"]
    assert await linked(owner) == ["AA-1001"]
    async with owner() as session:
        [run] = list(
            await session.scalars(select(db.FlowRun).where(db.FlowRun.environment == "PROD"))
        )
    assert (run.environment, run.status, run.input_count, run.output_count) == (
        RunEnvironment.PROD,
        FlowRunStatus.SUCCEEDED,
        1,
        2,
    )


async def test_a_flow_that_emits_nothing_links_nothing(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner, inventory: None
) -> None:
    repo.write(
        "cmdb-service-context",
        "flow.ipynb",
        notebook("import knots\nknots.batch()\n", stage="enrich", source_id=CMDB_SOURCE),
    )
    repo.write("cmdb-service-context", "test_flow.py", b"def test_x() -> None:\n    pass\n")
    commit = repo.commit("A CMDB flow that selects no host")
    await register(
        owner, repo, "cmdb-service-context", commit, stage=FlowStage.ENRICH, source_id=CMDB_SOURCE
    )
    assert await service(sessions, runner)._link_services(TICKET, Subjects(HOSTS)) == []
    assert await linked(owner) == []


async def test_without_the_flow_the_builtin_linking_runs(
    owner: Sessions, sessions: Sessions, runner: FlowRunner, inventory: None
) -> None:
    assert await service(sessions, runner)._link_services(TICKET, Subjects(HOSTS)) == ["AA-1001"]
    async with owner() as session:
        prod = select(db.FlowRun).where(db.FlowRun.environment == "PROD")
        assert list(await session.scalars(prod)) == []


async def test_lookups_are_scoped_to_the_batch_one_hop_and_the_classification(
    owner: Sessions, sessions: Sessions, inventory: None
) -> None:
    """Review H2: a flow reads only what its batch names (and one hop further), never
    above its classification cap.

    A service is not seen until a host names it; a host outside the batch is not returned;
    a user becomes a hop only after an edge of a batch entity named it, and an edge to a
    ``cid`` end is left out; two hops are never reached; and below the cap a confidential
    service's host is not returned."""
    async with owner() as session, session.begin():
        session.add_all(
            [
                db.Entity(id="user:xavier", kind=EntityKind.USER, display_name="xavier"),
                db.Entity(id="group:finance", kind=EntityKind.GROUP, display_name="Finance"),
                db.Entity(
                    id="user:client-advisor",
                    kind=EntityKind.USER,
                    display_name="advisor",
                    attributes={"classification": "cid"},
                ),
            ]
        )
        await session.flush()
        session.add_all(
            [
                db.Edge(from_id="user:xavier", to_id=HOSTS[2], kind=EdgeKind.OWNS),
                db.Edge(from_id="user:client-advisor", to_id=HOSTS[2], kind=EdgeKind.OWNS),
                db.Edge(from_id="user:xavier", to_id="group:finance", kind=EdgeKind.MEMBER_OF),
            ]
        )
    batch: list[dict[str, JsonValue]] = [{"id": "t", "deviceIds": [HOSTS[0], HOSTS[2]]}]
    lookup = database_lookups(sessions)(scope_for(batch, Classification.CONFIDENTIAL))
    assert await lookup(Lookup.SERVICE, {"serviceId": "AA-1001"}) is None
    hosts = await lookup(Lookup.HOSTS, {"deviceIds": [*HOSTS, "not an id", 7]})
    assert hosts == [
        {
            "hostId": HOSTS[0],
            "serviceId": "AA-1001",
            "serviceName": "Payments Hub",
            "environment": "PROD",
            "criticality": "tier0",
        }
    ]
    assert await lookup(Lookup.SERVICE, {"serviceId": "AA-1001"}) == {
        "id": "AA-1001",
        "name": "Payments Hub",
        "criticality": "tier0",
    }
    assert await lookup(Lookup.ENTITY, {"entityId": HOSTS[1]}) is None
    assert await lookup(Lookup.ENTITY, {"entityId": "user:xavier"}) is None
    edges = await lookup(Lookup.NEIGHBOURS, {"entityId": HOSTS[2]})
    assert edges == [{"from": "user:xavier", "to": HOSTS[2], "kind": "owns"}]
    assert await lookup(Lookup.ENTITY, {"entityId": "user:xavier"}) == {
        "id": "user:xavier",
        "kind": "user",
        "displayName": "xavier",
    }
    assert await lookup(Lookup.NEIGHBOURS, {"entityId": "user:xavier"}) == []
    assert await lookup(Lookup.ENTITY, {"entityId": "user:client-advisor"}) is None
    internal = database_lookups(sessions)(scope_for(batch, Classification.INTERNAL))
    assert await internal(Lookup.HOSTS, {"deviceIds": [HOSTS[0]]}) == []
    assert await internal(Lookup.NEIGHBOURS, {"entityId": 5}) == []


async def test_repeated_failures_open_the_circuit_and_the_builtin_linking_runs(
    owner: Sessions, sessions: Sessions, repo: Repo, runner: FlowRunner, inventory: None
) -> None:
    """Review M2: after three failed runs the built-in linking takes over for a while;
    opening is audited and every such call shows as a failed run. While the circuit is open
    the pipeline links by itself."""
    repo.write(
        "cmdb-service-context",
        "flow.ipynb",
        notebook("raise RuntimeError('down')\n", stage="enrich", source_id=CMDB_SOURCE),
    )
    repo.write("cmdb-service-context", "test_flow.py", b"def test_x() -> None:\n    pass\n")
    commit = repo.commit("A failing CMDB flow")
    await register(
        owner, repo, "cmdb-service-context", commit, stage=FlowStage.ENRICH, source_id=CMDB_SOURCE
    )
    linker = FlowServiceLinker(runner)
    for _ in range(3):
        assert await linker(TICKET, list(HOSTS)) == []
    assert await linker(TICKET, list(HOSTS)) is None
    pipeline = EnrichmentService(sessions, ConnectorRegistry(), service_linker=linker)
    assert await pipeline._link_services(TICKET, Subjects(HOSTS)) == ["AA-1001"]
    async with owner() as session:
        events = list(await session.scalars(select(db.OutboxEvent.event_type)))
        summaries = list(
            await session.scalars(
                select(db.FlowRun.error_summary)
                .where(db.FlowRun.environment == "PROD")
                .order_by(db.FlowRun.started_at)
            )
        )
    assert "flow.circuit_opened" in events
    assert summaries.count("CircuitOpen: built-in linking") == 2
    assert summaries.count("RuntimeError in cell 1, line 1") == 3
