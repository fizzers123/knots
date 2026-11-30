"""The TEST pipeline: the version each flow has in TEST, run on synthetic batches only.

TEST never reads a source. A source flow gets one busy hour (09:00 UTC of a fixed
weekday) of its source's simulated items (``vibesoar_connectors_mock.sources``,
generated from seeds, malformed items included), the portal flow a fixed set of
synthetic staff reports. The CMDB enrichment flow gets a synthetic work item with demo
hosts and a synthetic inventory (:data:`SYNTHETIC_INVENTORY`): TEST never reads the
database, not even the inventory (review H2). What a TEST
run emits is validated and counted like in PROD and then dropped: nothing reaches the
signal store or a work item. Each run is recorded in ``flow_runs`` (``TEST``).

A decision flow (SIMPLE S3) gets its point's registered synthetic inputs and synthetic
lookups (``decisions.synthetic_items``, ``decisions.synthetic_lookups``), never a PROD
subject; its records are validated like in PROD and dropped.
"""

from datetime import UTC, datetime, timedelta
from typing import Final

from pydantic import JsonValue

from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.flows import FlowStage, RunEnvironment
from vibesoar_worker.flows import decisions, store
from vibesoar_worker.flows.enrichment import CMDB_SOURCE
from vibesoar_worker.flows.lookups import StaticInventory, static_lookups
from vibesoar_worker.flows.normaliser import directory_parameters
from vibesoar_worker.flows.records import JsonObject
from vibesoar_worker.flows.runner import FlowRunner, RunOutcome
from vibesoar_worker.flows.store import VersionRef

SYNTHETIC_HOUR: Final = datetime(2026, 10, 27, 9, tzinfo=UTC)
"""A Tuesday morning: the busiest hour of the simulated week."""
MAX_ITEMS: Final = 500
SYNTHETIC_TICKET: Final = "SEC-INC-0000001"
SYNTHETIC_HOSTS: Final = ("device:laptop-zh-0412", "device:srv-pay-01", "device:unknown-host")
SYNTHETIC_INVENTORY: Final = StaticInventory(
    hosts={
        "device:srv-pay-01": {
            "hostId": "device:srv-pay-01",
            "serviceId": "AA-9001",
            "serviceName": "Synthetic payments",
            "environment": "PROD",
            "criticality": "tier0",
        },
        "device:laptop-zh-0412": {
            "hostId": "device:laptop-zh-0412",
            "serviceId": "AA-9002",
            "serviceName": "Synthetic workplace",
            "environment": "PROD",
            "criticality": "tier2",
        },
    },
    services={
        "AA-9001": {"id": "AA-9001", "name": "Synthetic payments", "criticality": "tier0"},
        "AA-9002": {"id": "AA-9002", "name": "Synthetic workplace", "criticality": "tier2"},
    },
)
PORTAL_CATEGORIES: Final = ("phishing", "malware", "lost_device", "suspicious_call", "other")


def _portal_items() -> list[JsonObject]:
    items: list[JsonObject] = []
    for index, category in enumerate(PORTAL_CATEGORIES):
        at = (SYNTHETIC_HOUR + timedelta(minutes=7 * index)).isoformat()
        payload: dict[str, JsonValue] = {
            "reportId": f"00000000-0000-4000-8000-{index:012d}",
            "submittedAt": at,
            "submittedBy": f"u1{index:04d}",
            "category": category,
        }
        items.append(
            {
                "id": f"portal:synthetic-{index}",
                "kind": "portal_report",
                "occurredAt": at,
                "entityIds": [],
                "payload": payload,
            }
        )
    return items


def synthetic_batch(ref: VersionRef) -> list[JsonObject]:
    """The TEST input of a flow; empty if KNOTS has no synthetic data for it."""
    if ref.decision_point is not None:
        return decisions.batch_of(decisions.synthetic_items(ref.decision_point))
    if ref.stage is FlowStage.ENRICH and ref.source_id == CMDB_SOURCE:
        hosts: list[JsonValue] = list(SYNTHETIC_HOSTS)
        return [
            {
                "id": SYNTHETIC_TICKET,
                "kind": "ticket",
                "ticketId": SYNTHETIC_TICKET,
                "deviceIds": hosts,
            }
        ]
    if ref.source_id == "portal":
        return _portal_items()
    if ref.source_id is None:
        return []
    suite = build_sources(now=lambda: SYNTHETIC_HOUR + timedelta(hours=2))
    try:
        source = suite.get(ref.source_id)
    except KeyError:
        return []
    events = source.hour_events(SYNTHETIC_HOUR)[:MAX_ITEMS]
    return [e.model_dump(mode="json", by_alias=True) for e in events]


async def run_test_version(runner: FlowRunner, ref: VersionRef) -> RunOutcome | None:
    batch = synthetic_batch(ref)
    if not batch:
        return None
    if ref.decision_point is not None:
        return await runner.run(
            ref, RunEnvironment.TEST, batch, lookups=decisions.synthetic_lookups(ref.decision_point)
        )
    lookups = static_lookups(SYNTHETIC_INVENTORY) if ref.stage is FlowStage.ENRICH else None
    return await runner.run(
        ref, RunEnvironment.TEST, batch, parameters=directory_parameters(), lookups=lookups
    )


async def run_test_pipeline(
    runner: FlowRunner, *, only: tuple[str, int] | None = None
) -> list[RunOutcome]:
    """One TEST run of every version in TEST (or only of ``only``)."""
    async with runner.sessions() as session, session.begin():
        versions = await store.test_versions(session)
    outcomes: list[RunOutcome] = []
    for ref in versions:
        if only is not None and (ref.flow_id, ref.version) != only:
            continue
        outcome = await run_test_version(runner, ref)
        if outcome is not None:
            outcomes.append(outcome)
    return outcomes
