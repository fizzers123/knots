"""The demo world of the NB-032 proofs: today's reads against the Silver notebooks.

The method of NB-031 (``apps/worker/tests/silver_detection/support.py``), for the identity
and firewall policy sources. For one source:

1. **Today:** the mock world in process (``apps/mockworld`` over ASGI) with a fixed clock
   and ``SEC-INC-48213`` replayed into its products; today's connector (the shipped
   baseline definition through ``connect_suite``, what KNOTS runs) reads ``fetch_events``
   and ``fetch_inventory``. A transport keeps every answer's body, and may add synthetic
   malformed items to a read's page first (:class:`Extra`), so both sides see the same
   bytes. The connector is registered in a ``ConnectorRegistry``, so a test can run a
   consumer itself (the firewall gateway, the access section) on the same world
   (:func:`consume`).
2. **Bronze:** the same bodies answer the source's intake notebook
   (``capabilities/<capability>/bronze-<source>.ipynb``) in :class:`knots.testing.
   BronzeReplay`, which seals every item with the declared record mapping, as the broker
   does (ND2, ND3).
3. **Silver:** the sealed items are the ``bronze.<source>`` input of
   ``silver-<source>.ipynb`` (:class:`knots.testing.Flow`), whose records are validated
   strictly against the contract on every emit.

The tests then compare the Silver records with the projection of today's output and of
what each consumer's parser accepts and rejects. Everything is fictional: the mock
world's documentation addresses and ``.example`` domains, and synthetic items.
"""

import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
from knots.testing import BronzeReplay, Flow, FlowResult
from pydantic import JsonValue

from vibesoar_connector_sdk import (
    ConnectorEvent,
    ConnectorRegistry,
    DevFileSecretsProvider,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connectors_mock import ScenarioEngine, build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_contracts.silver import InventoryObservation, SilverEvent
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.detection.simple import context_of

Json = dict[str, JsonValue]
ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""The world's fixed clock; also the inventory reads' ``observed_at``."""
SINCE: Final = NOW - timedelta(days=3)
HOMES: Final[dict[str, str]] = {
    "active-directory": "identity",
    "entra-id": "identity",
    "citrix": "identity",
    "fortigate": "firewall_policy",
    "fortinac": "firewall_policy",
}


def _clock() -> datetime:
    return NOW


@dataclass(frozen=True)
class Extra:
    """Synthetic items added to the first page of a ``GET`` read whose path ends with
    ``path`` (never to a query's answer): ``before`` in front of the product's items,
    ``after`` behind them."""

    path: str
    list_field: str
    before: tuple[Json, ...] = ()
    after: tuple[Json, ...] = ()


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    """Keeps each answer's body (after the extras) under the current read."""

    inner: httpx.AsyncBaseTransport
    extras: Sequence[Extra] = ()
    read: str = ""
    bodies: dict[str, list[JsonValue]] = field(default_factory=dict)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        raw = await response.aread()
        body: JsonValue = json.loads(raw) if raw else None
        for extra in self.extras:
            read = request.method == "GET" and request.url.path.endswith(extra.path)
            if read and isinstance(body, dict):
                found = body.get(extra.list_field)
                if isinstance(found, list) and "skip" not in request.url.params:
                    body[extra.list_field] = [*extra.before, *found, *extra.after]
                    raw = json.dumps(body).encode()
        self.bodies.setdefault(self.read, []).append(body)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return httpx.Response(response.status_code, headers=headers, content=raw)


async def world(tmp_path: Path) -> tuple[httpx.ASGITransport, DevFileSecretsProvider]:
    """A fresh PROD world with the fixed clock and SEC-INC-48213 replayed."""
    secrets_file, admin_file = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=_clock)
    await ScenarioEngine(suite, now=_clock).replay(SEC_INC_48213)
    sources = build_sources(now=_clock, generate=False, scheduled_outages=False)
    provider = DevFileSecretsProvider(secrets_file)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "demo", "off")),
        load_planters=False,
    )
    return httpx.ASGITransport(app=app), provider


@dataclass
class Today:
    """What today's connector read, the bodies it got, and its registry for consumers."""

    events: list[ConnectorEvent]
    inventory: list[InventoryItem]
    bodies: dict[str, list[JsonValue]]
    registry: ConnectorRegistry
    recorder: Recorder
    queries: dict[str, QueryResult] = field(default_factory=dict)


async def read_today(
    source: str,
    tmp_path: Path,
    extras: Sequence[Extra] = (),
    queries: Mapping[str, tuple[str, Json]] | None = None,
) -> Today:
    """``fetch_events(SINCE)`` and ``fetch_inventory()`` of today's ``source`` connector,
    and ``queries`` (label -> query kind and params) on the same world after them."""
    inner, provider = await world(tmp_path)
    recorder = Recorder(inner, extras)
    transport = world_transport(WORLD_URL, provider, transport=recorder)
    [connector] = [c for c in connect_suite(transport).all() if c.connector_id == source]
    recorder.read = "register"
    registry = ConnectorRegistry()
    await registry.register(connector)
    recorder.read = "events"
    events = await connector.fetch_events(SINCE)
    recorder.read = "inventory"
    inventory = await connector.fetch_inventory()
    found: dict[str, QueryResult] = {}
    for label, (kind, params) in (queries or {}).items():
        recorder.read = f"query:{label}"
        found[label] = await connector.query(kind, params)
    recorder.read = "after"
    return Today(events, inventory, recorder.bodies, registry, recorder, found)


async def consume[T](today: Today, read: Callable[[ConnectorRegistry], Awaitable[T]]) -> T:
    """A consumer of today's code run on the same world through the registry's runner. Its
    answers are kept apart from the bodies the Silver run replays."""
    today.recorder.read = "consumer"
    try:
        return await read(today.registry)
    finally:
        today.recorder.read = "after"


def notebook(source: str, stem: str) -> Path:
    return CAPABILITIES / HOMES[source] / file_of(stem)


@dataclass
class Silver:
    """The Silver notebook's run on the sealed items of today's reads."""

    items: list[Json]
    result: FlowResult
    by_event: dict[str, str]
    """Today's event id -> its sealed item's id."""
    by_entity: dict[str, list[str]]
    """Today's inventory entity id -> its sealed items' ids, in order."""

    def records(self, dataset: str) -> list[Json]:
        return [dict(r) for r in self.result.records(f"silver.{dataset}")]

    def items_of(self, dataset: str) -> list[str | None]:
        return [w.item for w in self.result.written if w.dataset == f"silver.{dataset}"]

    def rejected_items(self, reasons: Sequence[str] = ("schema",)) -> set[str]:
        return {item for item, reason in self.result.rejected.items() if reason in reasons}

    def of_entities(self, entity_ids: Sequence[str]) -> set[str]:
        return {i for e in entity_ids for i in self.by_entity[e]}


def run_silver(source: str, today: Today) -> Silver:
    """Seal today's bodies through the Bronze intake notebook, then run Silver on them."""
    replay = BronzeReplay.load(notebook(source, f"bronze-{source}"))
    meta = replay.meta
    assert meta is not None
    names = {read: _request(meta.requests, read) for read in ("events", "inventory")}
    for read, name in names.items():
        for body in today.bodies.get(read, []):
            replay.answer(name, body)
    sealed = [
        *replay.tick(operation="events", since=SINCE.isoformat()).items,
        *replay.tick(operation="inventory").items,
    ]
    by_event: dict[str, str] = {}
    by_entity: dict[str, list[str]] = {}
    for item in sealed:
        record = item.record
        assert record is not None
        if item.request == names["events"]:
            by_event[str(record["id"])] = item.id
        else:
            by_entity.setdefault(str(record["entityId"]), []).append(item.id)
    flow = Flow.load(notebook(source, f"silver-{source}"))
    result = flow.run(
        inputs={f"bronze.{source}": sealed}, parameters={"observed_at": NOW.isoformat()}
    )
    return Silver([i.thaw() for i in sealed], result, by_event, by_entity)


def _request(requests: Mapping[str, Json], read: str) -> str:
    """The intake's declared request of ``read``: the one whose record maps an event
    (``id``) or an inventory item (``entityId``)."""
    key = "id" if read == "events" else "entityId"
    for name, declared in requests.items():
        record = declared.get("record")
        if isinstance(record, dict) and key in record:
            return name
    raise AssertionError(read)


def expected_events(source: str, today: Today) -> list[SilverEvent]:
    """Today's events as the Simple Detection rules see them."""
    return [SilverEvent.model_validate(context_of(source, e)) for e in today.events]


POSITIONED: Final = frozenset({"active-directory", "fortigate"})
"""Sources whose Silver notebook keeps each inventory item's place in its read
(``InventoryObservation.position``: the directory's order, NB-041; the firewall gateway's
order, NB-042)."""


def expected_inventory(source: str, today: Today) -> list[InventoryObservation]:
    return [
        InventoryObservation(
            source_id=source,
            entity_id=i.entity_id,
            kind=i.kind,
            display_name=i.display_name,
            attributes=i.attributes,
            observed_at=NOW,
            position=n if source in POSITIONED else None,
        )
        for n, i in enumerate(today.inventory)
    ]


def assert_sealed_is_today(silver: Silver, today: Today) -> None:
    """The Silver input is today's input: the sealed records are today's events and
    inventory items, in order, and nothing else."""
    events = [i["record"] for i in silver.items if i["id"] in set(silver.by_event.values())]
    assert [ConnectorEvent.model_validate(r) for r in events] == today.events
    inventory = [i["record"] for i in silver.items if i["id"] not in set(silver.by_event.values())]
    assert [InventoryItem.model_validate(r) for r in inventory] == today.inventory


def assert_generic(source: str, silver: Silver, today: Today) -> None:
    """``silver.events`` and ``silver.inventory`` are today's reads, item for item, each
    written from its own sealed item."""
    assert_sealed_is_today(silver, today)
    events = [SilverEvent.model_validate(r) for r in silver.records("events")]
    assert events == expected_events(source, today)
    assert silver.items_of("events") == [silver.by_event[e.id] for e in today.events]
    inventory = [InventoryObservation.model_validate(r) for r in silver.records("inventory")]
    assert inventory == expected_inventory(source, today)
    events_ids = set(silver.by_event.values())
    sealed = [str(i["id"]) for i in silver.items if i["id"] not in events_ids]
    assert silver.items_of("inventory") == sealed


def assert_storable(source: str, silver: Silver) -> None:
    """Every record passes the Silver store's own checks (NB-013's writer: strict
    validation, keys, classification, the source), nothing is refused."""
    meta = NotebookMeta.model_validate(
        json.loads(notebook(source, f"silver-{source}").read_text())["metadata"]["knots"]
    )
    writer = RecordWriter.for_notebook(f"{HOMES[source]}/silver-{source}", 1, meta)
    _, refused = writer.prepare_all(
        RecordWrite(w.dataset, w.record, observed_at=NOW) for w in silver.result.written
    )
    assert refused == []
