"""AN-038: a PROD Silver run names its source's instance from the configuration in force,
never from the notebook. ``silver-taxii-cti``'s rows carry the ``taxii-cti`` instance's
``instanceId`` and read collection; demo version 2 gives exactly the notebook's defaults,
so its rows are as before; without an instance the run fails closed for that source only,
and every other source runs as before. Real sandbox; synthetic data only."""

import json
import uuid
from datetime import UTC, datetime
from typing import Final

import pytest
from pydantic import JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import compile_connectors
from vibesoar_worker.cti_indicators import silver_parameters
from vibesoar_worker.silver_records import parameters
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook, StaticRecords
from vibesoar_worker.silver_records.runner import RecordRun, run_records
from vibesoar_worker.silver_records.runtime import COMMITTED, FAILED

from .conftest import (
    ROOT,
    SOURCE,
    Sessions,
    cmdb_notebook,
    fast_sandbox,
    needs_sandbox,
    seal_inventory,
    service,
    silver_rows,
)
from .test_runtime import runtime

pytestmark = needs_sandbox

SILVER: Final = ROOT / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
FEED: Final = ROOT / "capabilities" / "detection" / "fixtures" / "taxii-cti" / "feed.json"
READ_AT: Final = datetime(2026, 10, 28, 9, 15, tzinfo=UTC)
OPENCTI_COLLECTION: Final = "11111111-2222-4333-8444-555555555555"
KNOTS_TEST: Final = (
    (
        "endpoint: { deployment: mock-world }\n    tenant: prod\n"
        "    secrets: { api-token: taxii-cti/",
        "endpoint: { url: https://opencti.example:8443/taxii2/root }\n    tenant: prod\n"
        "    secrets: { api-token: taxii-cti/",
    ),
    ("instanceId: cti-mock # names", "instanceId: cti-opencti # names"),
    (
        "readCollections: ebc76be2-9180-5b2d-810d-269de39a3b17",
        f"readCollections: {OPENCTI_COLLECTION}",
    ),
    (
        "advisoryCollections: ebc76be2-9180-5b2d-810d-269de39a3b17",
        f"advisoryCollections: {OPENCTI_COLLECTION}",
    ),
)
"""Demo version 2 with ``taxii-cti`` at an OpenCTI (``.example`` host, synthetic)."""


def demo_v2(*replacements: tuple[str, str]) -> CompiledConnectors:
    """Demo version 2 of ``connectors``, each ``old`` text of its instances replaced."""
    found: dict[str, bytes] = {}
    for path in sorted((ROOT / "config" / "connectors" / "demo-v2").glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        if path.stem == "instances":
            for old, new in replacements:
                assert text.count(old) == 1, old
                text = text.replace(old, new)
        found[path.stem] = text.encode("utf-8")
    return compile_connectors(found)


def taxii_notebook() -> RecordNotebook:
    return RecordNotebook.load(
        "detection/silver-taxii-cti", "detection-silver-taxii-cti", 1, SILVER.read_bytes()
    )


def taxii_batch() -> SilverBatch:
    """The feed fixture's objects as the items of one read (not sealed: never committed)."""
    objects = json.loads(FEED.read_text(encoding="utf-8"))["objects"]
    items: list[dict[str, JsonValue]] = []
    keys: list[SealedKey] = []
    for obj in objects:
        item_id = uuid.uuid4()
        event = ConnectorEvent(
            id=str(obj["id"]),
            kind=str(obj["type"]),
            occurred_at=datetime.fromisoformat(str(obj["modified"])),
            payload=obj,
        )
        items.append(wire_item(item_id, "0" * 64, "feed", obj, event))
        keys.append(SealedKey(READ_AT, item_id))
    return SilverBatch("taxii-cti", "events", READ_AT, tuple(items), tuple(keys))


def put_in_force(monkeypatch: pytest.MonkeyPatch, compiled: CompiledConnectors | None) -> None:
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)


def documents(run: RecordRun) -> list[dict[str, JsonValue]]:
    return [dict(p.valid.document) for p in run.prepared]


async def taxii_run(*, configured: bool) -> RecordRun:
    return await run_records(
        taxii_notebook(),
        taxii_batch(),
        sandbox=fast_sandbox(),
        max_records=100,
        configured=configured,
    )


async def test_the_rows_carry_the_configured_instance(monkeypatch: pytest.MonkeyPatch) -> None:
    put_in_force(monkeypatch, demo_v2(*KNOTS_TEST))
    run = await taxii_run(configured=True)
    assert run.succeeded, run.summary
    [row] = documents(run)
    assert (row["sourceId"], row["instanceId"], row["collectionId"]) == (
        "taxii-cti",
        "cti-opencti",
        OPENCTI_COLLECTION,
    )


async def test_demo_version_2_gives_the_rows_of_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """Demo version 2's attributes are the notebook's defaults: the same rows, byte for byte."""
    put_in_force(monkeypatch, demo_v2())
    configured = await taxii_run(configured=True)
    before = await taxii_run(configured=False)
    assert configured.succeeded
    assert before.succeeded
    assert documents(configured) == documents(before)
    assert documents(before)[0]["instanceId"] == "cti-mock"


@pytest.mark.parametrize(
    ("compiled", "code"),
    [
        (None, silver_parameters.NOT_CONFIGURED),
        ("off", silver_parameters.NOT_CONFIGURED),
        ("two-collections", silver_parameters.READ_COLLECTION_AMBIGUOUS),
    ],
)
async def test_without_one_instance_the_run_fails_closed(
    monkeypatch: pytest.MonkeyPatch, compiled: str | None, code: str
) -> None:
    variants: dict[str | None, CompiledConnectors | None] = {
        None: None,
        "off": demo_v2(
            (
                "tenant: prod\n    secrets: { api-token: taxii-cti/",
                "tenant: prod\n    enabled: false\n    secrets: { api-token: taxii-cti/",
            )
        ),
        "two-collections": demo_v2(
            (
                "readCollections: ebc76be2-9180-5b2d-810d-269de39a3b17",
                "readCollections: ebc76be2-9180-5b2d-810d-269de39a3b17,"
                "f2f265ab-38aa-5470-bad4-875f14209a37",
            )
        ),
    }
    put_in_force(monkeypatch, variants[compiled])
    run = await taxii_run(configured=True)
    assert (run.succeeded, run.executed, run.summary, run.prepared) == (False, False, code, [])


async def test_other_sources_take_no_parameters_from_the_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    put_in_force(monkeypatch, None)
    assert parameters.for_source(SOURCE) == {}
    batch = SilverBatch(SOURCE, "inventory", READ_AT)
    run = await run_records(
        cmdb_notebook(), batch, sandbox=fast_sandbox(), max_records=10, configured=True
    )
    assert run.succeeded


async def test_one_source_failing_closed_leaves_the_others_running(
    sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    put_in_force(monkeypatch, None)
    silver = runtime(
        sessions, StaticRecords({SOURCE: cmdb_notebook(), "taxii-cti": taxii_notebook()})
    )
    assert await silver.handle(taxii_batch(), durable=True) == FAILED
    cmdb = await seal_inventory(sessions, [service("AA-3801")])
    assert await silver.handle(cmdb, durable=True) == COMMITTED
    assert len(await silver_rows(sessions, "cmdb_services")) == 1
    assert silver.readiness_warnings() == ["silver_failing:taxii-cti"]
