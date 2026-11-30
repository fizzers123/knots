"""AN-038: ``silver-taxii-cti``'s instance from the ``connectors`` version in force
(``cti_indicators.silver_parameters``), and what follows it: the graph's ``cti.<instance>``
and the advisory collections carry the configured ``instanceId``. Synthetic values only."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import Notebook
from knots.sandbox import landlock_abi
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_worker.cti_advisories import plan
from vibesoar_worker.cti_indicators import silver_parameters, sync
from vibesoar_worker.cti_indicators.silver_parameters import (
    INSTANCE_ID_INVALID,
    NOT_CONFIGURED,
    READ_COLLECTION_AMBIGUOUS,
    configured_instance_id,
    parameters_of,
    taxii_parameters,
)
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records import parameters
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import run_records

from .configured import demo_v2
from .test_sync import NOW, attributes, matches

ROOT: Final = Path(__file__).resolve().parents[4]
SILVER: Final = ROOT / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
FEED: Final = ROOT / "capabilities" / "detection" / "fixtures" / "taxii-cti" / "feed.json"
OPENCTI_COLLECTION: Final = "11111111-2222-4333-8444-555555555555"
C2: Final = "ip:203.0.113.47"
KNOTS_TEST: Final = (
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


def _sandbox() -> bool:
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


def attributes_of(*replacements: tuple[str, str]) -> dict[str, str]:
    found = demo_v2(*replacements).instance("taxii-cti")
    assert found is not None
    return dict(found.attributes)


def test_demo_version_2_gives_exactly_the_notebooks_defaults() -> None:
    defaults = Notebook.parse(SILVER.read_bytes()).parameter_defaults()
    given = parameters_of(attributes_of())
    assert given == {k: v for k, v in defaults.items() if k in given}
    assert set(given) == {"instance_id", "collection_id", "advisories", "default_classification"}


def test_a_bank_s_instance_names_its_own_collection() -> None:
    assert parameters_of(attributes_of(*KNOTS_TEST)) == {
        "instance_id": "cti-opencti",
        "collection_id": OPENCTI_COLLECTION,
        "advisories": True,
        "default_classification": "confidential",
    }
    without_advisories = attributes_of(
        *KNOTS_TEST[:2],
        (
            "advisoryCollections: ebc76be2-9180-5b2d-810d-269de39a3b17",
            "advisoryCollections: f2f265ab-38aa-5470-bad4-875f14209a37",
        ),
    )
    assert parameters_of(without_advisories)["advisories"] is False


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"instanceId": ""}, INSTANCE_ID_INVALID),
        ({"instanceId": "Cti Mock"}, INSTANCE_ID_INVALID),
        ({"readCollections": ""}, READ_COLLECTION_AMBIGUOUS),
        ({"readCollections": "a-1, b-2"}, READ_COLLECTION_AMBIGUOUS),
    ],
)
def test_an_instance_that_names_no_one_collection_is_refused(
    change: dict[str, str], code: str
) -> None:
    with pytest.raises(parameters.ParametersRefusedError) as caught:
        parameters_of({**attributes_of(), **change})
    assert caught.value.code == code


def test_without_an_enabled_instance_nothing_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    off = demo_v2(
        (
            "tenant: prod\n    secrets: { api-token: taxii-cti/",
            "tenant: prod\n    enabled: false\n    secrets: { api-token: taxii-cti/",
        )
    )
    for compiled in (None, off):
        monkeypatch.setattr(silver_parameters, "in_force", lambda c=compiled: c)
        with pytest.raises(parameters.ParametersRefusedError) as caught:
            taxii_parameters()
        assert caught.value.code == NOT_CONFIGURED
        assert configured_instance_id(compiled) is None
    monkeypatch.setattr(silver_parameters, "in_force", lambda: demo_v2(*KNOTS_TEST))
    assert taxii_parameters()["instance_id"] == "cti-opencti"
    assert parameters.for_source("taxii-cti")["instance_id"] == "cti-opencti"
    assert parameters.for_source("defender-xdr") == {}


def test_the_advisory_step_names_the_same_instance_and_collection() -> None:
    """CT5: Silver's ``advisories`` and the advisory step's collections agree."""
    attrs = attributes_of(*KNOTS_TEST)
    assert plan.advisory_collections([attrs]) == {"cti-opencti": frozenset({OPENCTI_COLLECTION})}
    assert parameters_of(attrs)["advisories"] is True


def taxii_batch() -> SilverBatch:
    at = datetime(2026, 10, 28, 9, 15, tzinfo=UTC)
    items: list[dict[str, JsonValue]] = []
    keys: list[SealedKey] = []
    for obj in json.loads(FEED.read_text(encoding="utf-8"))["objects"]:
        item_id = uuid.uuid4()
        event = ConnectorEvent(
            id=str(obj["id"]),
            kind=str(obj["type"]),
            occurred_at=datetime.fromisoformat(str(obj["modified"])),
            payload=obj,
        )
        items.append(wire_item(item_id, "0" * 64, "feed", obj, event))
        keys.append(SealedKey(at, item_id))
    return SilverBatch("taxii-cti", "events", at, tuple(items), tuple(keys))


@pytest.mark.skipif(not _sandbox(), reason="Silver runs in the flow sandbox")
async def test_silver_rows_and_the_graph_carry_the_configured_instance(
    monkeypatch: pytest.MonkeyPatch,
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
) -> None:
    compiled = demo_v2(*KNOTS_TEST)
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)
    notebook = RecordNotebook.load(
        "detection/silver-taxii-cti", "detection-silver-taxii-cti", 1, SILVER.read_bytes()
    )
    run = await run_records(
        notebook, taxii_batch(), sandbox=SandboxSettings(), max_records=100, configured=True
    )
    assert run.succeeded, run.summary
    records = [CtiIndicatorRecord.model_validate(p.valid.document) for p in run.prepared]
    assert [(r.instance_id, r.collection_id) for r in records] == [
        ("cti-opencti", OPENCTI_COLLECTION)
    ]
    live = frozenset({configured_instance_id(compiled) or ""})
    async with system() as session, session.begin():
        await sync.apply(session, records, NOW, live=live)
    attrs = await attributes(owner, C2)
    assert "cti.cti-opencti" in attrs
    assert matches({"cti.cti-opencti": attrs["cti.cti-opencti"]}, C2)
