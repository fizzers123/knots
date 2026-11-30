"""AN-062: the bank's TLP mapping (``cti.yaml`` of the ``detection`` version in force)
reaches ``silver-taxii-cti`` as ``tlp_classification``, and a read that is repeated stores
nothing twice.

- the mapping comes from the job's version, else the version this process loaded
  (``install_detection``); a configuration runtime without one refuses
  (``detection_not_loaded``); without any runtime only the floors apply;
- it can only raise: the configuration's validation refuses a lower entry and TLP:RED
  (DET5), and Silver refuses them again (``tlp_mapping_invalid``), whatever reaches it;
- end to end in the flow sandbox: with ``green: confidential`` a GREEN indicator lands
  ``confidential``; an unmapped TLP keeps its floor.

Synthetic values only: documentation addresses, fictional ids."""

import copy
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import Notebook
from knots.sandbox import landlock_abi
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_db import models as db
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiled import CompiledDetection, CtiSettings
from vibesoar_policy.config.detection.compiler import compile_baseline, compile_detection
from vibesoar_policy.config.detection.guardrails import check_compiled
from vibesoar_policy.config.refusals import ConfigRefusedError, RefusalReason
from vibesoar_worker.cti_indicators import silver_parameters
from vibesoar_worker.cti_indicators.silver_parameters import (
    DETECTION_NOT_LOADED,
    TLP_MAPPING_INVALID,
    install_detection,
    taxii_parameters,
    tlp_classification_of,
)
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records import store
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.parameters import ParametersRefusedError
from vibesoar_worker.silver_records.runner import run_records

from .configured import demo_v2

ROOT: Final = Path(__file__).resolve().parents[4]
SILVER: Final = ROOT / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
FEED: Final = ROOT / "capabilities" / "detection" / "fixtures" / "taxii-cti" / "feed.json"
DETECTION: Final = ROOT / "config" / "detection"
GREEN: Final = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
CLEAR: Final = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
AMBER: Final = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
EMPTY_MAPPING: Final = "mapping: {}"


def detection(mapping: str | None = EMPTY_MAPPING) -> CompiledDetection:
    """Demo version 2 of ``detection`` with ``tlp.mapping`` replaced; ``None``: version 1
    (no ``cti.yaml``)."""
    documents = {
        name: (DETECTION / f"{name}.yaml").read_bytes() for name in ("guardrails", "standing")
    }
    if mapping is not None:
        text = (DETECTION / "demo-v2" / "cti.yaml").read_text(encoding="utf-8")
        assert text.count(EMPTY_MAPPING) == 1
        documents["cti"] = text.replace(EMPTY_MAPPING, mapping).encode()
    return compile_detection(documents)


@pytest.fixture(autouse=True)
def configured(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The ``taxii-cti`` instance ``cti-mock`` in force; no process ``detection`` source."""
    compiled = demo_v2()
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)
    install_detection(None)
    yield
    install_detection(None)


def test_the_mapping_of_the_job_s_version_reaches_silver() -> None:
    """Version 1 gives the floors; the shipped notebook takes the mapping unchanged."""
    with use_detection(detection("mapping: { green: confidential }")):
        assert taxii_parameters()["tlp_classification"] == {"green": "confidential"}
    with use_detection(detection()):
        assert taxii_parameters()["tlp_classification"] == {}
    version_1 = detection(None)
    with use_detection(version_1):
        assert taxii_parameters()["tlp_classification"] == {}
    declared = Notebook.parse(SILVER.read_bytes()).parameter_defaults()
    assert "tlp_classification" in declared


def test_outside_a_job_the_process_s_version_applies() -> None:
    """Without a configuration runtime the floors apply; the job's version wins over the
    process's; a runtime that holds no detection version refuses."""
    assert taxii_parameters()["tlp_classification"] == {}
    loaded = detection("mapping: { green: confidential, amber: cid }")
    install_detection(lambda: loaded)
    assert taxii_parameters()["tlp_classification"] == {"amber": "cid", "green": "confidential"}
    with use_detection(detection()):
        assert taxii_parameters()["tlp_classification"] == {}
    install_detection(lambda: None)
    with pytest.raises(ParametersRefusedError) as caught:
        taxii_parameters()
    assert caught.value.code == DETECTION_NOT_LOADED


LOWER: Final = (
    pytest.param("amber", "internal", RefusalReason.CTI_MAPPING_LOWERS, id="amber-internal"),
    pytest.param(
        "amber_strict", "internal", RefusalReason.CTI_MAPPING_LOWERS, id="amber-strict-internal"
    ),
    pytest.param("red", "cid", RefusalReason.CTI_RED_MAPPED, id="red"),
)


def forged(tlp: str, classification: str) -> CompiledDetection:
    """A compiled version holding an entry the compiler refuses: what no version in force
    can hold, to prove Silver's own check."""
    settings = CtiSettings(tlp_mapping={Tlp(tlp): Classification(classification)})
    return detection().model_copy(update={"cti": settings})


@pytest.mark.parametrize(("tlp", "classification", "reason"), LOWER)
def test_a_lower_entry_or_red_is_refused_when_validated_and_again_at_silver(
    tlp: str, classification: str, reason: RefusalReason
) -> None:
    with pytest.raises(ConfigRefusedError) as refused:
        detection(f"mapping: {{ {tlp}: {classification} }}")
    assert [r.reason for r in refused.value.refusals] == [reason]
    compiled = forged(tlp, classification)
    assert [r.reason for r in check_compiled(compiled)] == [reason]
    with pytest.raises(ParametersRefusedError) as caught:
        tlp_classification_of(compiled.cti_settings)
    assert caught.value.code == TLP_MAPPING_INVALID
    with use_detection(compiled), pytest.raises(ParametersRefusedError) as caught:
        taxii_parameters()
    assert caught.value.code == TLP_MAPPING_INVALID


def test_a_mapping_at_the_floor_is_accepted() -> None:
    compiled = detection("mapping: { green: internal, amber: confidential }")
    assert check_compiled(compiled) == []
    assert tlp_classification_of(compiled.cti_settings) == {
        "amber": "confidential",
        "green": "internal",
    }
    assert tlp_classification_of(compile_baseline().cti_settings) == {}


def _sandbox() -> bool:
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(not _sandbox(), reason="Silver runs in the flow sandbox")


def indicators() -> list[dict[str, JsonValue]]:
    """The fixture feed's indicator three times: GREEN, CLEAR and AMBER, each its own id."""
    feed = json.loads(FEED.read_text(encoding="utf-8"))["objects"]
    [base] = [o for o in feed if o["type"] == "indicator"]
    found: list[dict[str, JsonValue]] = []
    for n, marking in enumerate((GREEN, CLEAR, AMBER)):
        obj = copy.deepcopy(base)
        obj["id"] = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'an062-{n}')}"
        obj["pattern"] = f"[ipv4-addr:value = '198.51.100.{90 + n}']"
        obj["object_marking_refs"] = [marking]
        found.append(obj)
    return found


READ_AT: Final = datetime(2026, 11, 20, 9, 15, tzinfo=UTC)


def batch_of(objects: list[dict[str, JsonValue]], at: datetime = READ_AT) -> SilverBatch:
    """One read's batch at ``at``: every object sealed anew (a repeated read seals again)."""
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
        keys.append(SealedKey(at, item_id))
    return SilverBatch("taxii-cti", "events", at, tuple(items), tuple(keys))


def silver_notebook() -> RecordNotebook:
    return RecordNotebook.load(
        "detection/silver-taxii-cti", "detection-silver-taxii-cti", 1, SILVER.read_bytes()
    )


async def classifications(mapping: str) -> dict[str, str]:
    with use_detection(detection(mapping)):
        run = await run_records(
            silver_notebook(),
            batch_of(indicators()),
            sandbox=SandboxSettings(),
            max_records=100,
            configured=True,
        )
    assert run.succeeded, run.summary
    assert run.parameters is not None
    records = [CtiIndicatorRecord.model_validate(p.valid.document) for p in run.prepared]
    return {str(r.tlp.value if r.tlp else None): r.classification.value for r in records}


@needs_sandbox
async def test_green_mapped_to_confidential_lands_confidential() -> None:
    """An unmapped TLP lands on its floor; an empty mapping gives the floors only, as
    before AN-062."""
    assert await classifications("mapping: { green: confidential }") == {
        "green": "confidential",
        "clear": "internal",
        "amber": "confidential",
    }
    assert await classifications("mapping: {}") == {
        "green": "internal",
        "clear": "internal",
        "amber": "confidential",
    }


@needs_sandbox
async def test_a_version_with_a_lower_entry_stores_nothing() -> None:
    """Such a version cannot be promoted (DET5); if one reached Silver, the run fails closed
    before any item, so nothing is stored below its floor."""
    with use_detection(forged("amber", "internal")):
        run = await run_records(
            silver_notebook(),
            batch_of(indicators()),
            sandbox=SandboxSettings(),
            max_records=100,
            configured=True,
        )
    assert run.summary == TLP_MAPPING_INVALID
    assert run.prepared == []


@needs_sandbox
async def test_a_read_that_is_repeated_stores_nothing_twice(
    system: async_sessionmaker[AsyncSession],
    owner: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The cursor's overlap reads the newest objects again: the same versions, sealed again
    five minutes later. Silver keeps one record per object version with the same content
    (the later observation is noted on it, ``silver_records``' upsert by key), and adds
    no record. The test uses its own ids, as Silver keeps earlier tests' rows; the second
    read comes five minutes later, as the schedule reads."""

    async def no_flow_run(*_args: object, **_kwargs: object) -> None:
        """The flow_runs row needs the flow's registration, not under test."""
        return None

    monkeypatch.setattr(flow_store, "insert_run", no_flow_run)
    objects = indicators()
    for n, obj in enumerate(objects):
        obj["id"] = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'an062-repeat-{n}')}"
    ids = {str(o["id"]) for o in objects}
    notebook = silver_notebook()
    stored: list[dict[str, str]] = []
    for n in range(2):
        batch = batch_of(objects, READ_AT + timedelta(minutes=5 * n))
        with use_detection(detection("mapping: { green: confidential }")):
            run = await run_records(
                notebook, batch, sandbox=SandboxSettings(), max_records=100, configured=True
            )
        assert run.succeeded, run.summary
        now = datetime.now(UTC)
        async with system() as session, session.begin():
            committed = await store.commit(
                session, notebook, batch, run, started_at=now, ended_at=now
            )
        assert committed.report.inserted == (len(objects) if n == 0 else 0)
        async with owner() as session:
            rows = await session.execute(
                select(db.SilverRecord.record_key, db.SilverRecord.record_sha256).where(
                    db.SilverRecord.dataset == "cti_indicators"
                )
            )
            stored.append({k: sha for k, sha in rows if any(i in k for i in ids)})
    assert len(stored[0]) == len(objects)
    assert stored[1] == stored[0]
