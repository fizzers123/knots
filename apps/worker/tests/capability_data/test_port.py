"""One Gold tick's port and commit (NB-034), without a kernel: what a Gold notebook reads
(declared inputs only, every readable source, a bound per input), what it emits (strictly
validated, a refused record counted and never kept), and what the commit writes (only what
changed, observed when the newest input was, in one transaction)."""

from datetime import timedelta

import pytest
from prometheus_client import REGISTRY
from sqlalchemy import func, select

from vibesoar_contracts.enums import Capability
from vibesoar_db import models as db
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_worker.capability_data.port import INPUT_TOO_LARGE, GoldPort, readable_sources
from vibesoar_worker.capability_data.store import commit
from vibesoar_worker.kernels.tick import JsonObject, PortRefusedError

from .conftest import MARKER, T0, Sessions, gold_notebook, gold_records, signal, write_silver


def port(sessions: Sessions, *, limit: int = 1000, store: bool = True) -> GoldPort:
    notebook = gold_notebook()
    return GoldPort(
        capability=Capability.DETECTION,
        notebook_id="detection/gold",
        version=1,
        meta=notebook.meta,
        sessions=sessions,
        max_input_records=limit,
        store=store,
    )


def alert(n: int, **changes: object) -> JsonObject:
    base: JsonObject = {
        "provider": "sentinel",
        "externalId": f"sig-{n}",
        "via": "sentinel",
        "title": "Suspicious sign-in",
        "severity": "high",
        "occurredAt": signal(n)["observedAt"],
    }
    base.update({k: v for k, v in changes.items() if isinstance(v, str | int | None)})
    return base


def test_detection_reads_signals_from_its_home_sources() -> None:
    sources = readable_sources(Capability.DETECTION, "signals")
    assert sources[0] == "sentinel"
    assert "defender-xdr" in sources
    assert readable_sources(Capability.UEBA, "cloud_sign_ins") == ("entra-id",)
    assert readable_sources(Capability.ORCHESTRATION, "signals") == ()


async def test_a_silver_input_without_a_source_reads_every_readable_source(
    sessions: Sessions,
) -> None:
    await write_silver(sessions, [signal(1), signal(2)])
    xdr = RecordWriter.silver(
        source="defender-xdr",
        notebook_id="detection/silver-defender-xdr",
        notebook_version=1,
        outputs=["silver.signals"],
    )
    prepared, _ = xdr.prepare_all([RecordWrite("silver.signals", signal(3), observed_at=T0)])
    async with sessions() as session, session.begin():
        await xdr.write(session, prepared)
    found = port(sessions)
    records = await found.read("silver.signals", None)
    assert sorted(str(r["externalId"]) for r in records) == ["sig-1", "sig-2", "sig-3"]
    assert found.newest == T0 + timedelta(seconds=2)
    only = await port(sessions).read("silver.signals", "defender-xdr")
    assert [r["externalId"] for r in only] == ["sig-3"]


async def test_an_input_beyond_its_bound_is_refused_and_the_tick_is_not_committed(
    sessions: Sessions,
) -> None:
    await write_silver(sessions, [signal(n) for n in range(3)])
    found = port(sessions, limit=2)
    with pytest.raises(PortRefusedError) as refused:
        await found.read("silver.signals", "sentinel")
    assert refused.value.code == INPUT_TOO_LARGE
    assert found.failed == INPUT_TOO_LARGE


async def test_an_input_it_did_not_declare_is_refused(sessions: Sessions) -> None:
    found = port(sessions)
    with pytest.raises(PortRefusedError) as refused:
        await found.read("silver.cloud_sign_ins", "entra-id")
    assert refused.value.code == "input_undeclared"
    with pytest.raises(PortRefusedError) as unknown:
        await found.read("bronze.sentinel", None)
    assert unknown.value.code == "dataset_unknown"


def refused(code: str, dataset: str = "alerts") -> float:
    found = REGISTRY.get_sample_value(
        "knots_gold_records_refused_total",
        {"capability": "detection", "dataset": dataset, "code": code},
    )
    return found or 0.0


async def test_a_record_that_fails_its_contract_is_counted_and_never_kept(
    sessions: Sessions, owner: Sessions
) -> None:
    found = port(sessions)
    invalid = refused("record_invalid")
    outside = refused("gold_output_outside_contract", "user_activity")
    assert await found.emit_record("gold.detection.alerts", alert(1), None) is True
    bad = {**alert(2), "severity": MARKER}
    assert await found.emit_record("gold.detection.alerts", bad, None) is False
    extra = {**alert(3), "secretField": MARKER}
    assert await found.emit_record("gold.detection.alerts", extra, None) is False
    assert await found.emit_record("gold.ueba.user_activity", alert(4), None) is False
    assert len(found.prepared) == 1
    assert sum(found.refused.values()) == 3
    assert refused("record_invalid") == invalid + 2
    assert refused("gold_output_outside_contract", "user_activity") == outside + 1
    summary = found.summary()
    assert summary["refused"] == 3
    assert MARKER not in str(summary)
    report = await commit(sessions, found)
    assert report.written == 1
    assert sorted(await gold_records(owner)) == ["sig-1"]


async def test_a_port_that_does_not_store_keeps_nothing(sessions: Sessions) -> None:
    found = port(sessions, store=False)
    assert await found.emit_record("gold.detection.alerts", alert(1), None) is True
    assert found.prepared == []


async def test_the_commit_writes_only_what_changed_observed_with_the_newest_input(
    sessions: Sessions, owner: Sessions
) -> None:
    """For one key, the last record emitted wins."""
    await write_silver(sessions, [signal(1), signal(7)])
    first = port(sessions)
    await first.read("silver.signals", None)
    for n in (1, 2):
        await first.emit_record("gold.detection.alerts", alert(n), None)
    await first.emit_record("gold.detection.alerts", alert(2, title="Later"), None)
    report = await commit(sessions, first)
    assert report.by_dataset == {"alerts": (2, 0, 0)}
    stored = await gold_records(owner)
    assert stored["sig-2"]["title"] == "Later"
    async with owner() as session:
        observed = await session.scalar(select(func.max(db.GoldRecord.observed_at)))
    assert observed == T0 + timedelta(seconds=7)

    again = port(sessions)
    await again.read("silver.signals", None)
    await again.emit_record("gold.detection.alerts", alert(1), None)
    await again.emit_record("gold.detection.alerts", alert(2, title="Changed"), None)
    report = await commit(sessions, again)
    assert report.by_dataset == {"alerts": (0, 1, 1)}
    stored = await gold_records(owner)
    assert stored["sig-1"]["_version"] == 1
    assert stored["sig-2"]["_version"] == 2


async def test_a_commit_without_records_writes_nothing(sessions: Sessions) -> None:
    report = await commit(sessions, port(sessions))
    assert report.by_dataset == {}
    assert report.written == 0
