"""The capability page and the list before the cut-over: everything comes from today's
flows, connector definitions, Bronze counters and decisions, and a notebook nothing maps
to is absent rather than an error."""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS, DatasetFreshnessStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    CapabilityHealth,
    CapabilityPage,
    CapabilitySummary,
    CapabilitySwitchMode,
    NotebookKind,
)

from .conftest import NOW, Caller, add_gold


async def _page(client: httpx.AsyncClient, capability: Capability) -> CapabilityPage:
    response = await client.get(f"/capabilities/{capability.value}")
    assert response.status_code == 200, response.text
    return CapabilityPage.model_validate(response.json())


async def test_every_capability_answers_on_an_empty_database(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """No flow, no definition, no counter, no notebook: every page and the list answer."""
    for who in ("admin1", "slead", "aweber"):
        caller.use(who)
        listed = await client.get("/capabilities")
        assert listed.status_code == 200, listed.text
        rows = [CapabilitySummary.model_validate(r) for r in listed.json()]
        assert [r.capability for r in rows] == list(Capability)
        assert all(r.notebooks_in_prod == 0 for r in rows)
        for capability in Capability:
            page = await _page(client, capability)
            assert page.switch.mode is CapabilitySwitchMode.LEGACY
            assert page.repository_path == f"capabilities/{capability.value}/"
            if page.pipeline is not None and page.pipeline.gold is not None:
                assert page.pipeline.gold.notebook is None
            for card in page.pipeline.bronze if page.pipeline is not None else []:
                assert card.intake is None
                assert card.requests is None
            assert all(f.status is DatasetFreshnessStatus.UNKNOWN for f in page.freshness or [])


async def test_detection_from_todays_rows(client: httpx.AsyncClient, world: AsyncSession) -> None:
    """The Bronze cards list the home sources, then the Silver Detection reads from
    Identity (Entra ID's events, NB-040). Platform admins read the Sources page, so the
    health shows. The portal has no Bronze, so its Silver has no items in."""
    page = await _page(client, Capability.DETECTION)
    contract = CAPABILITY_CONTRACTS[Capability.DETECTION]
    assert page.summary.datasets == [d.name for d in contract.datasets]
    assert page.summary.team_ids == ["soc-l1", "soc-l2"]
    assert [d.name for d in page.contract or []] == page.summary.datasets
    assert {f.dataset: f.status for f in page.freshness or []} == {
        d.name: DatasetFreshnessStatus.UNKNOWN for d in contract.datasets
    }

    pipeline = page.pipeline
    assert pipeline is not None
    cards = {c.source_id: c for c in pipeline.bronze}
    assert list(cards) == [*contract.home_sources, "entra-id"]
    assert page.summary.input_source_ids == ["entra-id"]
    sentinel = cards["sentinel"]
    assert sentinel.intake is not None
    assert sentinel.intake.id == "detection/bronze-sentinel"
    assert sentinel.intake.prod_version == 1
    assert sentinel.requests is None
    assert len(sentinel.volume) == 7
    assert sentinel.volume[-1].partial
    assert sum(v.items for v in sentinel.volume) == 3000
    assert sentinel.health is not None
    assert sentinel.lag_target_seconds == 300
    endpoint = cards["defender-endpoint"]
    assert endpoint.intake is not None
    assert endpoint.requests is not None
    assert endpoint.requests.id == "detection/bronze-defender-endpoint-requests"
    assert endpoint.requests.query_kinds is not None
    assert endpoint.requests.query_kinds >= 1

    silver = {c.notebook.id: c for c in pipeline.silver}
    assert set(silver) == {
        "detection/silver-sentinel",
        "detection/silver-defender-xdr",
        "detection/silver-portal",
    }
    xdr = silver["detection/silver-defender-xdr"].notebook
    assert (xdr.prod_version, xdr.test_version) == (1, 2)
    assert silver["detection/silver-portal"].items_in is None
    gold = pipeline.gold
    assert gold is not None
    assert gold.notebook is None
    assert [e.dataset for e in gold.emitted] == page.summary.datasets
    assert [r.id for r in gold.read_by] == ["detection/decide-detection-rules"]

    decide = {d.status.point.value: d for d in page.decide or []}
    assert set(decide) == {"detection_rules", "phishing_triage"}
    rules = decide["detection_rules"].notebook
    assert rules is not None
    assert rules.kind is NotebookKind.DECIDE
    assert rules.prod_version == 1
    assert decide["phishing_triage"].notebook is None
    assert (decide["phishing_triage"].inputs, decide["phishing_triage"].fallbacks) == (3, 3)

    act = {(a.source_id, a.action_id): a for a in page.act or []}
    isolate = act[("defender-endpoint", "endpoint.isolate")]
    assert isolate.notebook is not None
    assert isolate.notebook.id == "detection/act-defender-endpoint-endpoint-isolate"
    assert isolate.blast_radius_ceiling is not None

    assert page.summary.notebooks_in_prod >= 9 + 3 + 1
    assert page.summary.notebooks_newer_in_test == 1


async def test_ueba_shows_the_source_it_reads_from_identity(
    client: httpx.AsyncClient, world: AsyncSession
) -> None:
    """The lakehouse is not part of the shipped baseline (LY-032): no version, so no
    notebook, and that is not an error."""
    page = await _page(client, Capability.UEBA)
    assert page.summary.input_source_ids == ["entra-id", "defender-endpoint"]
    assert page.summary.team_ids == ["insider-risk"]
    pipeline = page.pipeline
    assert pipeline is not None
    cards = {c.source_id: c for c in pipeline.bronze}
    lakehouse = cards["databricks-lakehouse"]
    assert lakehouse.intake is None
    assert lakehouse.requests is None
    assert lakehouse.product == "databricks-lakehouse"
    entra = cards["entra-id"]
    assert entra.home_capability is Capability.IDENTITY
    assert entra.health is None
    assert entra.volume == []
    assert entra.last_item_at is None
    assert entra.intake is not None
    assert entra.intake.id == "identity/bronze-entra-id"
    decide = {d.status.point.value for d in page.decide or []}
    assert decide == {"ueba_user_risk", "sample_score"}


async def test_orchestration_has_no_datasets(
    client: httpx.AsyncClient, world: AsyncSession
) -> None:
    page = await _page(client, Capability.ORCHESTRATION)
    assert page.summary.health is CapabilityHealth.NO_DATASETS
    assert page.contract == []
    assert page.freshness == []
    assert page.act == []
    assert page.pipeline is not None
    assert page.pipeline.gold is None


async def test_freshness_from_gold_records(client: httpx.AsyncClient, world: AsyncSession) -> None:
    """Alerts are due every 5 minutes, indicators every hour: 10 minutes old is late for
    the one and within for the other."""
    await add_gold(world, Capability.DETECTION, "alerts", NOW - timedelta(minutes=10))
    await add_gold(world, Capability.DETECTION, "indicators", NOW - timedelta(minutes=10))
    page = await _page(client, Capability.DETECTION)
    fresh = {f.dataset: f for f in page.freshness or []}
    assert fresh["alerts"].status is DatasetFreshnessStatus.LATE
    assert fresh["alerts"].age_seconds == 600
    assert fresh["indicators"].status is DatasetFreshnessStatus.WITHIN
    assert fresh["detection_events"].status is DatasetFreshnessStatus.UNKNOWN
    assert page.summary.freshness is not None
    assert page.summary.freshness.dataset == "alerts"
    assert page.summary.health is not CapabilityHealth.OK
    gold = page.pipeline.gold if page.pipeline is not None else None
    assert gold is not None
    assert {e.dataset: e.records for e in gold.emitted}["alerts"] == 1
    listed = await client.get("/capabilities")
    detection = next(r for r in listed.json() if r["capability"] == "detection")
    assert detection["freshness"]["dataset"] == "alerts"
    assert "MARKER" not in listed.text


async def test_unknown_capability_is_refused(client: httpx.AsyncClient) -> None:
    response = await client.get("/capabilities/splunk")
    assert response.status_code == 422
