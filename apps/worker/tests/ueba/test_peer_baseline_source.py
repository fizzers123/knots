"""The optional lakehouse source of the peers' baselines (LY-032): without it nothing is
asked and the observations are the same; with it, per peer group, counts and
percentiles from the named connector, which is the baselines' ``source``; a failing or
invalid answer degrades only that connector."""

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.base import JsonValue
from vibesoar_worker.ueba import Collector, UebaSources
from vibesoar_worker.ueba.collect import PEER_BASELINE_DAYS, PeerBaselines

from .fakes import NOW, QueryConnector, demo_suite

FINANCE = "group:gg-zh-finance"
ROWS: list[dict[str, JsonValue]] = [
    {
        "peer_group_id": FINANCE,
        "metric": "sign_ins",
        "members": "3",
        "samples": "540",
        "p50": "2",
        "p90": "4",
        "p99": "4",
    },
    {
        "peer_group_id": FINANCE,
        "metric": "proxy_hits",
        "members": "3",
        "samples": "540",
        "p50": "5",
        "p90": "9",
        "p99": "9",
    },
]


async def registry_with(lakehouse: QueryConnector | None) -> ConnectorRegistry:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    for connector in suite.all():
        await registry.register(connector)
    if lakehouse is not None:
        await registry.register(lakehouse)
    return registry


async def test_without_the_source_nothing_is_asked_and_nothing_changes() -> None:
    lakehouse = QueryConnector("databricks-lakehouse", {"peer_baseline": ROWS})
    registry = await registry_with(lakehouse)
    plain = await Collector(await registry_with(None)).collect(NOW)
    collector = Collector(registry)
    assert await collector.peer_baselines([FINANCE], NOW) is None
    assert await collector.collect(NOW) == plain
    assert lakehouse.queries == []


async def test_with_the_source_the_baselines_name_the_lakehouse() -> None:
    lakehouse = QueryConnector("databricks-lakehouse", {"peer_baseline": ROWS})
    collector = Collector(
        await registry_with(lakehouse), UebaSources(peer_baseline="databricks-lakehouse")
    )
    found = await collector.peer_baselines([FINANCE, FINANCE], NOW)
    assert isinstance(found, PeerBaselines)
    assert found.source == "databricks-lakehouse"
    baseline = found.metric(FINANCE, "sign_ins")
    assert baseline is not None
    assert (baseline.members, baseline.p50, baseline.p90) == (3, 2, 4)
    ((kind, params),) = lakehouse.queries
    assert kind == "peer_baseline"
    assert params["peerGroupId"] == FINANCE
    assert params["until"] == NOW.date().isoformat()
    assert (NOW.date() - (NOW.date().fromisoformat(str(params["since"])))).days == (
        PEER_BASELINE_DAYS
    )


async def test_a_failing_or_foreign_answer_degrades_only_the_lakehouse() -> None:
    for lakehouse in (
        QueryConnector("databricks-lakehouse", {"peer_baseline": ROWS}, fail=True),
        QueryConnector(
            "databricks-lakehouse",
            {"peer_baseline": [{**ROWS[0], "peer_group_id": "group:gg-other"}]},
        ),
        QueryConnector("databricks-lakehouse", {"peer_baseline": [{**ROWS[0], "note": "x"}]}),
    ):
        collector = Collector(
            await registry_with(lakehouse), UebaSources(peer_baseline="databricks-lakehouse")
        )
        degraded: list[str] = []
        assert await collector.peer_baselines([FINANCE], NOW, degraded) is None
        assert degraded == ["databricks-lakehouse"]


async def test_a_named_source_that_offers_no_baseline_is_none() -> None:
    other = QueryConnector("databricks-lakehouse", {"hunt": []})
    collector = Collector(
        await registry_with(other), UebaSources(peer_baseline="databricks-lakehouse")
    )
    assert await collector.peer_baselines([FINANCE], NOW) is None
    assert other.queries == []
