"""The eight signal sources over HTTP return exactly what the in-process sources return."""

from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
)
from vibesoar_connectors_mock.remote import InjectEvent
from vibesoar_connectors_mock.sources import SOURCE_IDS, build_sources

from .conftest import serve

WEDNESDAY_MORNING = datetime(2026, 10, 28, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize("source_id", SOURCE_IDS)
async def test_every_source_reads_the_same_over_http(
    provider: DevFileSecretsProvider, source_id: str
) -> None:
    """Ten hours of a weekday, with malformed items and resends, over pages of 20: every
    source but the portal and the phishing reports fills more than one page."""
    now = WEDNESDAY_MORNING
    local = build_sources(now=lambda: now)
    served = serve(provider, sources=local, page_size=20)
    since = now - timedelta(hours=10)

    expected = await local.get(source_id).fetch_events(since)
    found = await served.sources.get(source_id).fetch_events(since)

    assert found == expected
    if source_id != "portal":
        assert len(found) > 20 or source_id == "report-phishing"


async def test_an_outage_fails_the_read_over_http(provider: DevFileSecretsProvider) -> None:
    now = WEDNESDAY_MORNING
    local = build_sources(now=lambda: now)
    local.fortianalyzer.add_outage(now - timedelta(minutes=30), now + timedelta(minutes=30))
    served = serve(provider, sources=local)

    with pytest.raises(ConnectorUnavailableError, match=r"HTTP 503 \(unavailable\)"):
        await served.sources.get("fortianalyzer").fetch_events(now - timedelta(hours=1))
    assert await served.sources.get("sentinel").fetch_events(now - timedelta(hours=1))


async def test_injected_items_reach_the_source_like_publish(
    provider: DevFileSecretsProvider,
) -> None:
    served = serve(provider)
    at = datetime.now(UTC) - timedelta(minutes=5)
    result = await served.admin.inject(
        "prod",
        [
            InjectEvent(
                product="portal",
                kind="portal_report",
                payload={"reportId": "PR-1", "submittedAt": at.isoformat(), "category": "x"},
                at=at,
                event_id="portal-test-1",
            ),
            InjectEvent(
                product="defender-xdr",
                kind="alert",
                payload={"id": "da-1", "title": "t", "severity": "low"},
                entity_ids=["device:laptop-zh-0001"],
            ),
        ],
    )
    assert result.event_ids[0] == "portal-test-1"
    portal = await served.sources.get("portal").fetch_events(at - timedelta(seconds=1))
    assert [(e.id, e.kind, e.payload["reportId"]) for e in portal] == [
        ("portal-test-1", "portal_report", "PR-1")
    ]
    xdr = await served.sources.get("defender-xdr").fetch_events(at)
    assert [e.entity_ids for e in xdr] == [["device:laptop-zh-0001"]]


async def test_sources_register_without_the_world(provider: DevFileSecretsProvider) -> None:
    """``describe`` is local: registration never needs the mock world."""
    served = serve(provider)
    registry = ConnectorRegistry()
    await served.sources.register(registry)
    assert sorted(r.connector_id for r in registry.runners()) == sorted(SOURCE_IDS)
    assert all(not r.description.actions for r in registry.runners())
