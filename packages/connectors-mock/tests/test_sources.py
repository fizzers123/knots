"""The signal sources (KN-013): deterministic, fictional, a bank's rhythm, outages."""

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry, ConnectorUnavailableError
from vibesoar_connectors_mock.sources import (
    GENERATED,
    SOURCE_IDS,
    build_sources,
)
from vibesoar_connectors_mock.sources.rhythm import local, zurich_offset

WEDNESDAY = datetime(2026, 10, 28, tzinfo=UTC)
PRINTER = "198.51.100.110"
SATURDAY = datetime(2026, 10, 31, tzinfo=UTC)
DOC_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)")
URL = re.compile(r"https?://([^/\s:\"]+)")
REAL_TLDS = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|ch|de|eu|io|ru|cn|lu)\b")


def _day(source_id: str, day: datetime) -> list[ConnectorEvent]:
    return list(build_sources().get(source_id).published_between(day, day + timedelta(days=1)))


def test_generation_is_deterministic() -> None:
    first = [
        e.model_dump()
        for e in build_sources().sentinel.published_between(
            WEDNESDAY, WEDNESDAY + timedelta(hours=6)
        )
    ]
    second = [
        e.model_dump()
        for e in build_sources().sentinel.published_between(
            WEDNESDAY, WEDNESDAY + timedelta(hours=6)
        )
    ]
    assert first == second
    assert first


def test_volumes_are_plausible_for_a_bank_soc() -> None:
    weekday = sum(len(_day(s.id, WEDNESDAY)) for s in GENERATED)
    weekend = sum(len(_day(s.id, SATURDAY)) for s in GENERATED)
    assert 1200 < weekday < 2600
    assert weekend < 0.6 * weekday


def test_quiet_nights_and_weekday_morning_peaks() -> None:
    sources = build_sources()
    for spec in GENERATED:
        events = list(
            sources.get(spec.id).published_between(WEDNESDAY, WEDNESDAY + timedelta(days=1))
        )
        hours = [local(e.occurred_at).hour for e in events]
        night = sum(1 for h in hours if 1 <= h < 5) / 4
        morning = sum(1 for h in hours if 8 <= h < 11) / 3
        assert morning > (1.3 if spec.flatness >= 0.5 else 2.5) * night, spec.id


def test_zurich_summer_time() -> None:
    assert zurich_offset(datetime(2026, 7, 1, tzinfo=UTC)) == timedelta(hours=2)
    assert zurich_offset(datetime(2026, 10, 25, 0, 59, tzinfo=UTC)) == timedelta(hours=2)
    assert zurich_offset(datetime(2026, 10, 25, 1, 0, tzinfo=UTC)) == timedelta(hours=1)
    assert zurich_offset(datetime(2026, 3, 29, 1, 0, tzinfo=UTC)) == timedelta(hours=2)


def test_everything_is_fictional() -> None:
    for spec in GENERATED:
        text = json.dumps([e.model_dump(mode="json") for e in _day(spec.id, WEDNESDAY)])
        for found in IPV4.findall(text):
            address = ipaddress.ip_address(found)
            assert any(address in net for net in DOC_NETWORKS), (spec.id, found)
        for domain in EMAIL.findall(text) + URL.findall(text):
            assert domain.lower().rstrip(">").endswith(".example"), (spec.id, domain)
        assert not REAL_TLDS.search(text), spec.id


async def test_fetch_returns_what_was_published_since() -> None:
    now = WEDNESDAY + timedelta(hours=10)
    sources = build_sources(now=lambda: now)
    events = await sources.defender_xdr.fetch_events(now - timedelta(minutes=30))
    assert events
    assert all(now - timedelta(minutes=30) <= e.occurred_at <= now for e in events)
    assert events == sorted(events, key=lambda e: (e.occurred_at, e.id))


async def test_an_outage_fails_reads_and_publishes_a_late_backlog() -> None:
    clock = {"now": WEDNESDAY + timedelta(hours=9, minutes=30)}
    sources = build_sources(now=lambda: clock["now"])
    faz = sources.fortianalyzer
    start, end = WEDNESDAY + timedelta(hours=9), WEDNESDAY + timedelta(hours=10)
    faz.add_outage(start, end, truncated_ratio=1.0)
    with pytest.raises(ConnectorUnavailableError):
        await faz.fetch_events(start)
    another_source_is_unaffected = await sources.sentinel.fetch_events(start)
    assert another_source_is_unaffected
    clock["now"] = end + timedelta(minutes=10)
    after = await faz.fetch_events(start)
    collector_overflow = [e for e in after if len(e.payload) <= 3]
    assert len(collector_overflow) > 5
    assert all(end <= e.occurred_at <= end + timedelta(minutes=5) for e in collector_overflow)
    assert not [e for e in after if start <= e.occurred_at < end]


def test_fortianalyzer_has_occasional_scheduled_outages() -> None:
    faz = build_sources().fortianalyzer
    days = [WEDNESDAY.date() - timedelta(days=i) for i in range(120)]
    with_outage = [d for d in days if faz.scheduled_outages_on(d)]
    assert 3 <= len(with_outage) <= 25
    assert faz.scheduled_outages_on(WEDNESDAY.date()) == []


async def test_the_sources_register_in_a_registry_of_their_own() -> None:
    registry = ConnectorRegistry()
    sources = build_sources(generate=False)
    await sources.register(registry)
    assert sorted(r.connector_id for r in registry.runners()) == sorted(SOURCE_IDS)
    assert all(not r.description.actions for r in registry.runners())
    portal = sources.portal
    portal.publish("portal_report", {"reportId": "x"}, at=WEDNESDAY, event_id="p-1")
    with pytest.raises(ValueError, match="already exists"):
        portal.publish("portal_report", {"reportId": "x"}, at=WEDNESDAY, event_id="p-1")
    assert [
        e.id for e in portal.published_between(WEDNESDAY, WEDNESDAY + timedelta(seconds=1))
    ] == ["p-1"]


def test_the_print_server_sweeps_every_hour() -> None:
    """FT-030 S9: one ``tcp_port_scan`` from PRT-ZH-01 an hour, medium, beside the hour's
    other items, which its own generator leaves exactly as they were."""
    source = build_sources().fortianalyzer
    hours = [WEDNESDAY + timedelta(hours=h) for h in range(24)]
    sweeps = [e for h in hours for e in source.hour_events(h) if e.id.endswith("-printer")]
    assert len(sweeps) == 24
    for hour, sweep in zip(hours, sweeps, strict=True):
        assert sweep.id == f"fortianalyzer-{hour:%Y%m%d%H}-printer"
        assert (sweep.kind, sweep.payload["attack"], sweep.payload["severity"]) == (
            "alert",
            "tcp_port_scan",
            "medium",
        )
        assert (sweep.payload["srcip"], sweep.entity_ids[0]) == (PRINTER, f"ip:{PRINTER}")
    hour = hours[9]
    others = [e for e in source.hour_events(hour) if not e.id.endswith("-printer")]
    plain = super(type(source), source).hour_events(hour)
    assert [e.model_dump() for e in others] == [e.model_dump() for e in plain]
    ids = [str(e.payload.get("alertid")) for h in hours for e in source.hour_events(h)]
    assert len([i for i in ids if "-prt" in i]) == 24, "its alert ids never collide"
