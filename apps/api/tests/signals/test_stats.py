"""getSourceStats: counts only, for platform admins and SOC leads, matching the stored
signals and counters; health from errors, lag and silence."""

import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.signals import sources
from vibesoar_api.signals.stats import _Source, health
from vibesoar_db.models import Signal, SignalIntakeCounter

from .conftest import COUNTERS, NOW, SIGNALS, Caller

SENSITIVE = {"portal", "report-phishing", "dlp-gateway"}


def _by_source(body: dict[str, object]) -> dict[str, dict[str, object]]:
    items = body["sources"]
    assert isinstance(items, list)
    return {str(s["sourceId"]): s for s in items}


@pytest.mark.parametrize("name", ["tadmin", "slead"])
async def test_stats_match_the_stored_signals(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    """FortiAnalyzer's lag is the latest day's median. Every known source is listed, also
    one without signals. Small counts of sensitive sources are not shown (3 DLP signals, 1
    portal report). The last receipt is rounded to the bucket (here: the day)."""
    caller.use(name)
    response = await client.get("/sources/stats?bucket=day")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["bucket"] == "day"
    assert (body["from"], body["to"]) == ("2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z")
    stats = _by_source(body)
    for source in ({s.source_id for s in SIGNALS} | {c[0] for c in COUNTERS}) - SENSITIVE:
        mine = [s for s in SIGNALS if s.source_id == source]
        duplicates = sum(d for src, _, _, d in COUNTERS if src == source)
        rejected = sum(r for src, _, r, _ in COUNTERS if src == source)
        entry = stats[source]
        assert entry["received"] == len(mine) + duplicates
        assert entry["correlated"] == sum(1 for s in mine if s.disposition == "correlated")
        assert entry["suppressed"] == (
            sum(1 for s in mine if s.disposition == "suppressed") + duplicates
        )
        assert entry["falsePositive"] == sum(1 for s in mine if s.disposition == "false_positive")
        assert entry["errors"] == rejected
        assert entry["duplicates"] == duplicates
        buckets = entry["buckets"]
        assert isinstance(buckets, list)
        assert sum(int(b["duplicates"]) for b in buckets) == duplicates
        assert len(buckets) == 30
        assert sum(int(b["received"]) for b in buckets) == entry["received"]
    faz = stats["fortianalyzer"]
    assert faz["errorRate"] == round(3 / (2 + 1 + 3), 4)
    assert faz["lagSeconds"] == 12
    assert stats["report-phishing"]["received"] == 0
    assert (stats["dlp-gateway"]["received"], stats["portal"]["received"]) == (0, 0)
    dlp_buckets = stats["dlp-gateway"]["buckets"]
    assert isinstance(dlp_buckets, list)
    assert all(b["received"] == 0 for b in dlp_buckets)
    assert stats["defender-xdr"]["lastReceivedAt"] == "2026-10-30T00:00:00Z"


async def test_hourly_buckets(client: httpx.AsyncClient, caller: Caller) -> None:
    """The signal "old" (30 hours ago) is outside the 24 hours."""
    caller.use("tadmin")
    body = (await client.get("/sources/stats?bucket=hour&sourceId=fortianalyzer")).json()
    assert list(_by_source(body)) == ["fortianalyzer"]
    [faz] = body["sources"]
    assert len(faz["buckets"]) == 24
    assert faz["buckets"][-1]["start"] == "2026-10-30T09:00:00Z"
    assert faz["received"] == 1 + 1
    assert faz["errors"] == 3


async def test_stats_carry_no_business_data(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("tadmin")
    body = (await client.get("/sources/stats?bucket=day")).text
    for signal in SIGNALS:
        assert signal.title not in body
        assert signal.external_id not in body
        assert signal.id not in body
        for ref in signal.entity_refs:
            assert ref not in body
    for ticket in ("SEC-INC", "FW-REQ"):
        assert ticket not in body


@pytest.mark.parametrize("name", ["rkeller", "aweber", "msteiner", "jmeier"])
async def test_only_admins_and_soc_leads_read_stats(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    assert (await client.get("/sources/stats")).status_code == 403


async def test_bad_queries(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("tadmin")
    assert (await client.get("/sources/stats?bucket=minute")).status_code == 422
    assert (await client.get("/sources/stats?from=2020-01-01T00:00:00Z")).status_code == 422
    assert (await client.get("/sources/stats?sourceId=Not%20A%20Slug")).status_code == 422
    body = (await client.get("/sources/stats?sourceId=unknown-source")).json()
    assert body["sources"] == []


async def _add(session: AsyncSession, source: str, minutes_ago: int, lag: int, n: int = 1) -> None:
    await session.execute(text("RESET ROLE"))
    for i in range(n):
        at = NOW - timedelta(minutes=minutes_ago, seconds=i)
        session.add(
            Signal(
                id=uuid.uuid4(),
                source_id=source,
                external_id=f"{source}-{minutes_ago}-{i}",
                kind="alert",
                severity="low",
                title="t",
                observed_at=at - timedelta(seconds=lag),
                received_at=at,
                disposition="new",
            )
        )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_health_ok_degraded_and_down(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Defender XDR is busy and quick, Sentinel an hour late, Defender for Office 40 a day
    but silent for 7 h. Entra ID Protection has 9 errors and 1 signal, report-phishing only
    errors lately, and quiet is normal for the portal."""
    caller.use("tadmin")
    await _add(session, "defender-xdr", 5, 30, n=30)
    await _add(session, "sentinel", 5, 3600, n=10)
    await _add(session, "defender-office", 60 * 7, 60, n=40)
    await session.execute(text("RESET ROLE"))
    session.add(
        SignalIntakeCounter(
            source_id="entra-id-protection", bucket_start=NOW.replace(minute=0), rejected=9
        )
    )
    session.add(
        SignalIntakeCounter(
            source_id="report-phishing", bucket_start=NOW.replace(minute=0), rejected=2
        )
    )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    stats = _by_source((await client.get("/sources/stats")).json())
    assert stats["defender-xdr"]["state"] == "ok"
    assert stats["sentinel"]["state"] == "degraded"
    assert stats["sentinel"]["lagSeconds"] == 3600
    assert stats["defender-office"]["state"] == "down"
    assert stats["entra-id-protection"]["state"] == "degraded"
    assert stats["report-phishing"]["state"] == "down"
    assert stats["portal"]["state"] == "ok"


def test_a_quiet_source_that_is_not_continuous_is_ok() -> None:
    info = sources.SourceInfo("portal", "KNOTS staff portal", continuous=False)
    assert health(info, _Source(), NOW).value == "ok"


def test_a_continuous_source_without_anything_for_a_day_is_down() -> None:
    info = sources.SourceInfo("sentinel", "Microsoft Sentinel", continuous=True)
    assert health(info, _Source(), NOW).value == "down"
