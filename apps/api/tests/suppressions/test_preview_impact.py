"""FT-030 step 2b, without a database: the 30-day preview, the impact report's detection
lines, the readiness warning and the rate limits of the suppression routes."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.suppressions import impact, preview, routes, settings
from vibesoar_contracts.config import ImpactArea, ImpactDirection
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionDetectionKey,
    SuppressionOutcome,
    SuppressionScope,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_db import models as db
from vibesoar_policy.config.detection.compiler import (
    baseline_documents,
    compile_baseline,
    compile_detection,
)
from vibesoar_policy.suppressions import MatchSignal

NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
PRINTER = "device:prt-zh-01"
SCOPE = SuppressionScope(
    source_id="fortianalyzer",
    kinds=[SignalKind.ALERT],
    severities=[SignalSeverity.MEDIUM],
    detection=SuppressionDetectionKey(category="network-anomaly", title_prefix="tcp_port_scan"),
    entities=["ip:198.51.100.110", PRINTER],
)
GUARDRAILS = compile_baseline().guardrails


def stored(
    hours_ago: int,
    *,
    title: str = "tcp_port_scan from 198.51.100.110",
    severity: SignalSeverity = SignalSeverity.MEDIUM,
    disposition: SignalDisposition = SignalDisposition.NEW,
    entities: tuple[str, ...] = (PRINTER,),
    testing: bool = False,
    linked: bool = False,
    classification: Classification = Classification.CONFIDENTIAL,
) -> preview.StoredSignal:
    return preview.StoredSignal(
        id=uuid.uuid4(),
        kind=SignalKind.ALERT,
        severity=severity,
        title=title,
        classification=classification,
        entity_ids=entities,
        received_at=NOW - timedelta(hours=hours_ago),
        disposition=disposition,
        linked=linked,
        testing=testing,
    )


def facts(*signals: preview.StoredSignal) -> preview.PreviewInput:
    return preview.PreviewInput(
        scope=SCOPE,
        outcome=SuppressionOutcome.SUPPRESS,
        since=NOW - preview.WINDOW,
        until=NOW,
        truncated=False,
        signals=signals,
        hosts={},
    )


def test_the_preview_counts_per_day_and_disposition() -> None:
    hourly = [stored(h) for h in range(1, 49)]
    other = stored(2, title="Brute force on the VPN")
    joined = stored(3, disposition=SignalDisposition.CORRELATED, linked=True)
    found = preview.evaluate(facts(*hourly, other, joined), GUARDRAILS, {})
    assert found.matched == 49
    assert found.rows_scanned == 50
    assert sum(d.matched for d in found.days) == 49
    assert found.max_per_day <= 24
    dispositions = {c.disposition for d in found.days for c in d.by_disposition}
    assert dispositions == {SignalDisposition.NEW, SignalDisposition.CORRELATED}
    assert found.unchecked_keys == ["category"], "signals do not store a category"


def test_the_preview_never_counts_what_a_suppression_may_not_hide() -> None:
    high = stored(1, severity=SignalSeverity.HIGH)
    cid = stored(2, classification=Classification.CID)
    canary = stored(3, testing=True)
    found = preview.evaluate(facts(high, cid, canary), GUARDRAILS, {})
    assert (found.matched, found.canaries_skipped) == (0, 1)


def test_without_guardrails_the_preview_matches_nothing() -> None:
    assert preview.evaluate(facts(stored(1)), None, {}).matched == 0


def test_the_preview_shows_at_most_50_readable_ids() -> None:
    signals = [stored(h % 700) for h in range(80)]
    readable = {s.id: True for s in signals[:60]}
    found = preview.evaluate(facts(*signals), GUARDRAILS, readable)
    assert len(found.signal_ids) == 50
    assert set(found.signal_ids) <= {str(s.id) for s in signals[:60]}


def test_the_preview_hash_covers_the_counts_only() -> None:
    signals = [stored(h) for h in range(1, 10)]
    first = preview.evaluate(facts(*signals), GUARDRAILS, {})
    again = preview.evaluate(facts(*signals), GUARDRAILS, {s.id: True for s in signals})
    assert first.preview_sha256 == again.preview_sha256
    fewer = preview.evaluate(facts(*signals[:-1]), GUARDRAILS, {})
    assert fewer.preview_sha256 != first.preview_sha256


def _signal(title: str, source: str = "fortigate") -> MatchSignal:
    return MatchSignal(
        source_id=source,
        kind=SignalKind.EVENT,
        severity=SignalSeverity.LOW,
        title=title,
        classification=Classification.INTERNAL,
        entity_ids=(),
    )


def test_the_replay_names_what_the_candidate_hides_more_or_less() -> None:
    baseline = compile_baseline()
    text = baseline_documents()["standing"].decode()
    rule = text.index("  - id: sentinel-hunting-rules")
    files = baseline_documents()
    files["standing"] = text[:rule].encode()
    narrower = compile_detection(files)
    hunting = MatchSignal(
        source_id="sentinel",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.INFORMATIONAL,
        title="Hunting query result",
        classification=Classification.INTERNAL,
        entity_ids=(),
    )
    same = impact.replay_lines([hunting], baseline.standing, baseline.standing)
    assert same == []
    (line,) = impact.replay_lines([hunting, hunting], baseline.standing, narrower.standing)
    assert (line.area, line.direction, line.path) == (
        ImpactArea.STANDING_REPLAY,
        ImpactDirection.NARROWER,
        "replay.sentinel.alert.informational",
    )
    assert (line.before, line.after) == ("hidden 2", "hidden 0, newly hidden 0, newly visible 2")
    (wider,) = impact.replay_lines([hunting], narrower.standing, baseline.standing)
    assert wider.direction is ImpactDirection.WIDER


def _active(days: int, roles: frozenset[Role]) -> tuple[db.Suppression, frozenset[Role]]:
    row = db.Suppression(
        id="SUP-7",
        revision=1,
        state=SuppressionState.ACTIVE,
        ticket_id="SEC-PRB-48990",
        created_by="avogel",
        created_at=NOW - timedelta(days=1),
        source_id=SCOPE.source_id,
        kinds=["alert"],
        severities=["medium"],
        detection_category="network-anomaly",
        detection_title_prefix="tcp_port_scan",
        entity_ids=list(SCOPE.entities),
        width=SuppressionWidth.ENTITIES,
        outcome=SuppressionOutcome.SUPPRESS,
        reason="Printer discovery every hour, reported as a port scan.",
        starts_at=NOW,
        expires_at=NOW + timedelta(days=days),
        classification=Classification.CONFIDENTIAL,
        guardrails_version="detection:1",
    )
    return row, roles


def test_the_impact_lists_active_suppressions_a_narrowing_puts_outside() -> None:
    baseline = compile_baseline()
    files = baseline_documents()
    files["guardrails"] = (
        files["guardrails"]
        .decode()
        .replace(
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 3 }",
        )
        .encode()
    )
    narrowed = compile_detection(files)
    rows = [_active(7, frozenset({Role.ANALYST_L1})), _active(3, frozenset({Role.ANALYST_L1}))]
    (line,) = impact.outside_lines(rows[:1], baseline, narrowed)
    assert (line.area, line.path, line.direction) == (
        ImpactArea.ACTIVE_SUPPRESSION,
        "active.SUP-7",
        ImpactDirection.NARROWER,
    )
    assert line.after == "scope_too_wide_for_role"
    assert impact.outside_lines(rows[1:], baseline, narrowed) == []
    assert impact.outside_lines(rows, baseline, baseline) == []


def test_the_readiness_warning_follows_the_kill_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_SUPPRESSIONS_ENABLED", "true")
    assert settings.readiness_checks() == {}
    monkeypatch.setenv("VIBESOAR_SUPPRESSIONS_ENABLED", "false")
    assert settings.readiness_checks() == {"suppressions": "disabled"}


def test_the_preview_has_its_own_rate_limit() -> None:
    """The mutating budget is separate."""
    limiter = RateLimiter(
        limits={routes.READ: 100, routes.MUTATE: 100, routes.PREVIEW: 2}, clock=lambda: 0.0
    )
    limiter.check("avogel", routes.PREVIEW)
    limiter.check("avogel", routes.PREVIEW)
    with pytest.raises(ApiError) as refused:
        limiter.check("avogel", routes.PREVIEW)
    assert refused.value.status == 429
    limiter.check("avogel", routes.MUTATE)
