"""KN-013: VS-020 alerts are signals too, and the suppression table is valid data."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, run_scenario
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import Signal
from vibesoar_worker.detection.signals import (
    CorrelationInput,
    default_suppressions,
    escalates,
    load_suppressions,
)

from .test_service import SEC_INC_48213, demo_number, scenario_registry, second_alert, service

Sessions = async_sessionmaker[AsyncSession]


async def _signals(owner: Sessions) -> list[Signal]:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        return list(await session.scalars(select(Signal).order_by(Signal.received_at)))


async def test_sec_inc_48213_alerts_are_stored_as_correlated_signals(
    sessions: Sessions, owner: Sessions
) -> None:
    """Re-polls add nothing."""
    await demo_number(owner)
    suite, registry = await scenario_registry()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = service(sessions, registry)
    await detection.poll_once()
    second_alert(suite, result.alert.occurred_at + timedelta(minutes=5), "da-second-0002")
    await detection.poll_once()
    await detection.poll_once()

    signals = await _signals(owner)
    assert [(s.source_id, s.external_id) for s in signals] == [
        ("defender-endpoint", DEFENDER_ALERT_ID),
        ("defender-endpoint", "da-second-0002"),
    ]
    assert {(s.ticket_id, s.disposition) for s in signals} == {
        (SEC_INC_48213, SignalDisposition.CORRELATED)
    }
    assert all(s.classification is Classification.CONFIDENTIAL for s in signals)


BASE = CorrelationInput(
    id="00000000-0000-4000-8000-000000000001",
    source_id="fortianalyzer",
    external_id="x",
    kind=SignalKind.EVENT,
    severity=SignalSeverity.INFORMATIONAL,
    title="Denied outbound connection",
    observed_at=datetime(2026, 10, 28, tzinfo=UTC),
    entity_refs=("ip:203.0.113.9",),
    classification=Classification.INTERNAL,
)


def test_packaged_suppressions_suppress_noise_but_never_high_alerts() -> None:
    table = default_suppressions()
    rule = table.match(BASE)
    assert rule is not None
    assert rule.disposition is SignalDisposition.SUPPRESSED
    eicar = replace(
        BASE, kind=SignalKind.ALERT, severity=SignalSeverity.LOW, title="EICAR_TEST_FILE from x"
    )
    found = table.match(eicar)
    assert found is not None
    assert found.disposition is SignalDisposition.FALSE_POSITIVE
    for source in ("sentinel", "defender-xdr", "fortianalyzer", "dlp-gateway"):
        high = replace(BASE, source_id=source, kind=SignalKind.ALERT, severity=SignalSeverity.HIGH)
        assert table.match(high) is None


def test_escalation_threshold() -> None:
    alert = replace(BASE, kind=SignalKind.ALERT)
    assert escalates(replace(alert, severity=SignalSeverity.HIGH), SignalSeverity.HIGH)
    assert escalates(replace(alert, severity=SignalSeverity.CRITICAL), SignalSeverity.HIGH)
    assert not escalates(replace(alert, severity=SignalSeverity.MEDIUM), SignalSeverity.HIGH)
    assert not escalates(replace(BASE, severity=SignalSeverity.CRITICAL), SignalSeverity.HIGH)


@pytest.mark.parametrize(
    "text_",
    [
        "rules: [{id: x, reason: r, unknown: 1}]",
        "rules: [{id: X!, reason: r}]",
        "rules: [{id: ok, reason: r, outcome: dropped}]",
    ],
)
def test_bad_suppression_tables_do_not_load(text_: str) -> None:
    with pytest.raises(ValueError, match="validation error"):
        load_suppressions(text_)
