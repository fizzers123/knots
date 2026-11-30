from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_connectors_mock import (
    SCENARIOS,
    FailureMode,
    ScenarioEngine,
    ScenarioResult,
    build_suite,
    demo,
    run_scenario,
)
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, SEC_INC_48213, StepRecord
from vibesoar_contracts.entities import Entity

START = datetime(2026, 10, 27, 7, 31, tzinfo=UTC)


async def test_scenario_creates_the_defender_alert() -> None:
    result = await run_scenario("sec-inc-48213", start=START)
    assert result.ticket_id == "SEC-INC-48213"
    alert = result.alert
    assert alert is not None
    assert alert.id == DEFENDER_ALERT_ID
    assert alert.kind == "alert"
    assert alert.occurred_at == START + timedelta(minutes=8)
    assert alert.entity_ids[0] == demo.LAPTOP
    assert {"user:jmeier", f"ip:{demo.C2_IP}", demo.FILE_ZIP, demo.MAIL_ID} <= set(alert.entity_ids)
    assert alert.payload["computerDnsName"] == demo.LAPTOP_FQDN
    assert alert.payload["severity"] == "High"


async def test_scenario_produces_all_related_data() -> None:
    result = await run_scenario("sec-inc-48213", start=START)
    by_connector = {o.connector_id: o for o in result.outputs}
    kinds = {cid: sorted({e.kind for e in output.events}) for cid, output in by_connector.items()}
    assert kinds["defender-office"] == ["mail.delivered"]
    assert kinds["defender-endpoint"] == ["alert", "device_event", "machine_action"]
    assert kinds["fortigate"] == ["traffic"]
    assert kinds["anyrun"] == ["analysis.completed"]
    assert kinds["entra-id"] == ["risk_detection"]
    assert result.degraded == []
    assert all(o.error is None and o.inventory_count > 0 for o in result.outputs)

    entities = {entity.id: entity for entity in result.entities}
    for required in (
        demo.LAPTOP,
        demo.FILE_SERVER,
        "user:jmeier",
        "user:msteiner",
        f"ip:{demo.C2_IP}",
        f"domain:{demo.C2_DOMAIN}",
        f"domain:{demo.PHISH_DOMAIN}",
        demo.FILE_ZIP,
        demo.FILE_EXE,
        demo.PROCESS_STEALER,
        demo.MAIL_ID,
        demo.RULE_88,
        demo.ZONE_OFFICE,
        demo.ZONE_FINANCE,
        demo.CVE_7ZIP,
        demo.APP_7ZIP,
        demo.SHARE_FINANCE,
        "group:gg-fs-zh01-finance-rw",
    ):
        assert required in entities, required
    laptop = entities[demo.LAPTOP]
    assert {"defender-endpoint", "fortinac", "tenable", "fortigate"} <= set(laptop.sources)
    assert laptop.display_name == "LAPTOP-ZH-0412"
    assert laptop.attributes["isolationState"] == "Isolated"
    rule = entities[demo.RULE_88]
    provenance = rule.attributes["provenance"]
    assert isinstance(provenance, dict)
    assert provenance["requestTicketId"] == "FW-REQ-31402"
    assert entities["user:jmeier"].sources == [
        "active-directory",
        "defender-endpoint",
        "defender-office",
        "entra-id",
    ]
    assert len(result.edges) == len(SEC_INC_48213.edges)
    for edge in result.edges:
        assert edge.from_ in entities
        assert edge.to in entities
    for entity in result.entities:
        Entity.model_validate(entity.model_dump())


async def test_events_are_inside_the_timeline() -> None:
    result = await run_scenario("sec-inc-48213", start=START)
    end = START + SEC_INC_48213.duration
    for output in result.outputs:
        for event in output.events:
            assert START <= event.occurred_at <= end
    assert result.finished_at == end
    assert [s.title for s in result.steps] == [s.title for s in SEC_INC_48213.steps]


async def test_default_start_ends_now() -> None:
    before = datetime.now(UTC)
    result = await run_scenario("sec-inc-48213")
    after = datetime.now(UTC)
    assert before - SEC_INC_48213.duration <= result.started_at <= after
    assert result.finished_at <= after


async def test_replay_is_deterministic() -> None:
    first = await run_scenario("sec-inc-48213", start=START)
    second = await run_scenario("sec-inc-48213", start=START)
    assert [e.id for o in first.outputs for e in o.events] == [
        e.id for o in second.outputs for e in o.events
    ]


async def test_speed_scales_the_waits() -> None:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    seen: list[StepRecord] = []
    result = await run_scenario(
        "sec-inc-48213", speed=60, start=START, sleep=sleep, on_step=seen.append
    )
    assert sum(waits) == pytest.approx(SEC_INC_48213.duration.total_seconds() / 60)
    assert all(w > 0 for w in waits)
    assert len(seen) == len(SEC_INC_48213.steps)
    assert result.speed == 60


async def test_instant_replay_never_sleeps() -> None:
    async def sleep(_seconds: float) -> None:
        raise AssertionError

    await run_scenario("sec-inc-48213", speed=0, start=START, sleep=sleep)


async def test_real_sleep_at_high_speed_finishes_quickly() -> None:
    result = await run_scenario("sec-inc-48213", speed=100_000, start=START)
    assert result.alert is not None


@pytest.mark.parametrize("speed", [-1.0, float("nan"), float("inf")])
def test_invalid_speed_is_refused(speed: float) -> None:
    with pytest.raises(ValueError, match="speed"):
        ScenarioEngine(build_suite(), speed=speed)


async def test_naive_start_is_refused() -> None:
    with pytest.raises(ValueError, match="time zone"):
        await run_scenario("sec-inc-48213", start=datetime(2026, 10, 27))


async def test_unknown_scenario_is_refused() -> None:
    with pytest.raises(KeyError, match="unknown scenario"):
        await run_scenario("sec-inc-00000")
    assert list(SCENARIOS) == ["sec-inc-48213"]


async def test_a_suite_replays_a_scenario_once() -> None:
    suite = build_suite()
    await run_scenario("sec-inc-48213", start=START, suite=suite)
    with pytest.raises(ValueError, match="already exists"):
        await run_scenario("sec-inc-48213", start=START, suite=suite)


async def test_failing_mock_degrades_only_its_output() -> None:
    suite = build_suite()
    suite.tenable.inject_failure(FailureMode.SERVER_ERROR)
    result: ScenarioResult = await run_scenario("sec-inc-48213", start=START, suite=suite)
    assert result.degraded == ["tenable"]
    assert result.alert is not None
    tenable = next(o for o in result.outputs if o.connector_id == "tenable")
    assert tenable.error is not None
    assert "HTTP 500" in tenable.error
    assert demo.CVE_7ZIP not in {e.id for e in result.entities}
    states = {status.id: status.state.value for status in result.connectors}
    assert states["tenable"] == "down"
    assert {s for cid, s in states.items() if cid != "tenable"} == {"ok"}


async def test_defender_outage_loses_the_alert_only() -> None:
    suite = build_suite()
    suite.defender_endpoint.inject_failure(FailureMode.TIMEOUT, hang_seconds=0.01)
    result = await run_scenario("sec-inc-48213", start=START, suite=suite)
    assert result.alert is None
    assert result.degraded == ["defender-endpoint"]
    assert demo.MAIL_ID in {e.id for e in result.entities}
