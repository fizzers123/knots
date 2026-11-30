"""getTicketLineage: signals with their Bronze state, alerts, decisions with their
versions and inputs, context sections; ids and versions only, under row level security."""

from datetime import timedelta

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import BronzeState, Lineage, LineageSignal

from .conftest import (
    ALERT_KEY,
    CID_INCIDENT,
    CID_REF,
    COMMIT,
    HR_VALUE,
    INCIDENT,
    LEAK_TITLE,
    LEAK_VALUE,
    NOW,
    Caller,
    by_key,
    outbox,
)

NEVER = (LEAK_TITLE, LEAK_VALUE, HR_VALUE, "192.0.2.45", "203.0.113.47", COMMIT)
"""Payload values, the title, the section message and data, and the commit: none of them
is a lineage field."""
VALUE_KEYS = frozenset(
    {"payload", "title", "message", "data", "entityIds", "transportId", "commitSha"}
)


async def _lineage(client: httpx.AsyncClient, ticket_id: str = INCIDENT) -> Lineage:
    response = await client.get(f"/tickets/{ticket_id}/lineage")
    assert response.status_code == 200, response.text
    return Lineage.model_validate(response.json())


def _signal(found: Lineage, key: str) -> LineageSignal:
    return next(s for s in found.signals if s.signal_id == by_key(key).id)


async def test_every_signal_shows_its_bronze_state(client: httpx.AsyncClient) -> None:
    found = await _lineage(client)
    linked = {"sealed", "fresh", "history", "expired", "kept", "tampered", "dropped", "dlp"}
    assert {s.signal_id for s in found.signals} == {by_key(k).id for k in linked}
    states = {k: _signal(found, k).bronze.state for k in linked}
    assert states == {
        "sealed": BronzeState.SEALED,
        "fresh": BronzeState.RECORDED,
        "history": BronzeState.NOT_RECORDED,
        "expired": BronzeState.EXPIRED_BEFORE_LINK,
        "kept": BronzeState.RETAINED,
        "tampered": BronzeState.RECORDED,
        "dropped": BronzeState.RECORDED,
        "dlp": BronzeState.RECORDED,
    }
    fresh = _signal(found, "fresh").bronze
    assert fresh.retained_until == by_key("fresh").received_at + timedelta(days=14)
    assert _signal(found, "kept").bronze.retained_until is None
    assert _signal(found, "history").bronze.item is None


async def test_signals_carry_their_flow_version_and_alerts_their_bronze_item(
    client: httpx.AsyncClient,
) -> None:
    """The "fresh" signal came from the Python normaliser: no flow, no flow version."""
    found = await _lineage(client)
    sealed = _signal(found, "sealed")
    assert (sealed.flow_id, sealed.flow_version, sealed.reprocessed) == ("defender-xdr", 3, False)
    assert sealed.flow_run_id is not None
    assert sealed.bronze.item is not None
    assert sealed.bronze.item.flow_version == 3
    fresh = _signal(found, "fresh")
    assert (fresh.flow_id, fresh.flow_version) == (None, None)
    assert [a.alert_key for a in found.alerts] == [ALERT_KEY]
    assert found.alerts[0].bronze.state is BronzeState.SEALED


async def test_decisions_with_their_version_or_fallback_and_inputs(
    client: httpx.AsyncClient,
) -> None:
    found = await _lineage(client)
    flow, fallback = found.decisions
    assert (flow.flow_id, flow.flow_version, flow.fallback_reason) == (
        "simple-incident-triage",
        2,
        None,
    )
    assert flow.input_refs == [f"ticket:{INCIDENT}", "device:laptop-zh-0412", "user:jmeier"]
    assert fallback.flow_id is None
    assert fallback.fallback_reason is not None
    assert fallback.input_refs == [f"signal:{by_key('sealed').id}"]
    assert [(c.kind.value, c.source, c.connector_version) for c in found.context] == [
        ("endpoint", "defender-xdr", None)
    ]
    assert found.generated_at == NOW


async def test_the_raw_button_only_for_the_raw_roles_and_cleared_items(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Not the dlp signal: its source's ceiling is cid."""
    found = await _lineage(client)
    viewable = {s.signal_id for s in found.signals if s.raw_viewable}
    expected = {"sealed", "fresh", "kept", "tampered", "dropped"}
    assert viewable == {by_key(k).id for k in expected}
    for who in ("aweber", "slead"):
        caller.use(who)
        assert not any(s.raw_viewable for s in (await _lineage(client)).signals), who


def _walk(value: JsonValue, path: str = "") -> list[tuple[str, str]]:
    if isinstance(value, dict):
        found: list[tuple[str, str]] = []
        for key, child in value.items():
            assert key not in VALUE_KEYS, f"{path}.{key}"
            found.extend(_walk(child, f"{path}.{key}"))
        return found
    if isinstance(value, list):
        return [pair for i, child in enumerate(value) for pair in _walk(child, f"{path}.{i}")]
    return [(path, value)] if isinstance(value, str) else []


@pytest.mark.parametrize("who", ["rkeller", "skaufmann", "aweber", "slead"])
async def test_no_field_carries_a_payload_or_a_title(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    caller.use(who)
    for ticket_id in (INCIDENT, CID_INCIDENT):
        response = await client.get(f"/tickets/{ticket_id}/lineage")
        if response.status_code == 404:
            continue
        assert response.status_code == 200
        for path, value in _walk(response.json()):
            for never in NEVER:
                assert never not in value, (who, path)


@pytest.mark.parametrize("who", ["jmeier", "lmeier", "tadmin"])
async def test_who_cannot_read_the_work_item_gets_404(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    caller.use(who)
    assert (await client.get(f"/tickets/{INCIDENT}/lineage")).status_code == 404
    assert (await client.get("/tickets/SEC-INC-99999/lineage")).status_code == 404


async def test_signals_above_the_clearance_stay_hidden(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller works in the cid work item's team but is cleared confidential: she reads it
    masked (bug 5), without its cid signal and without the input refs."""
    caller.use("rkeller")
    masked = await _lineage(client, CID_INCIDENT)
    assert masked.signals == []
    assert [d.input_refs for d in masked.decisions] == [[]]
    caller.use("skaufmann")
    found = await _lineage(client, CID_INCIDENT)
    assert [s.signal_id for s in found.signals] == [by_key("cid").id]
    assert found.decisions[0].input_refs == [f"ticket:{CID_INCIDENT}", CID_REF]


async def test_a_reader_without_cid_reveal_gets_no_input_refs_and_the_read_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Internal audit (aweber) reads the cid work item, never unmasked."""
    caller.use("aweber")
    found = await _lineage(client, CID_INCIDENT)
    assert [d.input_refs for d in found.decisions] == [[]]
    reads = [e for e in await outbox(session, "ticket.read") if e.aggregate_id == CID_INCIDENT]
    assert len(reads) == 1
    assert reads[0].actor_id == "aweber"
