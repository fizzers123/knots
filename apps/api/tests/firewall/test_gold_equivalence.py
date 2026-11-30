"""NB-042: the firewall gateway's ``inventory()`` with ``firewall_policy`` switched to
``legacy`` and to ``gold``, on the demo world (the FortiGate mock of ``conftest.py``).

The Gold side is the pipeline KNOTS runs: today's ``fetch_inventory()`` items sealed as the
``cmdb_firewall_policy`` read of ``bronze-fortigate`` (ND2, ND3), ``silver-fortigate.ipynb``
on them, ``gold.ipynb`` on its Silver records, the Gold records written to ``gold_records``
of the scratch database by the Gold writer (NB-013, ``latest_wins`` as the Gold runtime
commits), and the switch row with its evidence. The gateway then reads Gold through
``read_rulebase`` exactly as in production (system scope, the switch, the typed reader).
:class:`SessionGold` refreshes Gold from the mock before each read, as a Gold runtime that
is current would have it; a failed read keeps the last Gold state (NFR-12).

**What differs is never adjusted** (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md`` section 0):
every test here asserts the acceptance criterion as written. The Gold contract carries what
the gateway's ``Inventory`` shows (NB-042's ``[CONTRACT]`` commits: the item's display name,
interface and firewall names as sent, the provenance with its ``createdAt``, the place in the
read, the latest read with its rejected items).

The second half runs every HTTP test of ``test_import``, ``test_changes``,
``test_recertification`` and ``test_simple`` unchanged with the gateway switched to
``gold`` (the module's ``app`` fixture).
"""

import functools
import inspect
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest
from fastapi import FastAPI
from knots.testing import Flow, sealed_item
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall import FirewallGateway, get_firewall_gateway
from vibesoar_api.firewall.gateway import GatewayError, GoldRulebase, Inventory, read_rulebase
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk import ConnectorError, ConnectorRegistry, InventoryItem, SdkError
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus, NotebookMeta
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_layers.datasets import RecordWrite, RecordWriter

from . import test_changes, test_import, test_recertification, test_simple
from .conftest import FW_REQ, NOW, RULE_88, Caller, imported

ROOT: Final = Path(__file__).resolve().parents[4]
FOLDER: Final = ROOT / "capabilities" / "firewall_policy"
SILVER: Final = Flow.load(FOLDER / "silver/silver-fortigate.ipynb")
GOLD: Final = Flow.load(FOLDER / "gold/gold.ipynb")
GOLD_ID: Final = "firewall_policy/gold"
SOURCE: Final = "fortigate"
INVENTORY_READ: Final = "cmdb_firewall_policy"
JUSTIFICATION: Final = "NB-042 equivalence test of the firewall gateway on Gold"


def _gold_meta() -> NotebookMeta:
    raw = json.loads((FOLDER / "gold/gold.ipynb").read_text(encoding="utf-8"))
    return NotebookMeta.model_validate(raw["metadata"]["knots"])


WRITER: Final = RecordWriter.for_notebook(GOLD_ID, 1, _gold_meta())


SilverState = dict[tuple[str, str], dict[str, JsonValue]]
"""The Silver store of the test: one record per dataset and key, the latest read's."""


def silver_read(items: list[InventoryItem], observed_at: datetime, silver: SilverState) -> None:
    """One scheduled inventory read made at ``observed_at``, sealed as the broker does and
    run through ``silver-fortigate`` with ``read: inventory`` (the Silver runtime's
    parameters), its records upserted into ``silver`` by key as the Silver store does."""
    sealed = []
    for item in items:
        record: dict[str, JsonValue] = item.model_dump(mode="json", by_alias=True)
        sealed.append(sealed_item(record, request=INVENTORY_READ, record=record, source=SOURCE))
    result = SILVER.run(
        inputs={f"bronze.{SOURCE}": sealed},
        parameters={"observed_at": observed_at.isoformat(), "read": "inventory"},
    )
    assert result.refused == []
    for written in result.written:
        if written.dataset == "silver.inventory":
            silver[(written.dataset, str(written.record["entityId"]))] = dict(written.record)
        elif written.dataset == "silver.inventory_reads":
            silver[(written.dataset, SOURCE)] = dict(written.record)


def gold_written(silver: SilverState, observed_at: datetime) -> list[RecordWrite]:
    """One Gold tick over the Silver store (the window holds every read of the test)."""
    by_dataset = {
        name: [r for (dataset, _), r in sorted(silver.items()) if dataset == name]
        for name in ("silver.inventory", "silver.inventory_reads")
    }
    gold = GOLD.run(
        inputs={
            "silver.inventory@fortigate": by_dataset["silver.inventory"],
            "silver.inventory_reads@fortigate": by_dataset["silver.inventory_reads"],
            "silver.nac_observations@fortinac": [],
        }
    )
    assert gold.refused == []
    return [RecordWrite(w.dataset, w.record, observed_at=observed_at) for w in gold.written]


async def _system_scope(session: AsyncSession, on: bool) -> None:
    value = "on" if on else ""
    await session.execute(
        text("SELECT set_config('vibesoar.system_scope', :v, true)"), {"v": value}
    )


async def store_gold(session: AsyncSession, writes: list[RecordWrite]) -> None:
    """Commit one Gold tick as the runtime does (system scope, latest wins)."""
    prepared, refused = WRITER.prepare_all(writes)
    assert refused == []
    await _system_scope(session, True)
    try:
        await WRITER.write(session, prepared, latest_wins=True)
    finally:
        await _system_scope(session, False)


async def switch(
    session: AsyncSession, mode: CapabilitySwitchMode, at: datetime | None = None
) -> None:
    """A switch row of ``firewall_policy``; to ``gold`` with a passing run of another
    person as its evidence (``capability_switches_check``)."""
    now = datetime.now(UTC)
    run_id: uuid.UUID | None = None
    if mode is CapabilitySwitchMode.GOLD:
        run_id = uuid.uuid4()
        session.add(
            db.GoldEquivalenceRunRow(
                id=run_id,
                capability=Capability.FIREWALL_POLICY,
                gold_version=1,
                requested_by="aweber",
                justification=JUSTIFICATION,
                started_at=now - timedelta(hours=2),
                ended_at=now - timedelta(hours=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["firewall-inventory"],
                compared=1,
                differing=0,
                differing_consumers=[],
            )
        )
        await session.flush()
    await switches.add_recorded(
        session,
        db.CapabilitySwitchRow(
            id=uuid.uuid4(),
            capability=Capability.FIREWALL_POLICY,
            mode=mode,
            gold_version=1 if run_id is not None else None,
            equivalence_run_id=run_id,
            justification=JUSTIFICATION,
            switched_by="tadmin",
            switched_at=at or now - timedelta(minutes=30),
        ),
    )
    await session.flush()


async def scheduled_read(session: AsyncSession, *, failed: bool = False) -> None:
    """The scheduled read's attempt as the Gold runtime records it (``scheduled_reads``,
    NB-041), made now: the gateway's view of the source's health."""
    now = datetime.now(UTC)
    await _system_scope(session, True)
    try:
        row = await session.get(db.ScheduledRead, SOURCE)
        if row is None:
            row = db.ScheduledRead(source_id=SOURCE, every_seconds=900, started_at=now)
            session.add(row)
        row.started_at, row.status = now, "failed" if failed else "succeeded"
        row.code = "unavailable" if failed else None
        if not failed:
            row.succeeded_at = now
        await session.flush()
    finally:
        await _system_scope(session, False)


class SessionGold:
    """The gateway's Gold store on the test's session. Before each read it makes the
    scheduled read a current Gold runtime would have made (``live``): the firewall's
    inventory through Silver into Gold, and the attempt into ``scheduled_reads``.

    ``at`` is when the next scheduled inventory read is made (its Silver ``observedAt``).
    A failed read is recorded as a failed attempt, and Gold keeps its last state.
    """

    def __init__(self, session: AsyncSession, registry: ConnectorRegistry) -> None:
        self.session = session
        self.registry = registry
        self.reads = 0
        self.live = True
        self.at = NOW
        self.silver: SilverState = {}

    async def refresh(self) -> None:
        try:
            items = await self.registry.runner(SOURCE).fetch_inventory()
        except (ConnectorError, SdkError):
            await scheduled_read(self.session, failed=True)
            return
        silver_read(items, self.at, self.silver)
        await store_gold(self.session, gold_written(self.silver, self.at))
        await scheduled_read(self.session)

    async def rulebase(self, source: str) -> GoldRulebase | None:
        self.reads += 1
        if self.live:
            await self.refresh()
        return await read_rulebase(self.session, source)


async def legacy(registry: ConnectorRegistry) -> Inventory:
    return await FirewallGateway(registry).inventory()


async def gold(session: AsyncSession, registry: ConnectorRegistry) -> Inventory:
    return await FirewallGateway(registry, gold=SessionGold(session, registry)).inventory()


async def test_legacy_reads_the_firewall_and_not_gold(
    session: AsyncSession, registry: ConnectorRegistry
) -> None:
    """Gold is there, the switch is not."""
    store = SessionGold(session, registry)
    await store.refresh()
    found = await FirewallGateway(registry, gold=store).inventory()
    assert found == await legacy(registry)
    assert store.reads == 1


async def test_a_switch_back_to_legacy_reads_the_firewall_again(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    now = datetime.now(UTC)
    await switch(session, CapabilitySwitchMode.GOLD, now - timedelta(minutes=20))
    await switch(session, CapabilitySwitchMode.LEGACY, now - timedelta(minutes=10))
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    gateway = FirewallGateway(registry, gold=SessionGold(session, registry))
    with pytest.raises(GatewayError) as raised:
        await gateway.inventory()
    assert raised.value.retryable


async def test_with_gold_the_gateway_never_reads_the_firewall_inventory(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    """No new scheduled read is made after the first: the last one is current."""
    await switch(session, CapabilitySwitchMode.GOLD)
    store = SessionGold(session, registry)
    await store.refresh()
    store.live = False
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    found = await FirewallGateway(registry, gold=store).inventory()
    assert RULE_88 in {p.entity_id for p in found.policies}


async def test_the_inventory_is_identical(
    session: AsyncSession, registry: ConnectorRegistry
) -> None:
    await switch(session, CapabilitySwitchMode.GOLD)
    before, after = await legacy(registry), await gold(session, registry)
    assert after == before
    assert [p.entity_id for p in after.policies] == [
        "firewall_rule:fw-zh-01-2",
        "firewall_rule:fw-zh-01-12",
        "firewall_rule:fw-zh-01-40",
        RULE_88,
    ]
    assert [z.entity_id for z in after.zones] == [
        "zone:office-clients",
        "zone:srv-finance",
        "zone:dmz-proxy",
        "zone:internet",
    ]
    assert after.rejected == 0


async def test_the_policies_and_zones_are_identical_field_for_field(
    session: AsyncSession, registry: ConnectorRegistry
) -> None:
    await switch(session, CapabilitySwitchMode.GOLD)
    before, after = await legacy(registry), await gold(session, registry)
    assert after.policies == before.policies
    assert after.zones == before.zones
    rule_88 = next(p for p in after.policies if p.entity_id == RULE_88)
    assert rule_88.display_name == "fw-zh-01 #88"
    assert [n.name for n in rule_88.policy.srcintf] == ["Office-Clients"]
    provenance = rule_88.policy.provenance
    assert provenance is not None
    assert (provenance.request_ticket_id, provenance.created_at) == (
        FW_REQ,
        datetime(2022, 3, 14, 9, 12, tzinfo=UTC),
    )


async def test_the_rejected_count_is_identical_with_malformed_items(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    rule = dict(fortigate.policies[RULE_88])
    fortigate.policies["firewall_rule:fw-zh-01-9003"] = {
        **rule,
        "policyid": 9003,
        "action": "allow",
    }
    fortigate.policies["firewall_rule:fw-zh-01-9004"] = {**rule, "policyid": 9004, "srcintf": []}
    fortigate.zone_networks[demo.ZONE_INTERNET] = "n" * 44
    fortigate.hits.update({"firewall_rule:fw-zh-01-9003": 0, "firewall_rule:fw-zh-01-9004": 0})
    await switch(session, CapabilitySwitchMode.GOLD)
    before = await legacy(registry)
    assert before.rejected == 3
    assert await gold(session, registry) == before


async def test_a_rule_removed_between_two_reads_leaves_the_inventory(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    await switch(session, CapabilitySwitchMode.GOLD)
    store = SessionGold(session, registry)
    gateway = FirewallGateway(registry, gold=store)
    first = await gateway.inventory()
    assert "firewall_rule:fw-zh-01-40" in {p.entity_id for p in first.policies}
    del fortigate.policies["firewall_rule:fw-zh-01-40"]
    del fortigate.zone_networks["zone:internet"]
    store.at = NOW + timedelta(minutes=15)
    second = await gateway.inventory()
    assert second == await legacy(registry)
    assert "firewall_rule:fw-zh-01-40" not in {p.entity_id for p in second.policies}
    assert "zone:internet" not in {z.entity_id for z in second.zones}


async def test_a_mixed_case_firewall_name_is_kept_as_the_product_sends_it(
    session: AsyncSession, registry: ConnectorRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo, "FIREWALL_NAME", "FW-Zh-01")
    await switch(session, CapabilitySwitchMode.GOLD)
    before, after = await legacy(registry), await gold(session, registry)
    assert {p.policy.firewall for p in before.policies} == {"FW-Zh-01"}
    assert after == before


async def test_an_empty_first_read_is_an_empty_inventory_as_in_legacy(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    fortigate.policies.clear()
    fortigate.zone_networks.clear()
    await switch(session, CapabilitySwitchMode.GOLD)
    before = await legacy(registry)
    assert before == Inventory(policies=[], zones=[], rejected=0)
    assert await gold(session, registry) == before


async def test_an_empty_read_after_a_full_one_is_an_empty_inventory(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    await switch(session, CapabilitySwitchMode.GOLD)
    store = SessionGold(session, registry)
    gateway = FirewallGateway(registry, gold=store)
    assert RULE_88 in {p.entity_id for p in (await gateway.inventory()).policies}
    fortigate.policies.clear()
    fortigate.zone_networks.clear()
    store.at = NOW + timedelta(minutes=15)
    found = await gateway.inventory()
    assert found == await legacy(registry) == Inventory(policies=[], zones=[], rejected=0)


async def test_a_full_read_after_an_empty_one_is_the_full_rulebase_again(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    await switch(session, CapabilitySwitchMode.GOLD)
    store = SessionGold(session, registry)
    gateway = FirewallGateway(registry, gold=store)
    policies, zones = dict(fortigate.policies), dict(fortigate.zone_networks)
    fortigate.policies.clear()
    fortigate.zone_networks.clear()
    assert await gateway.inventory() == Inventory(policies=[], zones=[], rejected=0)
    fortigate.policies.update(policies)
    fortigate.zone_networks.update(zones)
    store.at = NOW + timedelta(minutes=15)
    found = await gateway.inventory()
    assert found == await legacy(registry)
    assert RULE_88 in {p.entity_id for p in found.policies}


async def test_a_degraded_scheduled_read_answers_like_an_unreachable_firewall(
    session: AsyncSession, registry: ConnectorRegistry, fortigate: FortiGateMock
) -> None:
    """No successful read yet, the latest read failed, or the last success is older than
    three intervals: 503 as legacy answers when the firewall does not."""
    await switch(session, CapabilitySwitchMode.GOLD)
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    with pytest.raises(GatewayError) as legacy_error:
        await legacy(registry)
    store = SessionGold(session, registry)
    gateway = FirewallGateway(registry, gold=store)
    with pytest.raises(GatewayError) as first_read_failed:
        await gateway.inventory()
    assert first_read_failed.value.retryable == legacy_error.value.retryable is True
    fortigate.clear_failure()
    assert (await gateway.inventory()).policies, "a successful read: Gold again"
    store.live = False
    found = await read_rulebase(session, SOURCE, now=datetime.now(UTC) + timedelta(hours=1))
    assert found is not None
    assert found.degraded, "stale: three intervals of 900 s have passed"
    fortigate.inject_failure(FailureMode.UNREACHABLE)
    store.live = True
    with pytest.raises(GatewayError):
        await gateway.inventory()


def _app(session: AsyncSession, caller: Caller, gateway: FirewallGateway) -> FastAPI:
    """``conftest.app`` with ``gateway``."""
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        if savepoint.is_active:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_firewall_gateway] = lambda: gateway
    return application


async def _rule_88(
    session: AsyncSession, caller: Caller, gateway: FirewallGateway
) -> dict[str, JsonValue]:
    """Rule #88 as ``getFirewallRule`` shows it after a first import, then rolled back."""
    outer = await session.begin_nested()
    try:
        transport = httpx.ASGITransport(app=_app(session, caller, gateway))
        async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
            await imported(http, caller)
            response = await http.get(f"/firewall/rules/{RULE_88}")
            assert response.status_code == 200, response.text
            body: dict[str, JsonValue] = response.json()
            return body
    finally:
        await outer.rollback()


async def _both(
    session: AsyncSession, caller: Caller, registry: ConnectorRegistry
) -> tuple[dict[str, JsonValue], dict[str, JsonValue]]:
    before = await _rule_88(session, caller, FirewallGateway(registry))
    await switch(session, CapabilitySwitchMode.GOLD)
    after = await _rule_88(
        session, caller, FirewallGateway(registry, gold=SessionGold(session, registry))
    )
    return before, after


async def test_rule_88_links_to_its_request_in_gold_as_in_legacy(
    session: AsyncSession, caller: Caller, registry: ConnectorRegistry
) -> None:
    before, after = await _both(session, caller, registry)
    link = ("requestTicketId", "businessOwnerId", "technicalOwnerGroupId", "reason")
    for found in (before, after):
        provenance = found["provenance"]
        assert isinstance(provenance, dict)
        assert provenance["requestTicketId"] == FW_REQ
        assert found["orphaned"] is False
    old, new = before["provenance"], after["provenance"]
    assert isinstance(old, dict)
    assert isinstance(new, dict)
    assert {k: new[k] for k in link} == {k: old[k] for k in link}
    for field in ("rule", "firewall", "hitCount", "hits90d", "orphaned"):
        assert after[field] == before[field], field


async def test_rule_88_provenance_is_identical(
    session: AsyncSession, caller: Caller, registry: ConnectorRegistry
) -> None:
    before, after = await _both(session, caller, registry)
    assert after["provenance"] == before["provenance"]


@pytest.fixture
async def app(session: AsyncSession, caller: Caller, registry: ConnectorRegistry) -> FastAPI:
    """``conftest.app`` with ``firewall_policy`` switched to ``gold``."""
    await switch(session, CapabilitySwitchMode.GOLD)
    return _app(session, caller, FirewallGateway(registry, gold=SessionGold(session, registry)))


def _under_gold[**P](test: Callable[P, Awaitable[None]]) -> Callable[P, Awaitable[None]]:
    """``test`` again under its own fixtures (``functools.wraps``: its signature and marks)."""

    @functools.wraps(test)
    async def run(*args: P.args, **kwargs: P.kwargs) -> None:
        await test(*args, **kwargs)

    return run


for _module in (test_import, test_changes, test_recertification, test_simple):
    _short = _module.__name__.rsplit(".", 1)[-1].removeprefix("test_")
    for _name, _test in list(vars(_module).items()):
        if (
            _name.startswith("test_")
            and inspect.iscoroutinefunction(_test)
            and "client" in inspect.signature(_test).parameters
        ):
            globals()[f"test_gold_{_short}__{_name.removeprefix('test_')}"] = _under_gold(_test)
