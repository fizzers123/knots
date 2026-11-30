"""The firewall as seen through the connector SDK (VS-016).

Every call goes through the SDK ``ConnectorRunner`` (timeout, circuit breaker, secret
redaction), and every payload is validated with the models in ``fortigate.py``. The
registry is process wide; the API process registers its firewall connector with
``configure()`` at start-up, tests override ``get_firewall_gateway``.

**The capability switch (NB-042, ND11).** ``inventory()`` reads the rulebase from the
firewall (``legacy``, today) or from ``firewall_policy``'s Gold (``gold``): the records
``capabilities/firewall_policy/gold.ipynb`` keeps in ``gold_records``, read in system scope
like the connector reads the whole firewall. The latest ``capability_switches`` row decides;
without one it is ``legacy``. A gateway built without a Gold store (``gold=None``) never
reads the switch and is ``legacy``. With ``gold`` the inventory is the latest read Gold
holds (``rulebase_reads``): its rules and zones in the read's order, nothing a newer read
no longer had, and the read's rejected items; an empty read is an empty inventory. A
degraded scheduled read of the source answers ``GatewayError`` (503), as an unreachable
firewall does today. See ``README.md``, "Gold".
"""

import dataclasses
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Protocol

import structlog
from pydantic import JsonValue, ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.fortigate import (
    FortiGateAddress,
    FortiGatePolicy,
    FortiGateZone,
    TrafficRow,
    parse_policy,
)
from vibesoar_api.kernel.db import get_engine
from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorRegistry,
    ConnectorRunner,
    ExecutionResult,
    PermanentConnectorError,
    SdkError,
    UnknownActionError,
)
from vibesoar_contracts.capability_data import (
    GoldFirewallRuleRecord,
    RulebaseReadRecord,
    ZoneRecord,
)
from vibesoar_contracts.enums import Capability, EntityKind, RiskClass
from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.scheduled_reads import read_degraded
from vibesoar_layers.datasets import DatasetReader, DatasetRefusedError, PageCursor
from vibesoar_layers.datasets.reader import MAX_PAGE

log = structlog.get_logger(__name__)

DEFAULT_CONNECTOR = "fortigate"
PUSH_OBJECT = "firewall.push_object"
UPDATE_POLICY = "firewall.update_policy"
TRAFFIC_LIMIT = 500


class GatewayError(Exception):
    """A firewall call failed. ``retryable`` is false when the product refused it."""

    def __init__(self, message: str, *, retryable: bool) -> None:
        super().__init__(message)
        self.message = message[:300]
        self.retryable = retryable


@dataclass(frozen=True)
class InventoryPolicy:
    entity_id: str
    display_name: str
    policy: FortiGatePolicy


@dataclass(frozen=True)
class Inventory:
    policies: list[InventoryPolicy]
    zones: list[FortiGateZone]
    rejected: int
    """Items that failed validation and were left out."""


@dataclass(frozen=True)
class Traffic:
    rows: list[TrafficRow]
    truncated: bool


def _wrap(error: Exception) -> GatewayError:
    if isinstance(error, PermanentConnectorError):
        return GatewayError(str(error), retryable=False)
    if isinstance(error, UnknownActionError):
        return GatewayError(f"the firewall connector does not offer {error}", retryable=False)
    return GatewayError(str(error) or type(error).__name__, retryable=True)


GOLD_RULES: Final = "gold.firewall_policy.firewall_rules"
GOLD_ZONES: Final = "gold.firewall_policy.zones"
GOLD_READS: Final = "gold.firewall_policy.rulebase_reads"
GOLD_READER: Final = DatasetReader(
    Capability.FIREWALL_POLICY,
    [DatasetInput(dataset=d) for d in (GOLD_RULES, GOLD_ZONES, GOLD_READS)],
)


@dataclass(frozen=True)
class GoldRulebase:
    """``firewall_policy``'s Gold records of one source."""

    rules: list[GoldFirewallRuleRecord]
    zones: list[ZoneRecord]
    read: RulebaseReadRecord | None
    """The latest read; ``None`` before the first."""
    degraded: bool = False
    """The source's scheduled read is degraded (``vibesoar_db.scheduled_reads``): no
    successful read yet, the latest failed, or the last success is too old."""


class GoldStore(Protocol):
    async def rulebase(self, source: str) -> GoldRulebase | None:
        """The Gold rulebase of ``source`` when ``firewall_policy`` is switched to ``gold``,
        ``None`` when it is ``legacy``."""
        ...


async def _records[M: (GoldFirewallRuleRecord, ZoneRecord, RulebaseReadRecord)](
    session: AsyncSession, dataset: str, model: type[M], source: str
) -> list[M]:
    found: list[M] = []
    after: PageCursor | None = None
    while True:
        page = await GOLD_READER.read_as(session, dataset, model, after=after, limit=MAX_PAGE)
        found.extend(r.record for r in page.records if r.record.source_id == source)
        if page.next is None:
            return found
        after = page.next


async def gold_rulebase(session: AsyncSession, source: str) -> GoldRulebase:
    """The Gold records of ``source`` (the caller's scope applies)."""
    reads = await _records(session, GOLD_READS, RulebaseReadRecord, source)
    return GoldRulebase(
        rules=await _records(session, GOLD_RULES, GoldFirewallRuleRecord, source),
        zones=await _records(session, GOLD_ZONES, ZoneRecord, source),
        read=reads[0] if reads else None,
    )


async def read_rulebase(
    session: AsyncSession, source: str, now: datetime | None = None
) -> GoldRulebase | None:
    """The switch and, with ``gold``, the Gold rulebase of ``source`` with the health of its
    scheduled read (NB-041's rule; schema rejects are not a degradation here, the inventory
    counts them as ``rejected`` as today), in a savepoint of ``session`` scoped to the
    system reader and rolled back (the scope ends with it)."""
    from vibesoar_api.notebooks.switch import latest_switch

    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        switch = await latest_switch(session, Capability.FIREWALL_POLICY)
        if switch is None or switch.mode is not CapabilitySwitchMode.GOLD:
            return None
        row = await session.get(db.ScheduledRead, source)
        found = await gold_rulebase(session, source)
        degraded = read_degraded(row, False, now or datetime.now(UTC))
        return dataclasses.replace(found, degraded=degraded)
    finally:
        await savepoint.rollback()


class StoredGold:
    """The Gold store of the API process: one short session of its own per read."""

    def __init__(self, sessions: Callable[[], AsyncSession]) -> None:
        self._sessions = sessions

    async def rulebase(self, source: str) -> GoldRulebase | None:
        async with self._sessions() as session:
            return await read_rulebase(session, source)


def _policy(rule: GoldFirewallRuleRecord) -> InventoryPolicy:
    """A Gold rule as the gateway's policy. Raises ``pydantic.ValidationError``."""
    provenance: dict[str, JsonValue] | None = None
    if rule.provenance_reported:
        provenance = {
            "requestTicketId": rule.request_ticket_id,
            "businessOwnerId": rule.business_owner_id,
            "technicalOwnerGroupId": rule.technical_owner_group_id,
            "reason": rule.reason,
            "createdAt": None if rule.created_at is None else rule.created_at.isoformat(),
        }
    policy = FortiGatePolicy.model_validate(
        {
            "policyid": rule.policy_id,
            "name": rule.name,
            "srcintf": [{"name": n} for n in rule.source_interfaces],
            "dstintf": [{"name": n} for n in rule.destination_interfaces],
            "srcaddr": [{"name": a} for a in rule.source_addresses],
            "dstaddr": [{"name": a} for a in rule.destination_addresses],
            "service": [{"name": s} for s in rule.services],
            "action": rule.action.value,
            "status": "enable" if rule.enabled else "disable",
            "comments": rule.comments,
            "hitCount": rule.hit_count,
            "lastHit": None if rule.last_hit_at is None else rule.last_hit_at.isoformat(),
            "firewall": rule.firewall,
            "provenance": provenance,
        }
    )
    return InventoryPolicy(rule.rule_id, rule.display_name, policy)


def inventory_of(found: GoldRulebase) -> Inventory:
    """The inventory of the latest read Gold holds: its rules and zones in the read's
    order, nothing another read had, and the read's rejected items (a Gold record the
    gateway's models refuse counts too). Before the first read it is empty."""
    read = found.read
    if read is None:
        return Inventory(policies=[], zones=[], rejected=0)
    rejected = read.rejected
    policies: list[InventoryPolicy] = []
    rules = [r for r in found.rules if r.seen_at == read.observed_at]
    for rule in sorted(rules, key=lambda r: (r.position, r.rule_id)):
        try:
            policies.append(_policy(rule))
        except ValidationError:
            rejected += 1
    zones: list[FortiGateZone] = []
    latest = [z for z in found.zones if z.seen_at == read.observed_at]
    for zone in sorted(latest, key=lambda z: (z.position or 0, z.zone_id)):
        try:
            zones.append(
                FortiGateZone.model_validate(
                    {
                        "entityId": zone.zone_id,
                        "displayName": zone.display_name,
                        "network": zone.network,
                    }
                )
            )
        except ValidationError:
            rejected += 1
    return Inventory(policies=policies, zones=zones, rejected=rejected)


class FirewallGateway:
    def __init__(
        self,
        registry: ConnectorRegistry,
        connector_id: str = DEFAULT_CONNECTOR,
        *,
        gold: GoldStore | None = None,
    ) -> None:
        self.registry = registry
        self.connector_id = connector_id
        self.gold = gold

    def _runner(self) -> ConnectorRunner:
        try:
            return self.registry.runner(self.connector_id)
        except SdkError:
            msg = f"firewall connector {self.connector_id} is not configured"
            raise GatewayError(msg, retryable=True) from None

    async def inventory(self) -> Inventory:
        """The rulebase, from Gold when the switch says so, else from the firewall.

        A degraded scheduled read of Gold answers as today when the firewall does not
        answer: the import cannot read it.
        """
        if self.gold is not None:
            try:
                found = await self.gold.rulebase(self.connector_id)
            except (SQLAlchemyError, DatasetRefusedError) as error:
                log.warning("firewall_gold_unreadable", error=type(error).__name__)
                msg = "the firewall's Gold records could not be read"
                raise GatewayError(msg, retryable=True) from None
            if found is not None and found.degraded:
                raise GatewayError("the firewall's scheduled read is degraded", retryable=True)
            if found is not None:
                return inventory_of(found)
        try:
            items = await self._runner().fetch_inventory()
        except (ConnectorError, SdkError) as error:
            raise _wrap(error) from None
        policies: list[InventoryPolicy] = []
        zones: list[FortiGateZone] = []
        rejected = 0
        for item in items:
            try:
                if item.kind is EntityKind.FIREWALL_RULE:
                    policy = parse_policy(item.attributes)
                    policies.append(InventoryPolicy(item.entity_id, item.display_name, policy))
                elif item.kind is EntityKind.ZONE:
                    zones.append(
                        FortiGateZone.model_validate(
                            {
                                "entityId": item.entity_id,
                                "displayName": item.display_name,
                                "network": item.attributes.get("network"),
                            }
                        )
                    )
            except ValidationError:
                rejected += 1
        return Inventory(policies=policies, zones=zones, rejected=rejected)

    async def _query(self, kind: str, params: Mapping[str, JsonValue]) -> tuple[list[object], bool]:
        try:
            result = await self._runner().query(kind, params)
        except (ConnectorError, SdkError) as error:
            raise _wrap(error) from None
        return list(result.items), result.truncated

    async def addresses(self) -> list[FortiGateAddress]:
        items, _ = await self._query("address_objects", {})
        try:
            return [FortiGateAddress.model_validate(i) for i in items]
        except ValidationError:
            raise GatewayError(
                "invalid address objects from the firewall", retryable=True
            ) from None

    async def traffic(self, limit: int = TRAFFIC_LIMIT) -> Traffic:
        items, truncated = await self._query("traffic_log", {"limit": limit})
        rows: list[TrafficRow] = []
        for item in items:
            try:
                rows.append(TrafficRow.model_validate(item))
            except ValidationError:
                continue
        return Traffic(rows=rows, truncated=truncated or len(items) >= limit)

    async def policy(self, rule_id: str) -> FortiGatePolicy:
        items, _ = await self._query("policy", {"ruleId": rule_id})
        if len(items) != 1:
            raise GatewayError(f"policy {rule_id} not found on the firewall", retryable=False)
        try:
            return FortiGatePolicy.model_validate(items[0])
        except ValidationError:
            raise GatewayError("invalid policy from the firewall", retryable=True) from None

    async def matching(self, source_ip: str, destination_ip: str, port: int | None) -> list[str]:
        """Rule entity ids that match the flow, in policy order."""
        params: dict[str, JsonValue] = {"srcIp": source_ip, "dstIp": destination_ip}
        if port is not None:
            params["port"] = port
        items, _ = await self._query("policies_matching", params)
        ids: list[str] = []
        for item in items:
            if isinstance(item, dict):
                entity_id = item.get("entityId")
                if isinstance(entity_id, str):
                    ids.append(entity_id)
        return ids

    def risk_class(self, action_id: str) -> RiskClass:
        """Risk class of a catalog action, ``high`` for actions the catalog lacks."""
        try:
            return self.registry.catalog.get(action_id).risk_class
        except SdkError:
            return RiskClass.HIGH

    async def execute(
        self,
        action_id: str,
        params: Mapping[str, JsonValue],
        *,
        dry_run: bool,
        idempotency_key: str,
    ) -> ExecutionResult:
        try:
            spec, runner = self.registry.runner_for_action(action_id)
            if spec.connector_id != self.connector_id:
                msg = f"{action_id} is not an action of {self.connector_id}"
                raise GatewayError(msg, retryable=False)
            parsed = spec.parse_params(params)
            return await runner.execute(
                spec, parsed, dry_run=dry_run, idempotency_key=idempotency_key
            )
        except (ConnectorError, SdkError) as error:
            raise _wrap(error) from None


_registry = ConnectorRegistry()


def configure(registry: ConnectorRegistry) -> None:
    """Use ``registry`` for the firewall in this process (call it at start-up)."""
    global _registry
    _registry = registry


def _gold_session() -> AsyncSession:
    return AsyncSession(get_engine(), expire_on_commit=False)


def get_firewall_gateway() -> FirewallGateway:
    """FastAPI dependency. Override it in tests."""
    return FirewallGateway(_registry, gold=StoredGold(_gold_session))
