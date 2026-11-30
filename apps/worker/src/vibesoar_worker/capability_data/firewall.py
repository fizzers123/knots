"""The equivalence consumer of ``firewall_policy`` (NB-042): the firewall gateway's
``inventory()``, today's way and from Gold, for the switch's evidence (ND11).

- **legacy:** ``vibesoar_api.firewall.gateway.FirewallGateway(registry).inventory()``, the
  firewall's own inventory read through the worker's connector registry (the action
  engine's, ``actions.runtime.build_registry``), as the API's import reads it today;
- **gold:** the same ``Inventory`` from the run's Gold view (``firewall_rules``, ``zones``,
  ``rulebase_reads``; the stored Gold of the PROD version or a TEST candidate's tick),
  through the gateway's own ``inventory_of``.

Both give the outputs by key: every policy (``policy:<entity id>``) with its place, display
name and the parsed policy; every zone (``zone:<entity id>``) with its place; and the
read's ``rejected`` count. The run compares them field by field.

**Registration is a function, never an import side effect** (NB-043 found the import cycle
``capability_data`` → ``kernels``/``flows`` → ``enrichment`` → ``inventory``): the task's
hook (``tasks.REGISTRATIONS``) calls :func:`register_firewall_inventory` before a run. The
gateway is imported only when a run computes it.
"""

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Final

from pydantic import JsonValue

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.capability_data import (
    GoldFirewallRuleRecord,
    RulebaseReadRecord,
    ZoneRecord,
)
from vibesoar_contracts.enums import Capability
from vibesoar_worker.capability_data.equivalence import (
    Consumer,
    EquivalenceContext,
    Outputs,
    register,
)

if TYPE_CHECKING:
    from vibesoar_api.firewall.gateway import Inventory

CONSUMER: Final = "firewall-inventory"
SOURCE: Final = "fortigate"

type RegistryFactory = Callable[[], Awaitable[ConnectorRegistry]]


async def _default_registry() -> ConnectorRegistry:
    from vibesoar_worker.actions.runtime import build_registry

    return await build_registry()


_registry: RegistryFactory = _default_registry


def configure(factory: RegistryFactory | None) -> None:
    """The registry the legacy side reads the firewall through; ``None``: the default."""
    global _registry
    _registry = factory if factory is not None else _default_registry


def outputs(found: "Inventory") -> Outputs:
    """The gateway's inventory as outputs by key (JSON objects)."""
    out: dict[str, dict[str, JsonValue]] = {}
    for position, item in enumerate(found.policies):
        out[f"policy:{item.entity_id}"] = {
            "position": position,
            "displayName": item.display_name,
            "policy": item.policy.model_dump(mode="json", by_alias=True),
        }
    for position, zone in enumerate(found.zones):
        out[f"zone:{zone.entity_id}"] = {
            "position": position,
            **zone.model_dump(mode="json", by_alias=True),
        }
    out["rejected"] = {"count": found.rejected}
    return out


async def legacy(context: EquivalenceContext) -> Outputs:
    from vibesoar_api.firewall.gateway import FirewallGateway

    del context
    return outputs(await FirewallGateway(await _registry(), SOURCE).inventory())


async def gold(context: EquivalenceContext) -> Outputs:
    from vibesoar_api.firewall.gateway import GoldRulebase, inventory_of

    view = context.gold
    rules = [
        r
        for r in await view.records("firewall_rules")
        if isinstance(r, GoldFirewallRuleRecord) and r.source_id == SOURCE
    ]
    zones = [
        z
        for z in await view.records("zones")
        if isinstance(z, ZoneRecord) and z.source_id == SOURCE
    ]
    reads = [
        r
        for r in await view.records("rulebase_reads")
        if isinstance(r, RulebaseReadRecord) and r.source_id == SOURCE
    ]
    found = GoldRulebase(rules=rules, zones=zones, read=reads[0] if reads else None)
    return outputs(inventory_of(found))


def register_firewall_inventory() -> Consumer:
    """Register the consumer (idempotent by name)."""
    return register(Consumer(CONSUMER, Capability.FIREWALL_POLICY, legacy, gold))


__all__ = ["CONSUMER", "configure", "gold", "legacy", "outputs", "register_firewall_inventory"]
