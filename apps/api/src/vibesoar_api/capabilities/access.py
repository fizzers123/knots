"""Who sees which part of the capability page (NB-017): access never widens.

The capability page replaces four pages. Each part of its answer is given only to a
caller who could read the page (or the route) it replaces, asked of the active policy
through ``vibesoar_policy.engine.can``. Deny by default.

- the page at all and ``listCapabilities``: ``capability.read``;
- ``contract``, ``freshness`` and ``summary.freshness``: ``flow.read`` (today's
  capabilities page, SM-021);
- ``pipeline``: ``connector.read``, ``flow.read`` and ``layers.read`` (Connectors, Flows,
  Layers);
- a Bronze card's ``health``, ``lastItemAt`` and ``lagSeconds``, and the source health in
  the summary: also ``source_stats.read`` (Sources, ``getSourceStats``);
- ``decide``: ``flow.read`` (``listDecisionPoints``); a ``canary`` state also
  ``canary.read`` (the canary overview);
- ``act``: ``connector.read`` (the connector's action pages);
- ``summary.degradedSourceIds``: ``source_stats.read`` (health) or ``connector.read``
  (stops), each source by what the caller may read;
- the summary's notebook counts: flow notebooks with ``flow.read``, connector notebooks
  with ``connector.read``;
- ``getSourceConnection``: ``capability.connection_read`` **and** the role
  ``platform_admin`` (ADR 0021 section 8);
- ``resolveLegacyNotebook``: ``flow.read`` for a flow id, ``connector.read`` for a
  connector id.
"""

from dataclasses import dataclass
from typing import Final

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, ResourceKind

RESOURCE_OF: Final[dict[Action, ResourceKind]] = {
    Action.CAPABILITY_READ: ResourceKind.CAPABILITY,
    Action.CAPABILITY_CONNECTION_READ: ResourceKind.NOTEBOOK_SOURCE,
    Action.FLOW_READ: ResourceKind.FLOW,
    Action.CONNECTOR_READ: ResourceKind.CONNECTOR,
    Action.LAYERS_READ: ResourceKind.LAYERS,
    Action.SOURCE_STATS_READ: ResourceKind.SOURCE_STATS,
    Action.CANARY_READ: ResourceKind.CANARY,
}
"""The resource kind each read is asked about (the kind the replaced route asks)."""

SECTION_ACTIONS: Final[dict[str, tuple[Action, ...]]] = {
    "contract": (Action.FLOW_READ,),
    "freshness": (Action.FLOW_READ,),
    "pipeline": (Action.CONNECTOR_READ, Action.FLOW_READ, Action.LAYERS_READ),
    "decide": (Action.FLOW_READ,),
    "act": (Action.CONNECTOR_READ,),
}
"""Every optional section of ``CapabilityPage`` (its JSON name) and the reads it needs, all
of them."""


def may(principal: Principal, action: Action) -> bool:
    return bool(can(principal, action, Resource(kind=RESOURCE_OF[action])))


@dataclass(frozen=True)
class Reads:
    """What one caller may read, asked once per request."""

    capability: bool
    flows: bool
    connectors: bool
    layers: bool
    source_stats: bool
    canary: bool
    connection: bool

    @property
    def contract(self) -> bool:
        return self.flows

    @property
    def pipeline(self) -> bool:
        return self.connectors and self.flows and self.layers

    @property
    def decide(self) -> bool:
        return self.flows

    @property
    def act(self) -> bool:
        return self.connectors

    def section(self, name: str) -> bool:
        """Whether the section ``name`` of ``SECTION_ACTIONS`` is in the answer."""
        actions = SECTION_ACTIONS[name]
        held = {
            Action.FLOW_READ: self.flows,
            Action.CONNECTOR_READ: self.connectors,
            Action.LAYERS_READ: self.layers,
        }
        return all(held[a] for a in actions)


def reads_of(principal: Principal) -> Reads:
    return Reads(
        capability=may(principal, Action.CAPABILITY_READ),
        flows=may(principal, Action.FLOW_READ),
        connectors=may(principal, Action.CONNECTOR_READ),
        layers=may(principal, Action.LAYERS_READ),
        source_stats=may(principal, Action.SOURCE_STATS_READ),
        canary=may(principal, Action.CANARY_READ),
        connection=may(principal, Action.CAPABILITY_CONNECTION_READ)
        and Role.PLATFORM_ADMIN in principal.roles,
    )


def forbidden() -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "no_rule"})


def require_page(principal: Principal) -> Reads:
    """403 ``no_rule`` without ``capability.read``; else what the caller may read."""
    reads = reads_of(principal)
    if not reads.capability:
        raise forbidden()
    return reads


def require_connection(principal: Principal) -> None:
    """Platform admins only (ADR 0021 section 8), and the policy must agree."""
    if not reads_of(principal).connection:
        raise forbidden()


__all__ = [
    "RESOURCE_OF",
    "SECTION_ACTIONS",
    "Reads",
    "forbidden",
    "may",
    "reads_of",
    "require_connection",
    "require_page",
]
