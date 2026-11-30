"""The connector registry the action routes read the catalog and health from.

The API process never executes an action: the worker does (NFR-12). It still needs the
catalog (``GET /actions``, parameter validation, risk class for four-eyes) and the
connector health (``GET /connectors``). Connectors are added with
``add_connector_factory`` by the deployment's wiring and built once on first use; tests
call ``configure``. Without any connector the catalog is empty and every run request is
refused as an unknown action (fail closed).

**Module actions** (``add_module_actions``, AN-034): an action a KNOTS module requests
itself, for example ``cti.publish_objects`` of ``vibesoar_api.cti`` (sightings). Its runs
carry the module's idempotency key prefix, which holds ``:`` so no client key can take it.
``decideApproval`` and the approvals inbox decide and show those runs like catalog runs
(``run_spec``); ``GET /actions`` never lists them and ``createActionRun`` never accepts
them, so only the module creates such a run.
"""

import asyncio
from collections.abc import Callable, Iterable

from vibesoar_connector_sdk import ActionSpec, Connector, ConnectorRegistry

ConnectorFactory = Callable[[], Connector]

_factories: list[ConnectorFactory] = []
_registry: ConnectorRegistry | None = None
_lock = asyncio.Lock()
_module_actions: dict[str, dict[str, ActionSpec]] = {}


def add_connector_factory(factory: ConnectorFactory) -> None:
    """Register a connector whose actions and health the API serves."""
    _factories.append(factory)


def configure(registry: ConnectorRegistry | None) -> None:
    """Use ``registry`` in this process, or ``None`` to rebuild from the factories."""
    global _registry
    _registry = registry


async def get_registry() -> ConnectorRegistry:
    """FastAPI dependency."""
    global _registry
    if _registry is not None:
        return _registry
    async with _lock:
        if _registry is None:
            registry = ConnectorRegistry()
            for factory in _factories:
                await registry.register(factory())
            _registry = registry
    return _registry


def add_module_actions(key_prefix: str, specs: Iterable[ActionSpec]) -> None:
    """Register the actions a module requests itself, for its runs' key prefix. The prefix
    holds ``:`` (client keys never do). Registering the same prefix again replaces it."""
    if ":" not in key_prefix:
        msg = "a module key prefix holds ':'"
        raise ValueError(msg)
    _module_actions[key_prefix] = {spec.id: spec for spec in specs}


def run_spec(
    registry: ConnectorRegistry, idempotency_key: str, action_id: str
) -> ActionSpec | None:
    """The spec a run is decided with: a module's action for a key with its prefix, else
    the registry's catalog entry, else ``None``."""
    for prefix, specs in _module_actions.items():
        if idempotency_key.startswith(prefix):
            return specs.get(action_id)
    if action_id in registry.catalog:
        return registry.catalog.get(action_id)
    return None
