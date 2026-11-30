"""The lakehouse connectors of this API process and the templates they offer.

**Connectors.** Like ``actions_api``: the deployment's wiring registers the connectors that
answer ``lakehouse.hunt`` with :func:`add_connector_factory` (``vibesoar_api.demo`` for the
mock world's ``databricks-lakehouse``); the registry is built once on first use, and tests
call :func:`configure`. Without any, every hunt is refused (409 ``template_not_offered``)
and the template list is empty: fail closed.

**Templates.** A template is a named statement of the ``hunt`` request of the definition
version this process runs (``connector_runtime.active_version``). Its compiled value is
read from ``connector_versions`` and verified again (hash, canonical form and today's
guardrail suite with the statement check, CG18) before a template is offered, and kept
per compiled hash. A connector without an active version offers no template. The
statement text never leaves this module.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_runtime import active_version
from vibesoar_api.connector_runtime.activation import canonical
from vibesoar_connector_sdk import (
    Connector,
    ConnectorError,
    ConnectorRegistry,
    ConnectorRunner,
    SdkError,
)
from vibesoar_connector_sdk.content import DefinitionRefusedError, verify_compiled
from vibesoar_connector_sdk.kinds.lakehouse import HUNT
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.enums import EntityKind
from vibesoar_db import models as db

HUNT_QUERY: Final = HUNT.name
"""What a connector answers for ``lakehouse.hunt`` (``query("hunt", ...)``)."""

ConnectorFactory = Callable[[], Connector]

_factories: list[ConnectorFactory] = []
_registry: ConnectorRegistry | None = None
_lock = asyncio.Lock()


@dataclass(frozen=True)
class HuntTemplate:
    """One template a connector offers: its name, the kind of entity and the version."""

    template_id: str
    connector_id: str
    connector_version: int | None
    entity_kind: EntityKind | None


TemplateSource = Callable[[AsyncSession, str], Awaitable[list[HuntTemplate]]]
"""The templates one connector offers (``active_templates``; tests inject their own)."""


def add_connector_factory(factory: ConnectorFactory) -> None:
    """Register a connector that answers ``lakehouse.hunt`` in this API process."""
    _factories.append(factory)


def configure(registry: ConnectorRegistry | None) -> None:
    """Use ``registry`` in this process, or ``None`` to rebuild from the factories."""
    global _registry
    _registry = registry


async def get_registry() -> ConnectorRegistry:
    """FastAPI dependency: the lakehouse connectors of this process. A connector that
    cannot describe itself yet (no version activated in a fresh database) is left out and
    the registry is built again on the next request, so a later promotion is seen."""
    global _registry
    if _registry is not None:
        return _registry
    async with _lock:
        registry = ConnectorRegistry()
        complete = True
        for factory in _factories:
            try:
                await registry.register(factory())
            except (ConnectorError, SdkError):
                complete = False
        if complete:
            _registry = registry
    return registry


def templates_of(compiled: CompiledDefinition, version: int | None) -> list[HuntTemplate]:
    """The named statements of the request a definition answers ``hunt`` with."""
    plan = compiled.connector
    request_name = plan.queries.get(HUNT_QUERY) if plan is not None else None
    request = compiled.requests.get(request_name) if request_name is not None else None
    if request is None:
        return []
    return [
        HuntTemplate(name, compiled.id, version, statement.entity_kind)
        for name, statement in sorted(request.statements.items())
    ]


_verified: dict[str, CompiledDefinition] = {}


async def active_templates(session: AsyncSession, connector_id: str) -> list[HuntTemplate]:
    """The templates of the version this process runs ``connector_id`` with, read from
    the database and verified again; none without an active version or when it fails."""
    active = active_version(connector_id)
    if active is None:
        return []
    compiled = _verified.get(active.compiled_sha256)
    if compiled is None:
        row = await session.scalar(
            select(db.ConnectorVersion).where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.version == active.version,
            )
        )
        data = canonical(row) if row is not None else None
        if data is None:
            return []
        try:
            compiled = verify_compiled(data, active.compiled_sha256)
        except DefinitionRefusedError:
            return []
        _verified[active.compiled_sha256] = compiled
    return templates_of(compiled, active.version)


_source: TemplateSource = active_templates


def configure_templates(source: TemplateSource | None) -> None:
    """Use ``source`` for the templates in this process (tests), ``None`` for the default."""
    global _source
    _source = source if source is not None else active_templates


def template_source() -> TemplateSource:
    return _source


async def offers(
    session: AsyncSession, registry: ConnectorRegistry
) -> list[tuple[ConnectorRunner, list[HuntTemplate]]]:
    """The registered connectors whose active version offers hunt templates, by id, with
    them. Decided by the version this process runs now, not by the description the
    registry kept, so a promotion or a rollback shows at once."""
    found: list[tuple[ConnectorRunner, list[HuntTemplate]]] = []
    for runner in registry.runners():
        templates = await _source(session, runner.connector_id)
        if templates:
            found.append((runner, templates))
    return found


RegistryProvider = Callable[[], Awaitable[ConnectorRegistry]]

__all__ = [
    "HUNT_QUERY",
    "HuntTemplate",
    "TemplateSource",
    "active_templates",
    "add_connector_factory",
    "configure",
    "configure_templates",
    "get_registry",
    "offers",
    "template_source",
    "templates_of",
]
