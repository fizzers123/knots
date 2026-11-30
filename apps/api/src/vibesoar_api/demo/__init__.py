"""Demo wiring: the simulated connectors of ``vibesoar_connectors_mock`` (VS-017, LV-010).

``VIBESOAR_DEMO_CONNECTORS`` (off by default) picks them:

- ``http`` (``make dev`` and docker compose): the products of the ``mock-world`` service
  at ``VIBESOAR_MOCK_WORLD_URL``, over HTTP. The API and the worker then share one world:
  an isolation started from the API is what the worker's enrichment reads back;
- ``mock``: one in-process mock suite per API process (unit tests, offline runs).

Either way the process hands the connectors to every module that talks to them:

- ``actions_api``: the action catalog and connector health (``add_connector_factory``)
- ``access``: Defender for Endpoint, Entra PIM and CyberArk for JIT access
- ``firewall``: the FortiGate, registered at start-up (``firewall.configure``)

The suite is built once per process, so the modules share its in-memory state. The
worker builds its own suite (``vibesoar_worker.demo``): the mocks are per process, like
the circuit breakers. Both hold the demo seed's world (``build_demo_suite``: the
SEC-INC-48213 timeline replayed at the seed's times), so the API and the worker see the
same mails, flows and isolated laptop for the seeded incident.

Like the worker, the API's mocks authenticate with ``<id>/api-token`` from the dev
secrets file (``VIBESOAR_DEV_SECRETS_FILE``, filled by ``vs-sim dev-secrets``). Never
enable this outside a demo: the mocks accept every call.

In ``http`` mode ``VIBESOAR_CONNECTOR_SOURCE`` (``vibesoar_api.connector_runtime``) picks
the definitions: ``content`` (default since the cut-over, CN-021) the active versions of
the database, swapped behind the runner on every promotion; ``content-baseline`` the
shipped baseline definitions; ``notebooks`` and ``notebooks-baseline`` the same, with the
queries of a source with a requests notebook through the kernel host (NB-022).
Definitions only, never scripts (K4); ``cyberark`` and ``entra-pim`` stay code either
way. The firewall registry is built after the inner lifespan has started (the shipped
baseline is activated there on a fresh database).
"""

from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import structlog
from fastapi import FastAPI
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api import access, actions_api, connector_runtime, firewall
from vibesoar_api.access.runtime import fixed
from vibesoar_api.connector_runtime.loader import DEFAULT_SOURCE
from vibesoar_api.lakehouse_hunts import runtime as lakehouse_runtime
from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    DevFileSecretsProvider,
)
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock import build_demo_suite
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_connectors_mock.suite import MockSuite

log = structlog.get_logger("vibesoar.api.demo")

LIFESPAN_KEY = "vibesoar_demo_connectors"


class DemoSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    demo_connectors: Literal["none", "mock", "http"] = "none"
    dev_secrets_file: Path = DEV_SECRETS_FILE
    mock_world_url: str = DEFAULT_WORLD_URL
    connector_source: connector_runtime.ConnectorSource = DEFAULT_SOURCE
    connector_baseline_dir: Path = connector_runtime.DEFAULT_BASELINE_DIR


ACCESS_CONNECTORS = ("defender-endpoint", "entra-pim", "cyberark")
FIREWALL_CONNECTOR = "fortigate"

_suite: MockSuite | None = None
_content: list[Connector] | None = None
_secrets: DevFileSecretsProvider | None = None


def suite() -> MockSuite:
    """The process's mock suite: the demo seed's world, authenticating with the dev file."""
    global _suite, _secrets
    if _suite is None:
        _secrets = DevFileSecretsProvider(DemoSettings().dev_secrets_file)
        _suite = build_demo_suite(secrets=_secrets)
        _register_factories(_suite.all())
    return _suite


def content_suite() -> list[Connector]:
    """The mock world's products for ``VIBESOAR_CONNECTOR_SOURCE``, with the code
    connectors of ``cyberark`` and ``entra-pim``; the dev file's tokens. The optional
    lakehouse (LY-032) is registered too: it answers hunts once a version is promoted
    (content: its active version; notebooks: its kernel bridge, NB-022)."""
    global _content, _secrets
    if _content is None:
        settings = DemoSettings()
        _secrets = DevFileSecretsProvider(settings.dev_secrets_file)
        loader = connector_runtime.ConnectorLoader(
            _secrets,
            source=settings.connector_source,
            base_url=settings.mock_world_url,
            baseline_dir=settings.connector_baseline_dir,
        )
        _content = loader.suite()
        connector_runtime.activate(loader)
        _register_factories(_content)
        for optional in loader.optional():
            lakehouse_runtime.add_connector_factory(fixed(optional))
    return _content


def _connectors(mode: Literal["mock", "http"]) -> Sequence[Connector]:
    if mode == "mock":
        return suite().all()
    return content_suite()


def _by_id(connectors: Sequence[Connector], connector_id: str) -> Connector:
    for connector in connectors:
        if getattr(connector, "connector_id", None) == connector_id:
            return connector
    msg = f"no demo connector {connector_id!r}"
    raise KeyError(msg)


def _register_factories(connectors: Sequence[Connector]) -> None:
    for connector in connectors:
        actions_api.add_connector_factory(fixed(connector))
    for connector_id in ACCESS_CONNECTORS:
        access.add_connector_factory(fixed(_by_id(connectors, connector_id)))


async def firewall_registry(firewall_connector: Connector) -> ConnectorRegistry:
    registry = ConnectorRegistry(redactor=None if _secrets is None else _secrets.redactor)
    await registry.register(firewall_connector)
    return registry


def install(app: FastAPI, mode: Literal["mock", "http"] = "mock") -> None:
    """Wire the connectors into this process and register the firewall when ``app`` starts.
    A firewall that cannot be registered leaves its section unavailable; the API still
    starts."""
    firewall_connector = _by_id(_connectors(mode), FIREWALL_CONNECTOR)
    if getattr(app.state, LIFESPAN_KEY, False):
        return
    setattr(app.state, LIFESPAN_KEY, True)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        async with previous(application):
            try:
                firewall.configure(await firewall_registry(firewall_connector))
            except Exception as error:
                log.warning("firewall connector not registered", error_type=type(error).__name__)
            yield

    app.router.lifespan_context = lifespan


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    mode = DemoSettings().demo_connectors
    if mode != "none":
        install(app, mode)
