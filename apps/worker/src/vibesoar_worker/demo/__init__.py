"""Demo wiring: the simulated connectors of ``vibesoar_connectors_mock`` (VS-017, LV-010).

``VIBESOAR_DEMO_CONNECTORS`` picks them (off by default):

- ``http`` (``make dev`` and docker compose): the products of the ``mock-world`` service
  at ``VIBESOAR_MOCK_WORLD_URL``, reached over HTTP like real products (their connector
  definitions, through the connector loader of ``vibesoar_worker.connectors``);
- ``mock``: one in-process mock suite per worker process (unit tests, offline runs).

Importing this package registers them with the action engine (and so with enrichment and
playbooks, which share its registry), with UEBA and with detection (in ``mock`` mode not
when the detection simulator replays its own suite; in ``http`` mode the world already
holds the seeded scenario, so the simulator is not used).

The suite holds the demo seed's world (``build_demo_suite``): the baseline plus the
SEC-INC-48213 timeline replayed at the seed's times, so enrichment and actions on the
seeded incident find its mails, flows, isolation and alert. The API builds the same
world. Detection knows the seeded alert (``SEEDED_ALERTS``) and never opens a second
incident for it.

The suite gets the worker's secrets provider: every mock reads ``<id>/api-token`` from
the dev secrets file, which ``make setup`` (``vs-sim dev-secrets``) and the compose
service ``dev-secrets`` fill with local-only random tokens. Never enable this outside a
demo.

In ``http`` mode ``VIBESOAR_CONNECTOR_SOURCE`` (``vibesoar_worker.connectors``) picks the
definitions: ``content`` (default since the cut-over, CN-021) the active versions of the
database, swapped behind the runner on every promotion; ``content-baseline`` the shipped
baseline definitions. The action engine records the version of every run; the tier-0
products and the portal stay code connectors (K3).
"""

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import Connector, SecretsProvider
from vibesoar_connectors_mock import SEEDED_ALERTS, build_demo_suite
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_connectors_mock.suite import MOCK_CLASSES, MockSuite
from vibesoar_worker import connectors
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.connectors.loader import DEFAULT_SOURCE
from vibesoar_worker.detection import runtime as detection_runtime
from vibesoar_worker.ueba import runtime as ueba_runtime


class DemoSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    demo_connectors: Literal["none", "mock", "http"] = "none"
    detection_simulator: str | None = None
    mock_world_url: str = DEFAULT_WORLD_URL
    connector_source: connectors.ConnectorSource = DEFAULT_SOURCE
    connector_baseline_dir: Path = connectors.DEFAULT_BASELINE_DIR


_suite: MockSuite | None = None
_content: list[Connector] | None = None
_installed = False


def _mocks(secrets: SecretsProvider) -> MockSuite:
    global _suite
    if _suite is None:
        _suite = build_demo_suite(secrets=secrets)
    return _suite


def _contents(secrets: SecretsProvider, settings: DemoSettings) -> list[Connector]:
    """The mock world's products for ``VIBESOAR_CONNECTOR_SOURCE`` (the code connectors of
    the tier-0 products among them); the action engine records their versions. The
    tokens come from the worker's secrets provider."""
    global _content
    if _content is None:
        loader = connectors.ConnectorLoader(
            secrets,
            source=settings.connector_source,
            base_url=settings.mock_world_url,
            baseline_dir=settings.connector_baseline_dir,
        )
        _content = loader.suite()
        connectors.activate(loader)
    return _content


def _factory(index: int, settings: DemoSettings) -> actions_runtime.ConnectorFactory:
    def build(secrets: SecretsProvider) -> Connector:
        if settings.demo_connectors == "http":
            return _contents(secrets, settings)[index]
        return _mocks(secrets).all()[index]

    return build


def install(settings: DemoSettings | None = None) -> bool:
    """Register the mocks once per process. Returns whether they are registered."""
    global _installed
    settings = settings if settings is not None else DemoSettings()
    if settings.demo_connectors == "none":
        return False
    if not _installed:
        factories = [_factory(i, settings) for i in range(len(MOCK_CLASSES))]
        own_detection = settings.detection_simulator is not None and (
            settings.demo_connectors == "mock"
        )
        for factory in factories:
            actions_runtime.add_connector_factory(factory)
            ueba_runtime.add_connector_factory(factory)
            if not own_detection:
                detection_runtime.add_connector_factory(factory)
        detection_runtime.add_known_alerts(SEEDED_ALERTS)
        _installed = True
    return True


install()
