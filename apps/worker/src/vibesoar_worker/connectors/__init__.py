"""The worker's connector loader (ADR 0018, CN-014): one place that builds the connectors
to the mock world for ``VIBESOAR_CONNECTOR_SOURCE=code|content-baseline``, the instance
resolver of K9, and the definition version of every action run (CG16; under ``notebooks``
the PROD Act notebook version, NB-050b). See ``README.md``.

The worker imports this package at start-up like every feature module, which registers
the connector test jobs of CN-022 (``vibesoar.connectors.run_tests`` and
``vibesoar.connectors.run_scenarios``, queue ``connectors``; ``scenarios.register_tasks``).
"""

from vibesoar_worker.connectors.instances import (
    TOKEN_SLOT,
    CodeConnectorError,
    InstanceResolver,
    InstanceSettings,
    is_code_connector,
    resolve_instance,
)
from vibesoar_worker.connectors.loader import (
    DEFAULT_BASELINE_DIR,
    SOURCE_ORDER,
    SUITE_IDS,
    ConnectorLoader,
    ConnectorNotLoadedError,
    ConnectorSource,
    DefinitionLoadError,
    LoadedDefinition,
    LoaderSettings,
    LoadOutcome,
    UnavailableConnector,
    VersionedConnector,
    baseline_proven,
    load_baseline_definition,
)
from vibesoar_worker.connectors.scenarios import register_tasks
from vibesoar_worker.connectors.versions import (
    BASELINE_VERSION,
    DefinitionVersion,
    ExecutedVersion,
    ExecutionRecord,
    PlannedVersion,
    activate,
    active_version,
    note_execution,
    optional_connector,
    planned_version,
    recording_execution,
)

register_tasks()

__all__ = [
    "BASELINE_VERSION",
    "DEFAULT_BASELINE_DIR",
    "SOURCE_ORDER",
    "SUITE_IDS",
    "TOKEN_SLOT",
    "CodeConnectorError",
    "ConnectorLoader",
    "ConnectorNotLoadedError",
    "ConnectorSource",
    "DefinitionLoadError",
    "DefinitionVersion",
    "ExecutedVersion",
    "ExecutionRecord",
    "InstanceResolver",
    "InstanceSettings",
    "LoadOutcome",
    "LoadedDefinition",
    "LoaderSettings",
    "PlannedVersion",
    "UnavailableConnector",
    "VersionedConnector",
    "activate",
    "active_version",
    "baseline_proven",
    "is_code_connector",
    "load_baseline_definition",
    "note_execution",
    "optional_connector",
    "planned_version",
    "recording_execution",
    "resolve_instance",
]
