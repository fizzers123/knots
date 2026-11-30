"""The API's connector loader (ADR 0018, CN-014): definitions only, never scripts (K4);
with ``notebooks`` the queries go to the kernel host (NB-022), never into a sandbox here.

No router: ``vibesoar_api.demo`` calls it. ``setup(app)`` (found by discovery) makes the
app's configuration runtime the source of this process's ``connectors`` version (FT-062),
so the activation loop, which runs outside any request, builds its brokers on the version
the requests see. See ``README.md``.
"""

import weakref

from fastapi import FastAPI

from vibesoar_api.connector_runtime import instances
from vibesoar_api.connector_runtime.act_versions import PlannedVersion
from vibesoar_api.connector_runtime.instances import (
    NOT_CONFIGURED,
    TOKEN_SLOT,
    CodeConnectorError,
    InstanceNotConfiguredError,
    InstanceResolver,
    InstanceSettings,
    is_code_connector,
    resolve_instance,
)
from vibesoar_api.connector_runtime.kernel_bridge import (
    KernelBridgeConnector,
    KernelUnavailableError,
)
from vibesoar_api.connector_runtime.loader import (
    BASELINE_VERSION,
    DEFAULT_BASELINE_DIR,
    PROCESS_KIND,
    SUITE_IDS,
    ConnectorLoader,
    ConnectorNotLoadedError,
    ConnectorSource,
    DefinitionLoadError,
    DefinitionVersion,
    LoadedDefinition,
    LoadOutcome,
    RuntimeSettings,
    UnavailableConnector,
    activate,
    active_version,
    baseline_proven,
    load_baseline_definition,
    planned_version,
)
from vibesoar_policy.config.connectors.compiled import CompiledConnectors


def setup(app: FastAPI) -> None:
    """Discovery hook: this process's ``connectors`` version is the one the app's
    configuration runtime has loaded (``vibesoar_api.config_runtime``). Held weakly: a
    later app (tests) replaces it, and a gone app leaves the environment's instances."""
    ref = weakref.ref(app)

    def loaded() -> CompiledConnectors | None:
        from vibesoar_api.config_runtime import get_runtime

        found = ref()
        runtime = None if found is None else get_runtime(found)
        return None if runtime is None else instances.loaded_connectors(runtime.snapshot())

    instances.install(loaded)


__all__ = [
    "BASELINE_VERSION",
    "DEFAULT_BASELINE_DIR",
    "NOT_CONFIGURED",
    "PROCESS_KIND",
    "SUITE_IDS",
    "TOKEN_SLOT",
    "CodeConnectorError",
    "ConnectorLoader",
    "ConnectorNotLoadedError",
    "ConnectorSource",
    "DefinitionLoadError",
    "DefinitionVersion",
    "InstanceNotConfiguredError",
    "InstanceResolver",
    "InstanceSettings",
    "KernelBridgeConnector",
    "KernelUnavailableError",
    "LoadOutcome",
    "LoadedDefinition",
    "PlannedVersion",
    "RuntimeSettings",
    "UnavailableConnector",
    "activate",
    "active_version",
    "baseline_proven",
    "is_code_connector",
    "load_baseline_definition",
    "planned_version",
    "resolve_instance",
    "setup",
]
