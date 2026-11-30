"""The mock world over HTTP: its admin client and the format both sides share (LV-010).

Since the cut-over (ADR 0018 section 9, step 6; CN-021) KNOTS calls the content products
of the mock world through their connector definitions, never through a hand-written
client: ``connect_suite`` and ``connect_sources`` build them from the shipped baseline
definitions (for the mock world's admin and tests), and ``RemoteConnector`` is left only
for the products that stay code (``cyberark``, ``entra-pim``, ``portal``; K3).
``WorldAdmin`` drives tenants, injection, planting and reset. ``wire`` is the server
side's format. Importing ``vibesoar_connectors_mock`` does not import this package: the
in-process mocks stay free of network code.
"""

from vibesoar_connectors_mock.remote.admin import TenantSecrets, WorldAdmin
from vibesoar_connectors_mock.remote.client import (
    BASELINE_DIR_ENV,
    DEFAULT_WORLD_URL,
    BaselineUnavailableError,
    NamedConnector,
    RemoteConnector,
    RemoteSuite,
    baseline_definition,
    baseline_dir,
    baseline_proven,
    connect,
    connect_code,
    connect_sources,
    connect_suite,
    content_connector,
    world_transport,
)
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_SECRETS_FILE,
    ADMIN_TOKEN_REF,
    PROD_TENANT,
    SCENARIO_TOKEN_REF,
    TENANT_HEADER,
    Baseline,
    InjectEvent,
    InjectResult,
    PlantResult,
    Signals,
    TenantInfo,
)

__all__ = [
    "ADMIN_SECRETS_FILE",
    "ADMIN_TOKEN_REF",
    "BASELINE_DIR_ENV",
    "DEFAULT_WORLD_URL",
    "PROD_TENANT",
    "SCENARIO_TOKEN_REF",
    "TENANT_HEADER",
    "Baseline",
    "BaselineUnavailableError",
    "InjectEvent",
    "InjectResult",
    "NamedConnector",
    "PlantResult",
    "RemoteConnector",
    "RemoteSuite",
    "Signals",
    "TenantInfo",
    "TenantSecrets",
    "WorldAdmin",
    "baseline_definition",
    "baseline_dir",
    "baseline_proven",
    "connect",
    "connect_code",
    "connect_sources",
    "connect_suite",
    "content_connector",
    "world_transport",
]
