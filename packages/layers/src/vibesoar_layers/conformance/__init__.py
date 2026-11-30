"""The conformance suite of the layer backends (ADR 0019 section 5.3, LY-022).

- :mod:`~vibesoar_layers.conformance.suite`: every case, :func:`run_suite`;
- :mod:`~vibesoar_layers.conformance.harness`: what a backend under test must expose;
- :mod:`~vibesoar_layers.conformance.builtin`: the harness of ``builtin`` and the
  rolled-back transaction it runs in;
- :mod:`~vibesoar_layers.conformance.report`: the canonical report, its hash and its
  signature, the configuration hash;
- :mod:`~vibesoar_layers.conformance.key`: the report key, its own secret
  (``VIBESOAR_LAYERS_REPORT_KEY_REF``), never the audit checkpoint key (LY-040);
- :mod:`~vibesoar_layers.conformance.adapters`: how an adapter package is found
  (entry points ``vibesoar.layer_backends``);
- :mod:`~vibesoar_layers.conformance.grants`: the grants the lakehouse side must give the
  three principals, and nothing more (the reference Terraform equals them, LY-033).

See ``README.md`` in this folder.
"""

from vibesoar_layers.conformance.adapters import (
    ENTRY_POINT_GROUP,
    BackendAdapter,
    BuiltinAdapter,
    adapter_sha256,
    find_adapter,
)
from vibesoar_layers.conformance.grants import (
    LAKEHOUSE_GRANTS,
    PRINCIPAL_NAMES,
    WORKSPACE_PERMISSIONS,
    LakehouseGrant,
    LakehousePrincipal,
    WorkspacePermission,
)
from vibesoar_layers.conformance.harness import ConformanceHarness, HeldCopy, Outbound
from vibesoar_layers.conformance.report import (
    check_upload,
    configuration_sha256,
    key_id,
    report_sha256,
    signed_upload,
)
from vibesoar_layers.conformance.suite import MARKERS, ORDER, SuiteRun, run_suite

__all__ = [
    "ENTRY_POINT_GROUP",
    "LAKEHOUSE_GRANTS",
    "MARKERS",
    "ORDER",
    "PRINCIPAL_NAMES",
    "WORKSPACE_PERMISSIONS",
    "BackendAdapter",
    "BuiltinAdapter",
    "ConformanceHarness",
    "HeldCopy",
    "LakehouseGrant",
    "LakehousePrincipal",
    "Outbound",
    "SuiteRun",
    "WorkspacePermission",
    "adapter_sha256",
    "check_upload",
    "configuration_sha256",
    "find_adapter",
    "key_id",
    "report_sha256",
    "run_suite",
    "signed_upload",
]
