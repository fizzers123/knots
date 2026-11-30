"""Backend adapters: how ``vs-layers`` and the worker's loader find a backend's code.

An external backend is an optional package (LAYERS L11: ``packages/layers-databricks`` is
installed only in the image variant ``<tag>-lakehouse``). It registers one entry point in
the group :data:`ENTRY_POINT_GROUP`, named by its backend id, whose object is a callable
without arguments that returns a :class:`BackendAdapter`::

    [project.entry-points."vibesoar.layer_backends"]
    databricks = "vibesoar_layers_databricks.adapter:adapter"

``builtin`` is always known and needs no entry point. A backend whose package is not
installed, or whose entry point fails to load, is **missing** (:func:`find_adapter` returns
``None``): the worker's loader then fails closed (``/readyz`` warns
``layers_backend_unavailable``) and ``vs-layers`` refuses.

The adapter's :meth:`~BackendAdapter.configuration` is its non-secret configuration
(instance, host, cap, settings): its hash (``configuration_sha256``) is what a report and
an activation name. A secret never appears in it (LG12: credentials only through the
connector instance's secrets provider).
"""

from collections.abc import Callable, Mapping, Sequence
from importlib.metadata import EntryPoint, entry_points
from typing import Final, Protocol

import structlog
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import BUILTIN_BACKEND
from vibesoar_layers import VERSION
from vibesoar_layers.backend import LayerBackend
from vibesoar_layers.builtin import BuiltinBackend
from vibesoar_layers.conformance.builtin import BuiltinHarness
from vibesoar_layers.conformance.harness import ConformanceHarness
from vibesoar_layers.conformance.report import configuration_sha256
from vibesoar_layers.settings import BronzeSettings

log = structlog.get_logger("vibesoar.layers")

ENTRY_POINT_GROUP: Final = "vibesoar.layer_backends"

Sessions = async_sessionmaker[AsyncSession]


class BackendAdapter(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def version(self) -> str:
        """The adapter's release version (what a report and an activation name)."""
        ...

    @property
    def classification_cap(self) -> Classification:
        """The highest classification it may hold: ``cid`` for builtin, at most
        ``confidential`` for an external backend (LG8)."""
        ...

    def configuration(self) -> Mapping[str, JsonValue]:
        """The non-secret configuration whose hash a report and an activation name."""
        ...

    def backend(self, sessions: Sessions) -> LayerBackend: ...

    def harness(self, sessions: Sessions) -> ConformanceHarness:
        """The conformance harness for ``vs-layers conformance``."""
        ...

    def purge_statements(self) -> Sequence[str]:
        """``vs-layers decommission``: the statements that purge the backend's copy
        (what the bank's operator runs, or what ``purge`` sends), as evidence."""
        ...

    async def remaining(self, backend: LayerBackend) -> int:
        """``vs-layers decommission``: rows the backend still holds (0 is the evidence)."""
        ...


def adapter_sha256(adapter: BackendAdapter) -> str:
    return configuration_sha256(adapter.configuration())


class BuiltinAdapter:
    """``builtin``: the local store (always installed, never activated)."""

    def __init__(self, settings: BronzeSettings | None = None) -> None:
        self._settings = settings if settings is not None else BronzeSettings()

    @property
    def id(self) -> str:
        return BUILTIN_BACKEND

    @property
    def version(self) -> str:
        return VERSION

    @property
    def classification_cap(self) -> Classification:
        return Classification.CID

    def configuration(self) -> Mapping[str, JsonValue]:
        return {
            "backend": BUILTIN_BACKEND,
            "retentionDays": self._settings.retention_days,
            "maxBytesPerSourceDay": self._settings.max_bytes_per_source_day,
        }

    def backend(self, sessions: Sessions) -> LayerBackend:
        return BuiltinBackend(sessions, self._settings)

    def harness(self, sessions: Sessions) -> ConformanceHarness:
        return BuiltinHarness(sessions, self._settings)

    def purge_statements(self) -> Sequence[str]:
        return ()

    async def remaining(self, backend: LayerBackend) -> int:
        del backend
        return 0


AdapterFinder = Callable[[str], BackendAdapter | None]


def _entry_point(backend_id: str) -> EntryPoint | None:
    found = [e for e in entry_points(group=ENTRY_POINT_GROUP) if e.name == backend_id]
    return found[0] if len(found) == 1 else None


def find_adapter(backend_id: str) -> BackendAdapter | None:
    """The adapter of ``backend_id``, or ``None`` when its package is missing or broken: a
    broken optional package counts as a missing one (fail closed)."""
    if backend_id == BUILTIN_BACKEND:
        return BuiltinAdapter()
    entry = _entry_point(backend_id)
    if entry is None:
        return None
    try:
        factory = entry.load()
        adapter = factory()
    except Exception as error:
        log.warning("layers adapter not loadable", backend=backend_id, error=type(error).__name__)
        return None
    if not all(hasattr(adapter, name) for name in ("id", "version", "backend", "configuration")):
        log.warning("layers adapter malformed", backend=backend_id)
        return None
    if adapter.id != backend_id:
        log.warning("layers adapter names another backend", backend=backend_id)
        return None
    checked: BackendAdapter = adapter
    return checked
