"""Which connector definition version a run was planned and executed with (CG16).

- **At request** the action engine asks ``planned_version(session, connector_id,
  action_id)``: under ``notebooks`` the PROD version of the action's Act notebook when one
  is in PROD (NB-050b, ``act_versions``), otherwise ``active_version(connector_id)``, the
  version the process's loader built for that connector, or ``None`` for a code connector
  (and for every connector while ``VIBESOAR_CONNECTOR_SOURCE=code``).
- **At execution** a content connector notes itself while the runner calls it
  (``note_execution``); the engine reads the note inside ``recording_execution``. So the
  run records the version that actually executed, whatever registry holds the connector,
  and a code connector leaves the note empty (``NULL`` columns).

The shipped baseline is version 1 of every definition (ADR 0018 section 9, step 5).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import Connector
from vibesoar_contracts.enums import ConnectorImplementation
from vibesoar_worker.connectors import act_versions
from vibesoar_worker.connectors.act_versions import PlannedVersion
from vibesoar_worker.connectors.instances import is_code_connector

BASELINE_VERSION: Final = 1


@dataclass(frozen=True)
class DefinitionVersion:
    """One loaded version of a definition: ids and hashes only."""

    connector_id: str
    version: int
    compiled_sha256: str
    """SHA-256 of the canonical compiled definition (``connector_versions.compiled_sha256``)."""
    content_sha256: str
    """SHA-256 of the definition folder (``connector_versions.content_sha256``)."""


@dataclass(frozen=True)
class ExecutedVersion:
    """What executed one action run (``action_runs.connector_version``, ``implementation``,
    ``content_sha256``)."""

    version: DefinitionVersion
    implementation: ConnectorImplementation


@dataclass
class ExecutionRecord:
    """Filled by the content connector the runner calls inside ``recording_execution``."""

    executed: ExecutedVersion | None = None


_RECORD: ContextVar[ExecutionRecord | None] = ContextVar(
    "vibesoar_connector_execution_record", default=None
)


@contextmanager
def recording_execution(record: ExecutionRecord | None = None) -> Iterator[ExecutionRecord]:
    """Collect the version of the content connector called inside the block."""
    current = record if record is not None else ExecutionRecord()
    token = _RECORD.set(current)
    try:
        yield current
    finally:
        _RECORD.reset(token)


def note_execution(version: DefinitionVersion, implementation: ConnectorImplementation) -> None:
    """Called by a content connector as it starts an action; a no-op outside a record."""
    record = _RECORD.get()
    if record is not None:
        record.executed = ExecutedVersion(version, implementation)


class VersionSource(Protocol):
    def version_of(self, connector_id: str) -> DefinitionVersion | None: ...

    def executes_act_notebooks(self) -> bool:
        """Whether PROD Act notebooks execute this process's actions (``notebooks``)."""
        ...


@runtime_checkable
class OptionalSource(Protocol):
    def optional(self, connector_id: str) -> Connector:
        """An optional definition's connector as the content runtime loaded it (AN-034)."""
        ...


_active: VersionSource | None = None
_optional: OptionalSource | None = None


def activate(source: VersionSource | None) -> None:
    """The loader whose connectors this process's action engine uses (the demo wiring sets
    it; ``None`` resets it, for tests). A loader that hands out optional definitions
    (``ConnectorLoader.optional``) also answers :func:`optional_connector`."""
    global _active, _optional
    _active = source
    _optional = source if isinstance(source, OptionalSource) else None


def optional_connector(connector_id: str) -> Connector | None:
    """The connector of the optional definition ``connector_id`` (``OPTIONAL_CONNECTORS``)
    of the activated loader, or ``None`` without one (AN-034: ``cti-sightings`` reaches
    ``taxii-cti`` and ``taxii-cti-publish`` this way, never through a kernel bridge)."""
    return _optional.optional(connector_id) if _optional is not None else None


def active_version(connector_id: str) -> DefinitionVersion | None:
    """The definition version this process would run ``connector_id`` with; ``None``: code."""
    return _active.version_of(connector_id) if _active is not None else None


async def planned_version(
    session: AsyncSession, connector_id: str, action_id: str
) -> PlannedVersion | None:
    """The version a run of ``action_id`` is planned on (NB-050b, CG16): under
    ``notebooks`` the PROD version of the action's Act notebook, which executes it
    (NB-050); otherwise, and without one, ``active_version(connector_id)``. The API
    answers the same (``act_versions`` is the same file in both apps)."""
    base = active_version(connector_id)
    return await act_versions.planned_version(
        session,
        connector_id,
        action_id,
        act_notebooks=(
            _active is not None
            and _active.executes_act_notebooks()
            and not is_code_connector(connector_id)
        ),
        base_version=base.version if base is not None else None,
    )


__all__ = [
    "BASELINE_VERSION",
    "DefinitionVersion",
    "ExecutedVersion",
    "ExecutionRecord",
    "OptionalSource",
    "PlannedVersion",
    "VersionSource",
    "activate",
    "active_version",
    "note_execution",
    "optional_connector",
    "planned_version",
    "recording_execution",
]
