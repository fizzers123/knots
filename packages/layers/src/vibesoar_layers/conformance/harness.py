"""What the conformance suite needs of a backend under test: a :class:`ConformanceHarness`.

The suite (:mod:`vibesoar_layers.conformance.suite`) proves a backend's guarantees through
its :class:`~vibesoar_layers.backend.LayerBackend` methods **and** through what a harness
can observe around it:

- the **local store** the backend copies from (``record``, ``seal``, ``hold``,
  ``purge_local``, ``spool``, ``mark_shipped``, ``gaps``): the built-in Bronze store, as
  the intake and the worker's tasks use it;
- what the backend **holds** (``held``), read on the backend's side after its physical
  horizon (Delta: ``VACUUM``), never through the adapter's own read path alone;
- what **left** the deployment (``outbound``): a recording transport in front of the
  connector instance's broker (ADR 0018 CG2) that keeps, per request, the host, the row
  ids and the column names it carried. Never a value;
- an **outage** of the backend (``outage``).

The built-in backend's harness is :class:`vibesoar_layers.conformance.builtin
.BuiltinHarness`; an external adapter ships its own (LY-031 for ``databricks``, against the
mock world's model in ``make check`` and against the bank's workspace with ``vs-layers
conformance``).
"""

from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from vibesoar_contracts.enums import Classification
from vibesoar_layers.backend import BronzeRow, LayerBackend
from vibesoar_layers.bronze import BronzeItem


@dataclass(frozen=True, slots=True)
class Outbound:
    """One request that left for the backend: host, row ids and column names only."""

    host: str
    ids: tuple[str, ...] = ()
    fields: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class HeldCopy:
    """What the backend holds of one id after its physical horizon."""

    payload_sha256: str
    testing: bool
    copies: int
    """How many rows of this id the backend holds (1 is the only right answer)."""


class ConformanceHarness(Protocol):
    @property
    def backend(self) -> LayerBackend: ...

    @property
    def external(self) -> bool:
        """False for ``builtin``: it is the local store, nothing ever leaves."""
        ...

    @property
    def cap(self) -> Classification:
        """The highest classification the backend may hold (``cid`` for ``builtin``)."""
        ...

    @property
    def instance_host(self) -> str | None:
        """The connector instance's host every call must go to (``None`` for builtin)."""
        ...

    @property
    def retention_days(self) -> int:
        """The local retention of unlinked items (``VIBESOAR_BRONZE_RETENTION_DAYS``)."""
        ...

    def source(self, case: str) -> str:
        """A source id of this run for one case, whose ceiling is at or below the cap."""
        ...

    async def record(self, items: Sequence[BronzeItem]) -> list[BronzeRow]:
        """Write ``items`` into the local store as the intake does; the stored rows."""
        ...

    async def seal(self, source: str, hour: datetime) -> None: ...

    async def hold(self, rows: Sequence[BronzeRow]) -> None:
        """Link the rows' signals to a work item, so a purge keeps evidence copies."""
        ...

    async def purge_local(self, before: datetime) -> None:
        """The local purge (with the evidence copies and, for an external backend, the
        gaps of rows that were never shipped)."""
        ...

    async def spool(self, source: str) -> list[BronzeRow]:
        """What the ship task would select for ``source`` now (empty for builtin)."""
        ...

    async def mark_shipped(self, rows: Sequence[BronzeRow]) -> None:
        """What the ship task does after a successful ``ship``."""
        ...

    async def gaps(self, source: str) -> int:
        """Rows of ``source`` purged locally before they were shipped."""
        ...

    async def held(self, ids: Sequence[UUID]) -> dict[UUID, HeldCopy]:
        """What the backend holds of ``ids``, after its physical horizon."""
        ...

    def outbound(self) -> Sequence[Outbound]:
        """Every request that left for the backend since the harness was created."""
        ...

    def outage(self) -> AbstractAsyncContextManager[None]:
        """The backend is down inside the context (a no-op for builtin)."""
        ...
