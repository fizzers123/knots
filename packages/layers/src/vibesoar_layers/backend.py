"""The layer backend interface (ADR 0019 section 5.2): typed, frozen values and protocols.

A backend stores; it never executes a flow (LAYERS L10, LG4), so there is no
``FLOW_EXECUTE`` capability. ``builtin`` (:mod:`vibesoar_layers.builtin`) is the
reference and always active; an external backend only **adds** a copy of Bronze and the
Silver history, shipped asynchronously from the local store (LG3), and never replaces it.

Every report here carries ids, counts, hashes, source ids and codes only (LG13). The
values that could carry client data (``payload``, ``entity_ids``, ``transport_id``) are
left out of every ``repr``, so a log line or an exception that formats a row never shows
them.
"""

from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Protocol
from uuid import UUID

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    BronzeOutcome,
    BronzeStep,
    LayerBackendCapability,
    PayloadDropped,
)

BackendCapability = LayerBackendCapability
"""``BRONZE_COPY``, ``BRONZE_READ``, ``SILVER_HISTORY``. ``FLOW_EXECUTE`` is not defined
in v1 (LAYERS L10)."""


def _aware(value: datetime, what: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        msg = f"{what} must be timezone aware"
        raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class Window:
    """A half-open time window ``[start, end)`` on ``received_at``."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        _aware(self.start, "start")
        _aware(self.end, "end")
        if self.end <= self.start:
            msg = "a window ends after it starts"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class BronzeRow:
    """One stored Bronze item (a row of ``bronze_events``).

    ``payload`` is the canonical JSON of the connector event's payload, ``None`` when the
    byte budget dropped it (``payload_dropped``); ``payload_sha256`` is always the hash of
    the canonical payload, dropped or not.
    """

    id: UUID
    received_at: datetime
    source_id: str
    event_kind: str
    occurred_at: datetime
    payload_bytes: int
    payload_sha256: str
    classification: Classification
    outcome: BronzeOutcome | None
    """``None`` exactly on a row the broker sealed (``BROKER_STEPS``, ND3): its outcome is
    in ``bronze_outcomes``."""
    step: BronzeStep
    transport_id: str = field(repr=False)
    entity_ids: tuple[str, ...] = field(default=(), repr=False)
    payload: str | None = field(default=None, repr=False)
    payload_dropped: PayloadDropped | None = None
    testing: bool = False
    reason: str | None = None
    flow_id: str | None = None
    flow_version: int | None = None
    connector_version: int | None = None
    request_name: str | None = None


@dataclass(frozen=True, slots=True)
class BronzeBatch:
    """The items of one commit of one source (same ``received_at``), each re-hashed and,
    once its hour is sealed, checked against the seal (LG5)."""

    source_id: str
    received_at: datetime
    rows: tuple[BronzeRow, ...]


@dataclass(frozen=True, slots=True)
class ShipReport:
    """What one ``ship`` or ``export_silver`` call moved: counts only."""

    backend_id: str
    rows: int = 0
    files: int = 0
    refused: int = 0
    """Rows above the backend's classification cap, refused before any network call."""


@dataclass(frozen=True, slots=True)
class Reconciliation:
    """The backend's count and hash of one sealed hour, compared with the seal."""

    backend_id: str
    source_id: str
    hour: datetime
    seal_count: int | None
    """``None``: the hour is not sealed (nothing to compare with)."""
    seal_root: str | None
    backend_count: int
    backend_root: str

    @property
    def matches(self) -> bool:
        return (
            self.seal_count is not None
            and self.seal_count == self.backend_count
            and self.seal_root == self.backend_root
        )


@dataclass(frozen=True, slots=True)
class PurgedDay:
    """One source and UTC day of a purge: rows gone, evidence copies kept, canary rows."""

    source_id: str
    day: date
    purged: int
    evidence: int
    testing: int


@dataclass(frozen=True, slots=True)
class PurgeReport:
    backend_id: str
    days: tuple[PurgedDay, ...] = ()

    @property
    def purged(self) -> int:
        return sum(d.purged for d in self.days)

    @property
    def evidence(self) -> int:
        return sum(d.evidence for d in self.days)

    @property
    def testing(self) -> int:
        return sum(d.testing for d in self.days)


@dataclass(frozen=True, slots=True)
class BackendHealth:
    backend_id: str
    healthy: bool
    checked_at: datetime
    code: str | None = None
    """A reason code when unhealthy (``database_unavailable``, ...), never a message."""


class LayerBackend(Protocol):
    """Where the Bronze copy and the Silver history are kept (ADR 0019 section 5.2)."""

    @property
    def id(self) -> str:
        """``builtin``, ``databricks``, ..."""
        ...

    @property
    def version(self) -> str:
        """The adapter's release version."""
        ...

    def capabilities(self) -> frozenset[BackendCapability]: ...

    async def ship(self, rows: Sequence[BronzeRow]) -> ShipReport:
        """Idempotent by (source, first id, last id, sha256); counts only in the report."""
        ...

    async def reconcile(self, source: str, hour: datetime) -> Reconciliation:
        """The backend's count and hash for one sealed hour, compared with the seal."""
        ...

    def read_batches(self, source: str, window: Window, limit: int) -> AsyncIterator[BronzeBatch]:
        """For replay and reprocessing; every row re-hashed (LG5)."""
        ...

    async def export_silver(self, since: datetime) -> ShipReport:
        """Signals and entity snapshots at or below the backend's classification cap."""
        ...

    async def purge(self, before: datetime) -> PurgeReport:
        """Drop what is older than ``before``, with proof that it is gone."""
        ...

    async def health(self) -> BackendHealth: ...
