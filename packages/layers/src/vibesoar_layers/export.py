"""The export schema of an external backend's ``bronze.events`` (ADR 0019 section 6.2, LG8).

What may leave the deployment is code, not configuration: :class:`BronzeExportRow` names
every column an adapter may ship, and nothing else leaves (the conformance case
``field_allowlist``). Before any network call :func:`export_row` refuses

- a cap above ``confidential`` (``cap_too_high``): CID never leaves in v1 (LAYERS L12);
- a row above the backend's cap (``classification_cap``): rows of ``cid`` sources stay in
  the built-in store only.

The refusals name a code, never a value. ``transport_id`` and ``payload_dropped`` stay
home: the id is the signal's own, and a dropped payload is shipped as ``null``.

**Rows the broker sealed** (ADR 0021 ND3, NB-026) carry no outcome themselves; the intake
writes it later into ``bronze_outcomes``. The copy on an external backend is ADR 0019
section 3.1's Bronze: the intake's committed items, **each with its outcome**
(``outcome`` is a required column of the export schema). :func:`export_state` decides
per row, with the outcome the intake recorded for it (:class:`DecidedOutcome`):

- ``ready``: a row of the legacy path (it carries its outcome), or an ``intake`` seal
  whose outcome was recorded; :func:`with_outcome` gives the row to export;
- ``waiting``: an ``intake`` seal without an outcome yet. It is neither refused nor
  shipped without one; the shipper ships its source up to it and no further, because an
  external backend's file is a contiguous run of the source's spool;
- ``never``, the rows that are not part of that Bronze and stay in the built-in store
  only, like rows above the cap:

  - ``request`` seals (ND8): the answers of a requests notebook. ADR 0019 section 3.1 keeps
    query answers out of Bronze; ND8 seals them as the evidence of an answer in the
    lineage, and they never get an outcome;
  - ``shadow`` seals: a TEST candidate's reads (ADR 0018 K7), never delivered to Silver;
  - transport rejects (``reason`` set on an ``intake`` seal): metadata only, never a
    valid ``ConnectorEvent`` (ADR 0019 section 3.1, ND3), never given an outcome;
  - an ``intake`` seal not decided by :func:`outcome_deadline`: the broker de-duplicates
    per UTC day, so a re-read after the item's day is a new seal, and the old one is never
    decided (a batch held past midnight, or lost: NB-023 counts it as unaccounted). An
    outcome recorded after the deadline does not make it ``ready``, so a row passed over
    is never shipped later inside a range already shipped.
"""

import json
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import ConnectorId, Sha256Hex, Slug
from vibesoar_contracts.layers import (
    DEFAULT_EXTERNAL_CAP,
    MAX_ITEM_BYTES,
    BronzeOutcome,
    BronzeStep,
    ReasonCode,
    RequestName,
)
from vibesoar_db.models import BronzeEvent, BronzeItemOutcome
from vibesoar_layers.backend import BronzeRow
from vibesoar_layers.bronze import (
    HOUR,
    NEVER_EXPORTED_STEPS,
    OUTCOME_GRACE,
    OUTCOME_OF_ITEM,
    DecidedOutcome,
    HourDigest,
    hour_of,
    leaves,
    outcome_deadline,
    root_hash,
    with_outcome,
)
from vibesoar_policy.classification import rank


class ExportRefused(Exception):  # noqa: N818 - named like the refusal it carries
    """An export the guardrail LG8 refuses; ``code`` is the reason."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"export refused: {code}")


class BronzeExportRow(BaseModel):
    """One row of ``bronze.events`` on an external backend; snake_case like its columns."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    source_id: ConnectorId
    connector_version: int | None = Field(default=None, ge=1)
    request_name: RequestName | None = None
    event_kind: str = Field(min_length=1, max_length=64)
    occurred_at: datetime
    received_at: datetime
    received_date: date
    entity_ids: list[str] = Field(max_length=100)
    payload: str | None = Field(default=None, max_length=MAX_ITEM_BYTES)
    """The canonical JSON as stored; ``null`` when the budget dropped it."""
    payload_sha256: Sha256Hex
    classification: Classification
    testing: bool
    outcome: BronzeOutcome
    reason: ReasonCode | None = None
    flow_id: Slug | None = None
    flow_version: int | None = Field(default=None, ge=1)
    seal_hour: datetime


__all__ = [
    "EXPORT_FIELDS",
    "NEVER_EXPORTED_STEPS",
    "OUTCOME_GRACE",
    "OUTCOME_OF_ITEM",
    "BronzeExportRow",
    "DecidedOutcome",
    "ExportRefused",
    "ExportState",
    "allowed",
    "check_cap",
    "export_row",
    "export_state",
    "exported_hour_digest",
    "leaves",
    "ndjson_line",
    "outcome_deadline",
    "with_outcome",
]

EXPORT_FIELDS: Final = tuple(BronzeExportRow.model_fields)
"""The column allowlist, in order (ADR 0019 section 6.2)."""


def check_cap(cap: Classification) -> None:
    """Refuse a backend cap above ``confidential`` (``cap_too_high``)."""
    if rank(cap) > rank(DEFAULT_EXTERNAL_CAP):
        raise ExportRefused("cap_too_high")


def allowed(classification: Classification, cap: Classification = DEFAULT_EXTERNAL_CAP) -> bool:
    """Whether a row of ``classification`` may go to a backend with ``cap``."""
    return rank(cap) <= rank(DEFAULT_EXTERNAL_CAP) and rank(classification) <= rank(cap)


class ExportState(StrEnum):
    """What the shipper does with one unshipped row (see the module docstring)."""

    READY = "ready"
    WAITING = "waiting"
    NEVER = "never"


def export_state(row: BronzeRow, decided: DecidedOutcome | None, now: datetime) -> ExportState:
    """Whether ``row`` ships now, waits for its outcome, or never leaves (module docstring).
    A transport reject (ND3) never leaves, nor does a row that is not a broker row at all."""
    if row.step in NEVER_EXPORTED_STEPS:
        return ExportState.NEVER
    if row.outcome is not None:
        return ExportState.READY
    if row.step is not BronzeStep.INTAKE or row.reason is not None:
        return ExportState.NEVER
    deadline = outcome_deadline(row.received_at)
    if decided is None:
        return ExportState.WAITING if now <= deadline else ExportState.NEVER
    return ExportState.READY if decided.decided_at <= deadline else ExportState.NEVER


async def exported_hour_digest(
    session: AsyncSession, source_id: str, hour: datetime, at: datetime
) -> HourDigest:
    """The count and root hash of what an external backend holds of one source and sealed
    hour once everything that leaves has shipped: the hour's non-canary rows that leave at
    ``at`` (:func:`leaves`). Without broker seals it is the hour's seal (every row of the
    legacy path leaves); with them it leaves out the rows that stay home. The caller has
    set system scope."""
    hour = hour_of(hour)
    pairs = (
        await session.execute(
            select(BronzeEvent.id, BronzeEvent.payload_sha256)
            .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
            .where(
                BronzeEvent.source_id == source_id,
                BronzeEvent.received_at >= hour,
                BronzeEvent.received_at < hour + HOUR,
                BronzeEvent.testing.is_(False),
                leaves(at),
            )
        )
    ).all()
    return HourDigest(row_count=len(pairs), root_sha256=root_hash((i, s) for i, s in pairs))


def export_row(row: BronzeRow, *, cap: Classification = DEFAULT_EXTERNAL_CAP) -> BronzeExportRow:
    """The export of ``row`` for a backend with ``cap``, or :class:`ExportRefused`. A broker
    seal is exported only with its outcome (:func:`with_outcome`); without one, and for the
    steps that never leave, it is refused (``export_schema``). A validation error would quote
    the input, so only the code is named."""
    check_cap(cap)
    if rank(row.classification) > rank(cap):
        raise ExportRefused("classification_cap")
    if row.outcome is None or row.step in NEVER_EXPORTED_STEPS:
        raise ExportRefused("export_schema")
    received = row.received_at.astimezone(UTC)
    try:
        return BronzeExportRow(
            id=str(row.id),
            source_id=row.source_id,
            connector_version=row.connector_version,
            request_name=row.request_name,
            event_kind=row.event_kind,
            occurred_at=row.occurred_at.astimezone(UTC),
            received_at=received,
            received_date=received.date(),
            entity_ids=list(row.entity_ids),
            payload=row.payload,
            payload_sha256=row.payload_sha256,
            classification=row.classification,
            testing=row.testing,
            outcome=row.outcome,
            reason=row.reason,
            flow_id=row.flow_id,
            flow_version=row.flow_version,
            seal_hour=hour_of(received),
        )
    except ValidationError:
        raise ExportRefused("export_schema") from None


def ndjson_line(row: BronzeExportRow) -> bytes:
    """One line of a shipped ``.ndjson`` file: canonical JSON and a newline."""
    data = row.model_dump(mode="json")
    return (
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        + b"\n"
    )
