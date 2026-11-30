"""One batch of a Silver run: the sealed items of one read of a source (NB-036, ND10).

A batch is what the broker sealed and delivered for one intake tick (``events`` or
``inventory``) or one scheduled ``inventory`` tick (NB-034), as the Silver notebook reads
it from ``bronze.<source>`` (``knots.items.SealedItem``):

- ``id`` and ``sha256``: the seal (``bronze_events.id``, ``payload_sha256``);
- ``request``: the declared request that fetched it;
- ``data``: the sealed payload, what Bronze keeps (an event's payload, the whole inventory
  item), so a run from the durable queue reads exactly what a live run read;
- ``record``: the declared record mapping's result in full (``ConnectorEvent`` with its
  payload, or ``InventoryItem``).

The live path holds the items in memory; the durable queue keeps only their keys and reads
them back from ``bronze_events``. A seal without a payload (Bronze off, the byte budget, a
transport reject) cannot be read back: it is counted (``unrecoverable``), never hidden.
"""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, Literal
from uuid import UUID

from pydantic import JsonValue

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem

JsonObject = dict[str, JsonValue]
Operation = Literal["events", "inventory"]
OPERATIONS: Final = ("events", "inventory")


@dataclass(frozen=True, slots=True)
class SealedKey:
    """The key of a sealed item's row in ``bronze_events``."""

    received_at: datetime
    item_id: UUID

    def to_json(self) -> list[JsonValue]:
        return [self.received_at.isoformat(), str(self.item_id)]


def wire_item(
    item_id: UUID,
    sha256: str,
    request: str,
    payload: JsonObject,
    value: ConnectorEvent | InventoryItem,
) -> JsonObject:
    """A sealed item as a Silver notebook reads it (``knots.protocol.ITEM_FIELDS``)."""
    record: JsonValue = value.model_dump(mode="json", by_alias=True)
    return {
        "id": str(item_id),
        "sha256": sha256,
        "request": request,
        "data": payload,
        "record": record,
    }


@dataclass(frozen=True)
class SilverBatch:
    """The sealed items of one read of ``source``, in the order fetched."""

    source: str
    operation: Operation
    observed_at: datetime
    """When the read was made: every record's ``observedAt`` (the notebook's parameter)."""
    items: tuple[JsonObject, ...] = ()
    keys: tuple[SealedKey, ...] = ()
    unrecoverable: int = 0
    """Items of the read whose seal holds no payload (counted, not in ``items``)."""
    testing: bool = field(default=False)
    sealed_refused: tuple[tuple[str, int], ...] = ()
    """The read's items the seal refused (never delivered, so not in ``items``), as counts
    per reject code (AN-050: a ``taxii-cti`` read's ``cti.ingested`` counts them). Not part
    of :attr:`key`: the sealed set is the delivered items."""

    def __post_init__(self) -> None:
        if len(self.items) != len(self.keys):
            msg = "one key per item"
            raise ValueError(msg)
        if self.observed_at.tzinfo is None:
            msg = "observed_at is timezone-aware"
            raise ValueError(msg)

    def __repr__(self) -> str:
        return f"SilverBatch({self.source!r}, {self.operation}, items={len(self.items)})"

    @property
    def key(self) -> str:
        """The sealed set's hash: the idempotency key of the batch (source, operation and
        every item's id and hash, in order)."""
        digest = hashlib.sha256()
        digest.update(f"{self.source}\n{self.operation}\n".encode())
        for item in self.items:
            digest.update(f"{item.get('id')}:{item.get('sha256')}\n".encode())
        return digest.hexdigest()

    def key_of(self, item_id: str) -> SealedKey | None:
        for item, key in zip(self.items, self.keys, strict=True):
            if item.get("id") == item_id:
                return key
        return None


def event_of(
    row_payload: str, transport_id: str, kind: str, occurred_at: datetime, entity_ids: Sequence[str]
) -> tuple[JsonObject, ConnectorEvent] | None:
    """An event again from its seal (``bronze_events``): the payload and the columns."""
    try:
        payload: JsonValue = json.loads(row_payload)
        if not isinstance(payload, dict):
            return None
        return payload, ConnectorEvent(
            id=transport_id,
            kind=kind,
            occurred_at=occurred_at,
            entity_ids=list(entity_ids),
            payload=payload,
        )
    except ValueError:
        return None


def inventory_of(row_payload: str) -> tuple[JsonObject, InventoryItem] | None:
    """An inventory item again from its seal: the sealed payload is the whole item."""
    try:
        payload: JsonValue = json.loads(row_payload)
        if not isinstance(payload, dict):
            return None
        return payload, InventoryItem.model_validate(payload)
    except ValueError:
        return None


__all__ = [
    "OPERATIONS",
    "JsonObject",
    "Operation",
    "SealedKey",
    "SilverBatch",
    "event_of",
    "inventory_of",
    "wire_item",
]
