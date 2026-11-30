"""Items of a product's page sealed as the broker does, for a Silver notebook's TEST
pipeline and scenarios (NB-036): no notebook code runs here.

Each element is mapped with the declared record (ND2) of the request of the source's
Bronze intake notebook that fetched it (``knots.testing.map_record``, the broker's
pointer rules), validated as today's transport does (``ConnectorEvent`` or
``InventoryItem``), and given the id and hash a replay gives it (UUIDv5 of source,
request and the payload's canonical SHA-256). An element whose record does not map or
does not validate is a transport reject: it never reaches Silver, as in PROD.
"""

import hashlib
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

from knots.connector import Refused
from knots.testing import SEAL_NAMESPACE, canonical, map_record
from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_worker.silver_records.batch import (
    JsonObject,
    Operation,
    SealedKey,
    SilverBatch,
    wire_item,
)

EVENT_KEY: Final = "id"
"""An events record maps ``id``; an inventory record ``entityId``."""


class SealingError(ValueError):
    """The request is not an intake read of the source with a record mapping."""


@dataclass
class Sealed:
    items: list[JsonObject] = field(default_factory=list)
    keys: list[SealedKey] = field(default_factory=list)
    rejects: int = 0
    operations: set[str] = field(default_factory=set)

    def batch(self, source: str, observed_at: datetime) -> SilverBatch:
        operation: Operation = "inventory" if self.operations == {"inventory"} else "events"
        return SilverBatch(source, operation, observed_at, tuple(self.items), tuple(self.keys))


def mapping_of(intake: NotebookMeta, request: str) -> tuple[Operation, Mapping[str, JsonValue]]:
    declared = intake.requests.get(request)
    record = declared.record if declared is not None else None
    if not isinstance(record, dict):
        raise SealingError(request)
    return ("events" if EVENT_KEY in record else "inventory"), record


def envelope_list(intake: NotebookMeta, request: str) -> str | None:
    declared = intake.requests.get(request)
    response = declared.response if declared is not None else None
    envelope = response.get("envelope") if isinstance(response, dict) else None
    found = envelope.get("list") if isinstance(envelope, dict) else None
    return found if isinstance(found, str) else None


def seal(
    source: str,
    intake: NotebookMeta,
    elements: Sequence[tuple[str, JsonObject]],
    received_at: datetime,
) -> Sealed:
    """``(request, element)`` pairs sealed in order."""
    sealed = Sealed()
    for request, element in elements:
        operation, mapping = mapping_of(intake, request)
        try:
            record = map_record(mapping, element)
            value: ConnectorEvent | InventoryItem = (
                ConnectorEvent.model_validate(record)
                if operation == "events"
                else InventoryItem.model_validate(record)
            )
        except (Refused, ValidationError):
            sealed.rejects += 1
            continue
        payload: JsonObject = (
            dict(value.payload)
            if isinstance(value, ConnectorEvent)
            else value.model_dump(mode="json", by_alias=True)
        )
        digest = hashlib.sha256(canonical(payload)).hexdigest()
        item_id = uuid.uuid5(SEAL_NAMESPACE, f"{source}\n{request}\n{digest}")
        sealed.items.append(wire_item(item_id, digest, request, payload, value))
        sealed.keys.append(SealedKey(received_at, item_id))
        sealed.operations.add(operation)
    return sealed


__all__ = ["Sealed", "SealingError", "envelope_list", "mapping_of", "seal"]
