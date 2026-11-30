"""Sealing: every item the broker fetched is written with its hash before anyone sees it
(ADR 0021 section 3, decisions ND3 and ND4, NB-012).

The broker splits every page by the declared envelope (``paging.py``), runs today's
transport checks on every item, and hands **all** items of the call to a
:class:`SealSink`. Only when the sink has confirmed every item does the caller get
anything back: the items that passed the checks, and the **sealed set** of the call (the
id, hash, size and state of every item, rejects included). So a notebook can neither drop
nor rewrite an item it fetched, and the intake can deliver what was sealed without asking
the notebook.

- **The transport checks** are the intake's: the record mapping and ``ConnectorEvent``
  (or ``InventoryItem``) validation (``transport_schema``), a payload deeper than 24
  levels (``too_deep``) and one larger than 64 KiB (``oversize``). A reject is sealed as
  metadata only (hash, size, reason, never its payload) and never delivered.
- **Fail closed:** a sink that raises, or that confirms fewer, more or other items than it
  was given, fails the call with ``seal_failed`` (:class:`SealFailedError`). Nothing is
  delivered, nothing is retried, and the caller's cursor does not move.
- **Optional:** a ``DeclarativeConnector`` or a broker without a :class:`Sealer` behaves
  byte for byte as before (the golden wire log). Nothing in today's runtime passes one.

The sink owns the storage (``vibesoar_layers.sealing.BronzeSealWriter``): the item id,
the canonical hash, the byte budget, the source's ceiling and metadata-only seals when
Bronze recording is off. This module never sees a database.

Logs and errors carry the connector, the request, the step, counts and codes, never a
value (CG16).
"""

import json
import logging
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from typing import Final, Protocol
from uuid import UUID

from vibesoar_connector_sdk.broker.broker import BrokerSession, Collected
from vibesoar_connector_sdk.broker.mapping import (
    RecordMappingError,
    map_event,
    map_inventory_item,
)
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.errors import PermanentConnectorError
from vibesoar_connector_sdk.models import ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.plan import RecordMapping
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.layers import BROKER_STEPS, MAX_ITEM_BYTES, BronzeStep
from vibesoar_contracts.notebooks import NotebookRefusal

log = logging.getLogger("vibesoar.connector.broker")

LOG_EVENT: Final = "broker_seal"
MAX_DEPTH: Final = 24
"""The deepest payload a normaliser ever sees (the intake's ``MAX_DEPTH``)."""
MIN_ITEM_BYTES: Final = 1024
UNMAPPED_KIND: Final = "unmapped"
"""The kind of a sealed item whose record did not map (``transport_schema``)."""
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class TransportReject(StrEnum):
    """Why an item failed the transport checks (``vibesoar_contracts.layers.
    TRANSPORT_REJECTS``). It is sealed as metadata only and never delivered."""

    TRANSPORT_SCHEMA = "transport_schema"
    """The record does not map, or the result is not a valid SDK model."""
    TOO_DEEP = "too_deep"
    """The payload nests deeper than :data:`MAX_DEPTH`."""
    OVERSIZE = "oversize"
    """The payload is larger than the item limit (64 KiB, the largest a Bronze row holds)."""


class SealState(StrEnum):
    """What the sink kept of one item. Every state is a seal: there is never no seal."""

    STORED = "stored"
    """The payload and its hash."""
    METADATA_ONLY = "metadata_only"
    """The hash and size: Bronze recording is off, or the item has a value no row can hold."""
    BUDGET = "budget"
    """The hash and size: the source's byte budget of the UTC day is spent."""
    REJECTED = "rejected"
    """A transport reject: the hash, the size and the reason, never the payload."""
    DUPLICATE = "duplicate"
    """Already sealed on the same UTC day with the same hash, step and testing flag: the
    receipt names that row (its ``received_at``)."""


@dataclass(frozen=True, slots=True)
class SealContext:
    """One sealed call: the source (the connector id), the declared request and the step
    (``intake``, ``request`` or ``shadow``), the definition version and ``testing``."""

    source_id: str
    request_name: str
    step: BronzeStep
    connector_version: int | None = None
    testing: bool = False

    def __post_init__(self) -> None:
        if self.step not in BROKER_STEPS:
            msg = "the broker seals with the steps intake, request or shadow only"
            raise ValueError(msg)
        if self.connector_version is not None and self.connector_version < 1:
            msg = "a connector version is positive"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class SealCandidate:
    """One fetched item, as the sink gets it.

    ``transport_id`` is the product's id of the item (``ConnectorEvent.id``, the entity
    id of an inventory item); ``None`` for an item without one (a query answer's item, a
    record that did not map): the sink then keys it by its hash. ``payload`` is what a
    Silver step would read (the event's payload, the whole inventory item, the raw
    record); for a reject the sink keeps its hash and size only. ``size`` is the payload's
    compact JSON in bytes, as the intake measures it.
    """

    event_kind: str
    occurred_at: datetime | None
    size: int
    transport_id: str | None = field(default=None, repr=False)
    entity_ids: tuple[str, ...] = field(default=(), repr=False)
    payload: Mapping[str, JsonValue] = field(default_factory=dict, repr=False)
    reject: TransportReject | None = None


@dataclass(frozen=True, slots=True)
class SealReceipt:
    """The sink's confirmation of one candidate, in the order it was given.

    ``received_at`` and ``item_id`` name the Bronze row that holds the seal (the key of
    ``bronze_outcomes``); ``size`` is the item's true size, also when the row could only
    hold less."""

    item_id: UUID
    received_at: datetime
    sha256: str
    size: int
    state: SealState


class SealSink(Protocol):
    """Writes one call's items durably and confirms each, or raises. It must have
    committed when it returns: the items reach the caller right after."""

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]: ...


@dataclass(frozen=True, slots=True)
class SealedEntry:
    """One item of a sealed set: its receipt, its transport reject, its time (an event's
    ``occurredAt``) and whether the caller got it."""

    item_id: UUID
    received_at: datetime
    sha256: str
    size: int
    state: SealState
    reject: TransportReject | None
    occurred_at: datetime | None
    delivered: bool


@dataclass(frozen=True, slots=True)
class SealedSet:
    """Every item one call sealed, in the order fetched: ids and hashes, never a value.

    The items the caller got are :meth:`delivered`, in the same order as the call's
    result (``value[i]`` is ``delivered()[i]``)."""

    source_id: str
    request_name: str
    step: BronzeStep
    entries: tuple[SealedEntry, ...] = ()

    def __repr__(self) -> str:
        return (
            f"SealedSet({self.source_id!r}, request={self.request_name!r}, "
            f"step={self.step.value}, items={len(self.entries)})"
        )

    def delivered(self) -> tuple[SealedEntry, ...]:
        return tuple(e for e in self.entries if e.delivered)

    def ids(self) -> frozenset[UUID]:
        """Every sealed item's id (a requests notebook's answer may cite only these)."""
        return frozenset(e.item_id for e in self.entries)

    def delivered_ids(self) -> frozenset[UUID]:
        return frozenset(e.item_id for e in self.entries if e.delivered)

    def rejects(self) -> dict[str, int]:
        """The transport rejects by reason (the intake counts them as today)."""
        return dict(Counter(e.reject.value for e in self.entries if e.reject is not None))

    def states(self) -> dict[str, int]:
        return dict(Counter(e.state.value for e in self.entries))

    def newest(self) -> datetime | None:
        """The newest ``occurredAt`` of a delivered item: how far a cursor may go (ND5)."""
        times = [e.occurred_at for e in self.entries if e.delivered and e.occurred_at]
        return max(times) if times else None

    def limited(self, count: int) -> "SealedSet":
        """The same set with only the first ``count`` delivered items still delivered (a
        query cut at its kind's ``maxItems``)."""
        entries: list[SealedEntry] = []
        kept = 0
        for entry in self.entries:
            if entry.delivered:
                kept += 1
                if kept > count:
                    entry = replace(entry, delivered=False)
            entries.append(entry)
        return replace(self, entries=tuple(entries))


@dataclass(frozen=True, slots=True)
class SealedRead[T]:
    """A sealed call's result (``value``) with its sealed set."""

    value: T
    sealed: SealedSet
    truncated: bool = False
    pages: int = 0

    def __repr__(self) -> str:
        return f"SealedRead({self.sealed!r}, pages={self.pages})"


class SealFailedError(PermanentConnectorError):
    """``seal_failed``: the sink did not confirm every item. Nothing was delivered.

    A ``PermanentConnectorError``: the product answered, so the connector's breaker is not
    touched. The message names the connector, the request and the code only."""

    code: Final = NotebookRefusal.SEAL_FAILED

    def __init__(self, connector_id: str, request: str | None) -> None:
        where = f"{connector_id}: {request}" if request else connector_id
        super().__init__(f"{where}: {self.code.value}")
        self.connector_id = connector_id
        self.request = request


def depth(value: JsonValue, limit: int = MAX_DEPTH) -> int:
    """Nesting depth of a JSON value, iteratively and at most ``limit + 1``."""
    deepest = 0
    stack: list[tuple[JsonValue, int]] = [(value, 1)]
    while stack:
        item, level = stack.pop()
        deepest = max(deepest, level)
        if deepest > limit:
            return deepest
        if isinstance(item, dict):
            stack.extend((v, level + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, level + 1) for v in item)
    return deepest


def payload_size(payload: Mapping[str, JsonValue]) -> int:
    """The compact JSON of ``payload`` in UTF-8 bytes, as the intake measures it (a lone
    surrogate counts as its three bytes instead of failing the measure)."""
    text = json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False)
    return len(text.encode("utf-8", "surrogatepass"))


def transport_reject(payload: Mapping[str, JsonValue], max_bytes: int) -> TransportReject | None:
    """The intake's checks, in its order: depth, then size."""
    if depth(dict(payload)) > MAX_DEPTH:
        return TransportReject.TOO_DEEP
    if payload_size(payload) > max_bytes:
        return TransportReject.OVERSIZE
    return None


type Candidate[T] = tuple[SealCandidate, T | None]
"""A candidate and what the caller gets for it, ``None`` for a reject."""
type Build[T] = Callable[[dict[str, JsonValue]], Candidate[T]]


def _unmapped(record: dict[str, JsonValue]) -> SealCandidate:
    return SealCandidate(
        event_kind=UNMAPPED_KIND,
        occurred_at=None,
        size=payload_size(record),
        payload=record,
        reject=TransportReject.TRANSPORT_SCHEMA,
    )


def event_candidate(
    mapping: RecordMapping, record: dict[str, JsonValue], *, max_bytes: int = MAX_ITEM_BYTES
) -> Candidate[ConnectorEvent]:
    """A record of an events read: mapped and validated as ``ConnectorEvent``, then the
    payload's depth and size. The sealed payload is the event's (as the intake's Bronze)."""
    try:
        event = map_event(mapping, record)
    except RecordMappingError:
        return _unmapped(record), None
    reject = transport_reject(event.payload, max_bytes)
    candidate = SealCandidate(
        event_kind=event.kind,
        occurred_at=event.occurred_at,
        size=payload_size(event.payload),
        transport_id=event.id,
        entity_ids=tuple(event.entity_ids),
        payload=event.payload,
        reject=reject,
    )
    return candidate, event if reject is None else None


def inventory_candidate(
    mapping: RecordMapping, record: dict[str, JsonValue], *, max_bytes: int = MAX_ITEM_BYTES
) -> Candidate[InventoryItem]:
    """A record of an inventory read: mapped and validated as ``InventoryItem``. The sealed
    payload is the whole item (``entityId``, ``kind``, ``displayName``, ``attributes``)."""
    try:
        item = map_inventory_item(mapping, record)
    except RecordMappingError:
        return _unmapped(record), None
    payload: dict[str, JsonValue] = item.model_dump(mode="json", by_alias=True)
    reject = transport_reject(payload, max_bytes)
    candidate = SealCandidate(
        event_kind=item.kind.value,
        occurred_at=None,
        size=payload_size(payload),
        transport_id=item.entity_id,
        entity_ids=(item.entity_id,),
        payload=payload,
        reject=reject,
    )
    return candidate, item if reject is None else None


def raw_candidate(
    kind: str, record: dict[str, JsonValue], *, max_bytes: int = MAX_ITEM_BYTES
) -> Candidate[dict[str, JsonValue]]:
    """An item without a record mapping (a query answer, a requests notebook's fetch): the
    record as it came, keyed by its hash; depth and size only."""
    reject = transport_reject(record, max_bytes)
    candidate = SealCandidate(
        event_kind=kind,
        occurred_at=None,
        size=payload_size(record),
        payload=record,
        reject=reject,
    )
    return candidate, record if reject is None else None


class Sealer:
    """A :class:`SealSink` bound to one connector's calls: builds the candidates, seals
    them, checks every receipt and only then returns. One per process and connector.

    ``max_item_bytes`` is the ``oversize`` limit, at most the 64 KiB a Bronze row holds.
    """

    def __init__(
        self,
        sink: SealSink,
        *,
        connector_version: int | None = None,
        testing: bool = False,
        max_item_bytes: int = MAX_ITEM_BYTES,
    ) -> None:
        if not MIN_ITEM_BYTES <= max_item_bytes <= MAX_ITEM_BYTES:
            msg = f"max_item_bytes must be between {MIN_ITEM_BYTES} and {MAX_ITEM_BYTES}"
            raise ValueError(msg)
        self._sink = sink
        self.connector_version = connector_version
        self.testing = testing
        self.max_item_bytes = max_item_bytes

    def __repr__(self) -> str:
        return f"Sealer(version={self.connector_version}, testing={self.testing})"

    def context(self, source_id: str, request_name: str, step: BronzeStep) -> SealContext:
        return SealContext(
            source_id=source_id,
            request_name=request_name,
            step=step,
            connector_version=self.connector_version,
            testing=self.testing,
        )

    def events(self, mapping: RecordMapping) -> Build[ConnectorEvent]:
        return lambda record: event_candidate(mapping, record, max_bytes=self.max_item_bytes)

    def inventory(self, mapping: RecordMapping) -> Build[InventoryItem]:
        return lambda record: inventory_candidate(mapping, record, max_bytes=self.max_item_bytes)

    def raw(self, kind: str) -> Build[dict[str, JsonValue]]:
        return lambda record: raw_candidate(kind, record, max_bytes=self.max_item_bytes)

    async def collect[T](
        self,
        session: BrokerSession,
        name: str,
        inputs: Inputs,
        *,
        base_path: str,
        step: BronzeStep,
        build: Build[T],
    ) -> SealedRead[list[T]]:
        """Every page of ``name`` (``BrokerSession.collect``: the same requests, checks
        and ceilings), each item checked by ``build``, all items sealed, then returned.
        A call that fails before its last page seals and delivers nothing."""
        collected = await session.collect(name, inputs, base_path=base_path)
        context = self.context(session.broker.connector_id, name, step)
        return await self.seal_collected(context, collected, build)

    async def seal_collected[T](
        self, context: SealContext, collected: Collected, build: Build[T]
    ) -> SealedRead[list[T]]:
        built = [build(record) for record in collected.items]
        candidates = [candidate for candidate, _ in built]
        receipts = await self.seal(context, candidates)
        entries = tuple(
            SealedEntry(
                item_id=receipt.item_id,
                received_at=receipt.received_at,
                sha256=receipt.sha256,
                size=receipt.size,
                state=receipt.state,
                reject=candidate.reject,
                occurred_at=candidate.occurred_at,
                delivered=value is not None,
            )
            for (candidate, value), receipt in zip(built, receipts, strict=True)
        )
        sealed = SealedSet(context.source_id, context.request_name, context.step, entries)
        values = [value for _, value in built if value is not None]
        return SealedRead(values, sealed, truncated=collected.truncated, pages=collected.pages)

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> tuple[SealReceipt, ...]:
        """The sink's receipts, each checked against its candidate; ``seal_failed``
        otherwise. Never retried. Every sink failure fails the call closed."""
        started = time.monotonic()
        try:
            receipts = tuple(await self._sink.seal(context, candidates))
        except Exception as error:
            self._log(context, candidates, started, failed=type(error).__name__)
            raise SealFailedError(context.source_id, context.request_name) from None
        if not _confirmed(candidates, receipts):
            self._log(context, candidates, started, failed="receipts")
            raise SealFailedError(context.source_id, context.request_name)
        self._log(context, candidates, started, failed=None)
        return receipts

    def _log(
        self,
        context: SealContext,
        candidates: Sequence[SealCandidate],
        started: float,
        *,
        failed: str | None,
    ) -> None:
        rejected = sum(1 for c in candidates if c.reject is not None)
        log.info(
            "%s connector=%s request=%s step=%s items=%d rejected=%d outcome=%s "
            "duration_ms=%d code=%s error=%s",
            LOG_EVENT,
            context.source_id,
            context.request_name,
            context.step.value,
            len(candidates),
            rejected,
            "ok" if failed is None else "failed",
            int((time.monotonic() - started) * 1000),
            "-" if failed is None else SealFailedError.code.value,
            failed or "-",
        )


def _confirmed(candidates: Sequence[SealCandidate], receipts: Sequence[SealReceipt]) -> bool:
    """One receipt per candidate, in order, each a seal of that candidate."""
    if len(receipts) != len(candidates):
        return False
    for candidate, receipt in zip(candidates, receipts, strict=True):
        if not isinstance(receipt, SealReceipt) or not _SHA256.match(receipt.sha256):
            return False
        if receipt.received_at.tzinfo is None or receipt.size < 0:
            return False
        if (candidate.reject is not None) != (receipt.state is SealState.REJECTED):
            return False
    return True


__all__ = [
    "LOG_EVENT",
    "MAX_DEPTH",
    "UNMAPPED_KIND",
    "SealCandidate",
    "SealContext",
    "SealFailedError",
    "SealReceipt",
    "SealSink",
    "SealState",
    "SealedEntry",
    "SealedRead",
    "SealedSet",
    "Sealer",
    "TransportReject",
    "depth",
    "event_candidate",
    "inventory_candidate",
    "payload_size",
    "raw_candidate",
    "transport_reject",
]
