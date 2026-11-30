"""What a flow emits, validated against the contract before anything reaches a store.

:class:`RunSink` receives every record of one run over the channel:

- ``signal``: :class:`SignalRecord` (strict: unknown fields rejected), for an item of the
  batch, at most one outcome per item. The intake validates it again (``Signal``).
- ``entity``: the contract ``Entity``.
- ``context_section``: the contract ``ContextSection``.
- decision records (``score``, ``assessment``, ``verdict``, ``detection``; SIMPLE S2):
  the contract models of ``vibesoar_contracts.decisions``, strictly (``knots.decisions``).
  A record names the ``subject`` of a batch item; one score, assessment or verdict per
  item, detections at most once per rule and item. A broken record marks its item
  ``rejected`` (with the schema **field names**, never values), so the decision falls
  back to the KNOTS default.

A record that breaks its schema, names an item that is not in the batch, or repeats an
item's outcome is **rejected and counted**, never kept. The same holds for ``skip``: a
reason must come from :data:`REASONS` (else ``flow_rejected``), and field names are
kept only if they are keys of the item's own payload (or list indexes), so a flow cannot
pass values out through them (the intake logs both). Counts are all that leave a run
for admins.
"""

import json
from dataclasses import dataclass, field
from typing import Final, Self

from knots.decisions import RecordError, validate_record
from knots.protocol import DECISION_RECORDS, MAX_RECORD_BYTES, RecordKind
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.decisions import (
    MAX_DETECTIONS_PER_ITEM,
    AssessmentRecord,
    DetectionRecord,
    ScoreRecord,
    VerdictRecord,
)
from vibesoar_contracts.entities import Entity
from vibesoar_worker.signals.normalisers import Outcome, SignalRecord, Status

type JsonObject = dict[str, JsonValue]

REASONS: Final = frozenset({"schema", "bad_time", "empty_title", "normaliser_error"})
"""The rejection codes a flow may report (those of the KN-013 normalisers); any other is
``flow_rejected`` (review H2: a code is not a channel either)."""
MAX_FIELDS: Final = 20
MAX_KEYS: Final = 2000


def _keys(value: JsonValue, found: set[str], depth: int = 0) -> None:
    if depth > 24 or len(found) > MAX_KEYS:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            found.add(key)
            _keys(child, found, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _keys(child, found, depth + 1)


def _size(record: JsonObject) -> int:
    return len(json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode())


@dataclass
class RunSink:
    """The records of one run. ``items`` are the batch items by id."""

    items: dict[str, JsonObject]
    max_records: int
    outcomes: dict[str, Outcome] = field(default_factory=dict)
    signals: list[SignalRecord] = field(default_factory=list)
    entities: list[tuple[Entity, str | None]] = field(default_factory=list)
    sections: list[tuple[ContextSection, str | None]] = field(default_factory=list)
    accepted: int = 0
    rejected: int = 0
    reasons: dict[str, int] = field(default_factory=dict)
    subjects: dict[str, str] = field(default_factory=dict)
    """Decision flows: the subject of each decision item -> its item id."""
    decisions: dict[str, ScoreRecord | AssessmentRecord | VerdictRecord] = field(
        default_factory=dict
    )
    """Decision flows: the score, assessment or verdict of each item, by item id."""
    detections: dict[str, list[DetectionRecord]] = field(default_factory=dict)
    rejected_items: dict[str, tuple[str, ...]] = field(default_factory=dict)
    """Decision items whose record was rejected, with the schema fields that failed."""

    @classmethod
    def for_batch(cls, batch: list[JsonObject], *, factor: int = 4) -> Self:
        items = {str(i.get("id")): i for i in batch if isinstance(i.get("id"), str)}
        subjects = {
            str(i.get("subject")): key
            for key, i in items.items()
            if i.get("kind") == "decision" and isinstance(i.get("subject"), str)
        }
        return cls(items=items, max_records=max(100, factor * len(batch) + 100), subjects=subjects)

    @property
    def full(self) -> bool:
        return self.accepted + self.rejected >= self.max_records

    def _reject(self, reason: str) -> bool:
        self.rejected += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1
        return False

    def accept(self, kind: RecordKind, record: JsonObject, item: str | None) -> bool:
        if _size(record) > MAX_RECORD_BYTES:
            return self._reject("oversize")
        if kind in DECISION_RECORDS:
            return self._decision(kind, record)
        try:
            if kind is RecordKind.SIGNAL:
                return self._signal(record, item)
            if kind is RecordKind.ENTITY:
                entity = Entity.model_validate(record)
                self.entities.append((entity, item if item in self.items else None))
            else:
                section = ContextSection.model_validate(record)
                self.sections.append((section, item if item in self.items else None))
        except (ValidationError, ValueError, RecursionError):
            return self._reject("record_schema")
        self.accepted += 1
        return True

    def _decision(self, kind: RecordKind, record: JsonObject) -> bool:
        subject = record.get("subject")
        item = self.subjects.get(subject) if isinstance(subject, str) else None
        if item is None:
            return self._reject("unknown_item")
        try:
            validated = validate_record(kind, record)
        except RecordError as error:
            self.rejected_items.setdefault(item, error.fields)
            return self._reject("record_schema")
        if isinstance(validated, DetectionRecord):
            fired = self.detections.setdefault(item, [])
            if len(fired) >= MAX_DETECTIONS_PER_ITEM or any(
                d.rule_id == validated.rule_id for d in fired
            ):
                return self._reject("repeated_item")
            fired.append(validated)
        else:
            if item in self.decisions or item in self.outcomes:
                self.rejected_items.setdefault(item, ("subject",))
                return self._reject("repeated_item")
            self.decisions[item] = validated
        self.accepted += 1
        return True

    def _signal(self, record: JsonObject, item: str | None) -> bool:
        if item is None or item not in self.items:
            return self._reject("unknown_item")
        if item in self.outcomes:
            return self._reject("repeated_item")
        try:
            signal = SignalRecord.model_validate(record)
        except (ValidationError, ValueError, RecursionError):
            self.outcomes[item] = Outcome(item, Status.REJECTED, reason="record_schema")
            return self._reject("record_schema")
        self.outcomes[item] = Outcome(
            item, Status.EMITTED, record=signal.model_dump(mode="json", by_alias=True)
        )
        self.signals.append(signal)
        self.accepted += 1
        return True

    def skip(self, item: str, reason: str | None, fields: list[str]) -> None:
        if item not in self.items or item in self.outcomes or item in self.decisions:
            self._reject("unknown_item" if item not in self.items else "repeated_item")
            return
        if reason is None:
            self.outcomes[item] = Outcome(item, Status.IGNORED)
            return
        code = reason if reason in REASONS else "flow_rejected"
        allowed: set[str] = {"(root)"}
        _keys(self.items[item], allowed)
        kept = tuple(
            f
            for f in fields[:MAX_FIELDS]
            if len(f) <= 200 and all(p.isdigit() or p in allowed for p in f.split("."))
        )
        self.outcomes[item] = Outcome(item, Status.REJECTED, reason=code, fields=kept)

    def outcomes_for(self, ids: list[str]) -> list[Outcome]:
        """One outcome per id in order; an item the flow said nothing about is rejected
        (``normaliser_error``), never stored unvalidated."""
        return [
            self.outcomes.get(i, Outcome(i, Status.REJECTED, reason="normaliser_error"))
            for i in ids
        ]

    @property
    def output_count(self) -> int:
        return self.accepted
