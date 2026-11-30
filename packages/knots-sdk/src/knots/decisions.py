"""Strict validation of decision records (SIMPLE S2), shared by the worker and
``knots.testing``.

A record is validated against its contract model (``vibesoar_contracts.decisions``) in
strict JSON mode: no coercion (``"14"`` is not a score), unknown fields rejected. A
failure is a :class:`RecordError` that names the **schema fields** that failed
(``score``, ``factors.0.points``), never the values. The point's own rules (allowed
verdicts and subjects) are checked by :func:`check_point`; the capability's catalog of
finding kinds, message keys and factor names by the worker (``DecisionSpec``).

Platform code: a flow never imports it (``knots.notebook.FORBIDDEN_KNOTS``).
"""

import json
from collections.abc import Mapping

from pydantic import ValidationError

from knots._errors import MAX_NAMED_FIELDS, RecordError
from knots.protocol import DECISION_RECORDS, RecordKind
from vibesoar_contracts.decisions import (
    DECISION_POINTS,
    RECORD_MODELS,
    DecisionRecord,
    DecisionRecordKind,
    subject_kind,
)
from vibesoar_contracts.flows import DecisionPoint


def record_kind(kind: RecordKind) -> DecisionRecordKind:
    if kind not in DECISION_RECORDS:
        msg = "not a decision record"
        raise ValueError(msg)
    return DecisionRecordKind(kind.value)


def schema_fields(error: ValidationError) -> tuple[str, ...]:
    """The failing locations of ``error`` as dotted paths (field names and indexes)."""
    paths = [".".join(str(p) for p in e["loc"]) or "(root)" for e in error.errors()]
    return tuple(dict.fromkeys(paths))[:MAX_NAMED_FIELDS]


def validate_record(kind: RecordKind, record: Mapping[str, object]) -> DecisionRecord:
    """The record as its contract model, or :class:`RecordError`."""
    decision_kind = record_kind(kind)
    model = RECORD_MODELS[decision_kind]
    try:
        data = json.dumps(dict(record), allow_nan=False)
    except (TypeError, ValueError):
        raise RecordError(decision_kind.value, ("(root)",)) from None
    try:
        return model.model_validate_json(data, strict=True)
    except ValidationError as error:
        raise RecordError(decision_kind.value, schema_fields(error)) from None


def check_point(point: DecisionPoint, record: DecisionRecord) -> None:
    """The decision point's own rules: its record kind, subjects and verdicts."""
    spec = DECISION_POINTS[point]
    if RECORD_MODELS[spec.record] is not type(record):
        raise RecordError(spec.record.value, ("(kind)",))
    if subject_kind(record.subject) not in spec.subjects:
        raise RecordError(spec.record.value, ("subject",))
    verdict = getattr(record, "verdict", None)
    if verdict is not None and verdict not in spec.verdicts:
        raise RecordError(spec.record.value, ("verdict",))


__all__ = [
    "RecordError",
    "check_point",
    "record_kind",
    "schema_fields",
    "validate_record",
]
