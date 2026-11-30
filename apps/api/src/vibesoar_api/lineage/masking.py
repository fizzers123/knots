"""Masking a raw Bronze payload by need-to-know (NFR-07; ADR 0017 G3 and G13).

A raw payload is the connector's own JSON: KNOTS does not know which of its fields hold
client data. So, failing closed:

1. **CID** (G3, ``vibesoar_policy.masking``). When the item or its work item is ``cid``
   and the caller has no ``cid.reveal`` on the work item, every top-level value is masked
   (the field names stay, like ``mask_fields`` with every field named).
2. **Need-to-know envelopes** (G13, ``vibesoar_policy.need_to_know``), at any depth: a
   value under ``uebaHr`` (``ALWAYS_RESTRICTED``) or an object with ``"restricted": true``
   is shown only when ``need_to_know.may_read`` allows it (a working business role, the
   ``need-to-know:<topic>`` grant, clearance); otherwise it is masked. Unmasked envelopes
   are reported, so the view's audit record names them (field paths, never values).
3. Anything nested deeper than :data:`MAX_DEPTH` is masked as a whole.

Masked values become ``[masked]`` (``vibesoar_contracts.layers.MASKED``). The masked and
revealed paths are dotted field names (``FieldPath``); a path a ``FieldPath`` cannot
carry (a key with spaces, say) is masked all the same but not listed.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from pydantic import JsonValue, TypeAdapter, ValidationError

from vibesoar_contracts.layers import MASKED, FieldPath
from vibesoar_policy.model import Subject
from vibesoar_policy.need_to_know import is_restricted_attribute, may_read

MAX_DEPTH: Final = 32
MAX_PATHS: Final = 200
"""``BronzeRawItem.masked_fields`` holds at most this many paths."""
_PATH: Final = TypeAdapter(FieldPath)


@dataclass
class Masked:
    payload: dict[str, JsonValue]
    masked_fields: list[str] = field(default_factory=list)
    revealed_fields: list[str] = field(default_factory=list)


def _path(parent: str, key: str) -> str:
    return f"{parent}.{key}" if parent else key


def _note(paths: list[str], path: str) -> None:
    if len(paths) >= MAX_PATHS or path in paths:
        return
    try:
        _PATH.validate_python(path)
    except ValidationError:
        return
    paths.append(path)


class _Walker:
    def __init__(self, subject: Subject) -> None:
        self.subject = subject
        self.masked: list[str] = []
        self.revealed: list[str] = []

    def value(self, value: JsonValue, path: str, depth: int) -> JsonValue:
        if isinstance(value, dict):
            if depth >= MAX_DEPTH:
                _note(self.masked, path)
                return MASKED
            return self.mapping(value, path, depth + 1)
        if isinstance(value, list):
            if depth >= MAX_DEPTH:
                _note(self.masked, path)
                return MASKED
            return [self.value(v, _path(path, str(i)), depth + 1) for i, v in enumerate(value)]
        return value

    def mapping(
        self, values: Mapping[str, JsonValue], parent: str, depth: int
    ) -> dict[str, JsonValue]:
        result: dict[str, JsonValue] = {}
        for key, value in values.items():
            path = _path(parent, key)
            if is_restricted_attribute(key, value):
                if may_read(self.subject, value):
                    _note(self.revealed, path)
                    result[key] = value
                else:
                    _note(self.masked, path)
                    result[key] = MASKED
                continue
            result[key] = self.value(value, path, depth)
        return result


def mask_payload(payload: Mapping[str, JsonValue], subject: Subject, *, reveal_cid: bool) -> Masked:
    """A masked copy of ``payload`` for ``subject``; the input is never changed."""
    if not reveal_cid:
        masked: list[str] = []
        result: dict[str, JsonValue] = {}
        for key, value in payload.items():
            if value is None:
                result[key] = None
                continue
            result[key] = MASKED
            _note(masked, key)
        return Masked(payload=result, masked_fields=masked)
    walker = _Walker(subject)
    shown = walker.mapping(payload, "", 0)
    return Masked(payload=shown, masked_fields=walker.masked, revealed_fields=walker.revealed)
