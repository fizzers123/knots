"""Rules both sides of a script run apply the same way: the worker on a live run, the
replay broker (``knots.connector.testing``) in a script's test. Pure functions, standard
library only.

- :func:`param_allowed`: a value a script passes to a declared request param (type,
  pattern, length), as ``vibesoar_connector_sdk.broker.channel.param_allowed`` checks it;
- :func:`entity_key`: the ``entity_key`` filter of the broker (``device:laptop-zh-0412`` to
  ``laptop-zh-0412``);
- :func:`result_refusal`: what a script's result may carry. Targets only among the run's
  targets; a short message and ``data`` of numbers, flags and short strings; **no value
  the script read or sent** (:func:`taint`): a run record carries codes and counts, never
  a product's value.
"""

import re
from collections.abc import Iterable
from typing import Final

from knots.connector.protocol import (
    MAX_RESULT_DATA_KEYS,
    MAX_RESULT_MESSAGE,
    MAX_RESULT_STRING,
    Json,
)

HOSTNAME: Final = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
ENTITY_ID: Final = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")
DATA_KEY: Final = re.compile(r"^[a-z][A-Za-z0-9]{0,63}$")
TAINT_MIN_LENGTH: Final = 6
"""Strings shorter than this are not tracked (``Full``, ``ok``, ``true``): too common to
say anything about where a result's text came from."""

RESULT_INVALID: Final = "result_invalid"
RESULT_CARRIES_VALUE: Final = "result_carries_value"
RESULT_TARGET_REFUSED: Final = "result_target_refused"


def param_allowed(kind: str, pattern: str | None, max_length: int, value: str) -> bool:
    """A script's value for a declared param: ``kind`` is ``hostname``, ``entity_id`` or
    ``string``; the pattern is anchored; no control character."""
    if not value or len(value) > max_length or CONTROL.search(value):
        return False
    if kind == "hostname" and not HOSTNAME.fullmatch(value):
        return False
    if kind == "entity_id" and not ENTITY_ID.fullmatch(value):
        return False
    return pattern is None or re.fullmatch(pattern, value) is not None


def entity_key(entity_id: str) -> str:
    """The key of an entity id: ``device:laptop-zh-0412`` -> ``laptop-zh-0412``."""
    if not isinstance(entity_id, str) or not ENTITY_ID.fullmatch(entity_id):
        msg = "not an entity id"
        raise ValueError(msg)
    return entity_id.split(":", 1)[1]


def entity_ids(value: Json) -> list[str]:
    """Every entity id in a JSON value, in order, once: the targets of a replayed run when
    the test names none (the kinds' ``targets()`` are their entity id fields)."""
    found: list[str] = []

    def walk(node: Json) -> None:
        if isinstance(node, str):
            if ENTITY_ID.fullmatch(node) and node not in found:
                found.append(node)
        elif isinstance(node, list):
            for child in node:
                walk(child)
        elif isinstance(node, dict):
            for child in node.values():
                walk(child)

    walk(value)
    return found


def strings(value: Json) -> Iterable[str]:
    """Every string value in a JSON value (not the keys of objects: field names are no
    values)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for child in value:
            yield from strings(child)
    elif isinstance(value, dict):
        for child in value.values():
            yield from strings(child)


def taint(seen: Iterable[Json], known: Iterable[Json] = ()) -> frozenset[str]:
    """The strings of ``seen`` (answers and the values sent) that a result must not carry;
    the strings of ``known`` (the run's own params, already in the run record) are not
    counted."""
    own = {s for value in known for s in strings(value)}
    return frozenset(
        s for value in seen for s in strings(value) if len(s) >= TAINT_MIN_LENGTH and s not in own
    )


def _carries(text: str, tainted: frozenset[str]) -> bool:
    return any(value in text for value in tainted)


def result_refusal(
    targets: Json,
    message: Json,
    data: Json,
    *,
    allowed_targets: Iterable[str],
    tainted: frozenset[str],
) -> str | None:
    """``None`` if the result may be recorded, else the code that refuses it."""
    if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
        return RESULT_INVALID
    allowed = set(allowed_targets)
    if not all(isinstance(t, str) and t in allowed for t in targets):
        return RESULT_TARGET_REFUSED
    if message is not None:
        if not isinstance(message, str) or len(message) > MAX_RESULT_MESSAGE:
            return RESULT_INVALID
        if CONTROL.search(message):
            return RESULT_INVALID
        if _carries(message, tainted):
            return RESULT_CARRIES_VALUE
    if not isinstance(data, dict) or len(data) > MAX_RESULT_DATA_KEYS:
        return RESULT_INVALID
    for key, value in data.items():
        if not DATA_KEY.fullmatch(key):
            return RESULT_INVALID
        if value is None or isinstance(value, bool | int | float):
            continue
        if not isinstance(value, str) or len(value) > MAX_RESULT_STRING or CONTROL.search(value):
            return RESULT_INVALID
        if _carries(value, tainted):
            return RESULT_CARRIES_VALUE
    return None


__all__ = [
    "ENTITY_ID",
    "HOSTNAME",
    "RESULT_CARRIES_VALUE",
    "RESULT_INVALID",
    "RESULT_TARGET_REFUSED",
    "entity_ids",
    "entity_key",
    "param_allowed",
    "result_refusal",
    "strings",
    "taint",
]
