"""CID masking for serializers (NFR-07).

Serializers dump a model to JSON, then mask the fields named in ``cidFields`` unless the
caller has need-to-know (``can(subject, Action.CID_REVEAL, resource)``). Free text keeps
the marker; every other field is withheld (``null``, ``[]``, ``{}``), so a masked answer
still validates against its own schema (AN-085).
"""

from collections.abc import Collection, Iterable, Mapping

from pydantic import JsonValue

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.masked import MASK_MARKER

CID_MASK = MASK_MARKER

DEFAULT_CID_TICKET_FIELDS = ("title", "descriptionMd")
"""Masked on every ``cid`` ticket without need-to-know, even if ``cidFields`` is empty.
They are the ticket's free text, so they are also the fields that keep the marker."""


def mask_fields(
    payload: Mapping[str, JsonValue],
    cid_fields: Iterable[str],
    *,
    reveal: bool,
    text_fields: Collection[str] = DEFAULT_CID_TICKET_FIELDS,
) -> dict[str, JsonValue]:
    """Return a copy of ``payload`` with every non-empty CID field replaced (NFR-07, AN-085).

    ``cid_fields`` are JSON (camelCase) names. A free text named in ``text_fields`` keeps
    the marker ``CID_MASK``; every other field is withheld: a list becomes ``[]``, an
    object ``{}``, anything else ``null``. So an enum, an id, a time or a list never holds
    the marker and the payload keeps its schema, and a person, a team or a priority is
    never shown. Absent and null fields stay as they are, so masking never invents data.
    The input is never changed.
    """
    result = dict(payload)
    if reveal:
        return result
    for name in cid_fields:
        value = result.get(name)
        if value is not None:
            result[name] = CID_MASK if name in text_fields else withheld(value)
    return result


def withheld(value: JsonValue) -> JsonValue:
    """The empty value of ``value``'s JSON type that stands for a withheld field."""
    if isinstance(value, list):
        return []
    if isinstance(value, dict):
        return {}
    return None


def mask_text(text: str, *, contains_cid: bool, reveal: bool) -> str:
    """Free text such as an activity entry is masked as a whole when it holds CID."""
    if contains_cid and not reveal:
        return CID_MASK
    return text


ACTIVITY_REF_FIELDS = ("entityRef", "eventRef")
"""Set to null on activity of ``cid`` tickets without need-to-know (they may name clients)."""


DATE_FIELDS = ("updatedAt", "closedAt")
"""The ticket's dates that ``cidFields`` may name. Where one is masked, every time that
equals or bounds it is withheld as well (AN-105): its neighbours."""

DATE_NEIGHBOURS = ("sla",)
"""The ticket's own fields that follow a masked date (AN-105): a met SLA clock stops at the
transition that met it, so its ``metAt`` is the ``closedAt`` and bounds the ``updatedAt``,
and ``breached`` with ``dueAt`` bounds both. The whole list is withheld (``[]``), the
stricter choice: what the reader without need to know does not work on, they do not need."""


def masks_dates(masked: Collection[str]) -> bool:
    """``masked`` (JSON names of a ticket's masked fields) masks one of its dates, so every
    time around them is withheld too (AN-105): the activity entries' times, the approval
    steps' decision times, the SLA clocks."""
    return any(name in masked for name in DATE_FIELDS)


def ticket_fields_to_mask(classification: Classification, cid_fields: Iterable[str]) -> list[str]:
    """Fail closed: a ``cid`` ticket always masks its free text, plus its ``cidFields``, and
    a masked date takes its neighbours with it (:data:`DATE_NEIGHBOURS`, AN-105)."""
    names = list(cid_fields)
    if classification is Classification.CID:
        names = [
            *DEFAULT_CID_TICKET_FIELDS,
            *(n for n in names if n not in DEFAULT_CID_TICKET_FIELDS),
        ]
    if masks_dates(names):
        names += [n for n in DATE_NEIGHBOURS if n not in names]
    return names


def mask_activity(
    payload: Mapping[str, JsonValue], *, cid_context: bool, contains_cid: bool, reveal: bool
) -> dict[str, JsonValue]:
    """Mask an activity entry (JSON). ``cid_context``: the entry or its ticket is ``cid``.

    In a ``cid`` context everything that may name a client is masked whatever
    ``containsCid`` says; elsewhere ``containsCid`` masks the text.
    """
    result = dict(payload)
    if reveal:
        return result
    if cid_context:
        result["textMd"] = CID_MASK
        for name in ACTIVITY_REF_FIELDS:
            if name in result:
                result[name] = None
    elif contains_cid:
        result["textMd"] = CID_MASK
    return result
