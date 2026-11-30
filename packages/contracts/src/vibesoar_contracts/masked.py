"""Which fields of an answer are masked for its reader (NFR-07, AN-079).

A ticket, a context section, a breach's assessment, draft, notice and register entry and a
reporting obligation carry ``maskedFields``: the names of the fields whose value the API
replaced for this reader, because the reader has no need to know. A free text holds the
marker ``[CID masked]`` for API clients that read it; every other field is withheld
(``null``, ``[]``, ``{}``), so a masked answer still validates against its own schema and
never shows a person, a team or a priority (AN-085). A client decides what is masked from
this list only, never by comparing a value with the marker or with an empty value. A real
text that equals the marker is not masked.

Naming:

- each object has its own closed enum (``TicketMaskedField``, ...), never free text;
- a name is the field's JSON (camelCase) name on the object;
- a field of a sub-object is its dotted path from the object (``signOff.note``);
- a field inside a list is named once for every item, without an index
  (``sections.textMd``: the text of every section, ``obligations.deadlines.delayReason``:
  the delay reason of every deadline of every obligation that has one);
- the list is empty for a reader who reads every value, and names a field only where the
  API replaced its value for this reader (a field it leaves as it is, an empty free text
  of an assessment for example, is not named).
"""

from collections.abc import Sequence
from enum import StrEnum
from typing import Final

MASK_MARKER: Final = "[CID masked]"
"""The marker a masked free text holds (``vibesoar_policy.CID_MASK``)."""

MASKED_FIELDS_DESCRIPTION: Final = (
    "The fields whose value the API replaced for this reader (NFR-07, AN-079): JSON names, a "
    "sub-object's field as its dotted path, a field of a list's items once without an index. "
    "A free text keeps the marker for API clients that read it; any other field is withheld "
    "(null, an empty list or object, AN-085). Decide from this list only, never by comparing "
    "a value with the marker or with an empty value. Empty for a reader who reads every value."
)


def unique_masked(names: Sequence[StrEnum]) -> None:
    """Each masked field is named once."""
    if len(set(names)) != len(names):
        msg = "maskedFields names each field once"
        raise ValueError(msg)
