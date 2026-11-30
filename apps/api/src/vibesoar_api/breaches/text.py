"""The free text of a breach: assessment fields, authority drafts, notice sections.

Every text goes through the same steps before it is stored (NFR-07, NFR-11):

1. **Normalised:** Unicode NFC, line breaks ``\\n``, control and invisible format
   characters removed (bidi overrides, zero-width characters). Something visible remains.
2. **Rendered** through ``vibesoar_markdown.render`` (markdown-it without HTML, then nh3):
   what is stored is exactly what the feed and the preview show.
3. **CID removed** (drafts and notices, ADR 0028 PD3): every e-mail address, and every
   name, login and identifier of a person or a ``cid`` entity of the breach's graph and of
   its parent's (as far as the caller sees them), becomes ``[removed]``.
4. **Refused** when a CID pattern remains (an IBAN with a valid checksum, a payment card
   number passing Luhn, a Swiss AHV number: ``vibesoar_api.portal.text.looks_like_cid``),
   in the stored text, its NFKC form and its rendered text: 422 ``cid_pattern_remains``.

Step 4 also runs on the assessment's free text (stricter than PD3, which names drafts
only): the assessment holds categories and counts, never account numbers.
"""

import unicodedata
from collections.abc import Iterable

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.portal.text import looks_like_cid, rendered_text
from vibesoar_compliance.draft import (
    MAIL_PERSONAL,
    MIN_SCRUB_LENGTH,
    USER_IDENTIFIERS,
    key_of,
    scrub,
)
from vibesoar_compliance.facts import TicketFacts
from vibesoar_compliance.signals import is_cid, strings
from vibesoar_contracts.enums import EntityKind, ErrorCode

CID_PATTERN_REMAINS = "cid_pattern_remains"
_ALLOWED_CONTROLS = frozenset({"\n", "\t"})


def invalid(field: str, reason: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field, "reason": reason})


def _strip_invisible(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if ch in _ALLOWED_CONTROLS or unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Co", "Cn"}
    )


def normalise(raw: str, field: str, *, required: bool = True) -> str:
    """Steps 1 and 2. An empty text is allowed only when not ``required``."""
    text = unicodedata.normalize("NFC", raw).replace("\r\n", "\n").replace("\r", "\n")
    text = "\n".join(line.rstrip() for line in _strip_invisible(text).split("\n")).strip()
    if not text:
        if required:
            raise invalid(field, "empty", "The text has no visible content")
        return ""
    if not rendered_text(text).strip():
        raise invalid(field, "empty", "The text has no visible content")
    return text


def refuse_cid_patterns(text: str, field: str) -> None:
    """Step 4: 422 ``cid_pattern_remains``."""
    if not text:
        return
    candidates = (text, unicodedata.normalize("NFKC", text), rendered_text(text))
    if any(looks_like_cid(c) for c in candidates):
        raise invalid(
            field,
            CID_PATTERN_REMAINS,
            "Remove account, card or AHV numbers: breach texts carry categories and counts only",
        )


def personal_values(facts: Iterable[TicketFacts]) -> set[str]:
    """Names, logins and identifiers of the people and ``cid`` entities in the graphs."""
    values: set[str] = set()
    for ticket in facts:
        for entity in ticket.entities:
            if entity.kind is EntityKind.USER or is_cid(entity):
                values.update({entity.display_name, key_of(entity.id)})
                for key in USER_IDENTIFIERS:
                    values.update(strings(entity.attributes.get(key)))
                if is_cid(entity):
                    for key, value in entity.attributes.items():
                        if key != "classification":
                            values.update(strings(value))
            if entity.kind is EntityKind.MAIL:
                for key in MAIL_PERSONAL:
                    values.update(strings(entity.attributes.get(key)))
    return {v.strip() for v in values if len(v.strip()) >= MIN_SCRUB_LENGTH}


def remove_cid(text: str, values: Iterable[str]) -> tuple[str, bool]:
    """Step 3: the text without e-mail addresses and the graph's personal values, and
    whether anything was removed."""
    cleaned = scrub(text, values, keep_addresses=set())
    return cleaned, cleaned != text


def stored_text(raw: str, field: str, values: Iterable[str]) -> tuple[str, bool]:
    """Steps 1 to 4 for a draft or a notice section: the text to store, and whether CID
    was removed."""
    text = normalise(raw, field)
    cleaned, removed = remove_cid(text, values)
    refuse_cid_patterns(cleaned, field)
    return cleaned, removed
