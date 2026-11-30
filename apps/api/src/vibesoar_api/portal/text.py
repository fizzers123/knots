"""The portal's only free text: the justification and the report description (ADR 0012).

Server side (NFR-11), before anything is stored:

- Unicode NFC, line breaks normalised, control and invisible format characters removed
  (bidi overrides, zero-width characters), at most ``MAX_LINES`` lines.
- Something visible must remain.
- It must render through ``vibesoar_markdown.render`` (markdown-it without HTML, then
  nh3), so what is stored is exactly what the feed and the preview show.
- Text that looks like client identifying data is refused (IBAN with a valid mod-97
  checksum, a payment card number passing Luhn, a Swiss AHV number, with spaces, dots or
  dashes as separators): the portal is used by the whole bank and must not collect CID by
  accident (NFR-07). The check runs on the NFKC form of the raw input (full-width digits
  count) and on the rendered text with its tags stripped (markup cannot split a number).
- Links are defanged (``https://`` becomes ``hxxps[://]``): text from thousands of
  people must not hand analysts clickable links, so it never renders as one.

Interpolated catalog values (names from the directory or the inventory) are escaped with
``escape`` so they never become markdown.
"""

import html
import re
import unicodedata

from vibesoar_api.activity.notes import escape
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode
from vibesoar_markdown import render

MAX_LINES = 60
_ALLOWED_CONTROLS = frozenset({"\n", "\t"})
_SEP = r"[ .\-]?"
_IBAN = re.compile(
    rf"\b([A-Z]{{2}}[0-9]{{2}}(?:{_SEP}[A-Z0-9]{{4}}){{2,7}}(?:{_SEP}[A-Z0-9]{{1,4}})?)\b"
)
_CARD = re.compile(r"(?<![0-9])(?:[0-9][ .\-]?){12,18}[0-9](?![0-9])")
_AHV = re.compile(rf"\b756{_SEP}[0-9]{{4}}{_SEP}[0-9]{{4}}{_SEP}[0-9]{{2}}\b")
_TAG = re.compile(r"<[^>]*>")
_LINK = re.compile(r"(?i)\bhttp(s?)://")

__all__ = ["escape", "free_text", "quote"]


def _invalid(field: str, reason: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field, "reason": reason})


def _iban_valid(candidate: str) -> bool:
    compact = re.sub(r"[ .\-]", "", candidate)
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def _luhn(number: str) -> bool:
    total = 0
    for index, ch in enumerate(reversed(number)):
        digit = int(ch)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def looks_like_cid(text: str) -> bool:
    upper = text.upper()
    if any(_iban_valid(m.group(1)) for m in _IBAN.finditer(upper)):
        return True
    for match in _CARD.finditer(text):
        digits = re.sub(r"[ .\-]", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return True
    return _AHV.search(text) is not None


def _strip_invisible(text: str) -> str:
    kept: list[str] = []
    for ch in text:
        category = unicodedata.category(ch)
        if ch in _ALLOWED_CONTROLS or category not in {"Cc", "Cf", "Cs", "Co", "Cn"}:
            kept.append(ch)
    return "".join(kept)


def _client_data(field: str) -> ApiError:
    return _invalid(
        field,
        "possible_client_data",
        "Remove account, card or AHV numbers: the portal must not hold client data",
    )


def rendered_text(text: str) -> str:
    """What a reader sees: the rendered HTML without tags, entities decoded."""
    return html.unescape(_TAG.sub("", render(text)))


def defang(text: str) -> str:
    return _LINK.sub(lambda m: f"hxxp{m.group(1)}[://]", text)


def free_text(raw: str, field: str) -> str:
    """The cleaned text, or ``422`` with ``details.field`` and ``details.reason``."""
    if looks_like_cid(_strip_invisible(unicodedata.normalize("NFKC", raw))):
        raise _client_data(field)
    text = unicodedata.normalize("NFC", raw).replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_invisible(text)
    lines = [line.rstrip() for line in text.split("\n")]
    text = "\n".join(lines).strip()
    if not text or not any(ch.isalnum() for ch in text):
        raise _invalid(field, "empty", "The text has no visible content")
    if len(lines) > MAX_LINES:
        raise _invalid(field, "too_many_lines", f"At most {MAX_LINES} lines")
    if looks_like_cid(text):
        raise _client_data(field)
    visible = rendered_text(text)
    if not visible.strip():
        raise _invalid(field, "empty", "The text has no visible content")
    if looks_like_cid(unicodedata.normalize("NFKC", visible)):
        raise _client_data(field)
    return defang(text)


def quote(text: str) -> str:
    """The person's text as a block quote, so it can never pass for the fields above it."""
    return "\n".join(f"> {line}" if line else ">" for line in text.split("\n"))
