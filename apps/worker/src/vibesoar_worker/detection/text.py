"""Producer text as plain text (KN-013 review L1).

Titles and names from products are attacker-influenced. ``plain_text`` makes them one
line: control and format characters (including bidirectional overrides) removed,
whitespace collapsed, at most ``limit`` characters. Markdown writers escape the result
again; the UI shows it as text.
"""

import re
import unicodedata

_SPACE = re.compile(r"\s+")


def plain_text(value: str, limit: int = 300) -> str:
    kept = "".join(
        " " if ch.isspace() else ch
        for ch in unicodedata.normalize("NFC", value)
        if ch.isspace() or unicodedata.category(ch)[0] != "C"
    )
    return _SPACE.sub(" ", kept).strip()[:limit].rstrip()
