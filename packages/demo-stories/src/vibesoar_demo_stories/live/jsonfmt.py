"""JSON as Prettier writes it (``prettier --check`` runs over the checkout, ``var/`` too).

Objects always one key per line; an array on one line when it holds no object and fits
in 100 columns with what follows it on that line, else one element per line; two-space
indent, a final newline. ``json`` escaping for strings and numbers.
"""

import json
from typing import Final

from vibesoar_contracts.base import JsonValue

WIDTH: Final = 100
"""``printWidth`` of the repository's ``.prettierrc.json``."""
INDENT: Final = "  "


def _scalar(value: JsonValue) -> str:
    return json.dumps(value)


def _value(value: JsonValue, depth: int, prefix: int, suffix: int) -> str:
    """``value`` starting at column ``prefix``, followed by ``suffix`` characters."""
    pad = INDENT * (depth + 1)
    close = INDENT * depth
    if isinstance(value, dict):
        if not value:
            return "{}"
        entries = list(value.items())
        lines = []
        for index, (key, item) in enumerate(entries):
            comma = 1 if index < len(entries) - 1 else 0
            head = f"{pad}{json.dumps(key)}: "
            lines.append(head + _value(item, depth + 1, len(head), comma) + ("," * comma))
        return "{\n" + "\n".join(lines) + "\n" + close + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if not any(isinstance(item, dict | list) for item in value):
            flat = "[" + ", ".join(_scalar(item) for item in value) + "]"
            if prefix + len(flat) + suffix <= WIDTH:
                return flat
        lines = []
        for index, item in enumerate(value):
            comma = 1 if index < len(value) - 1 else 0
            lines.append(pad + _value(item, depth + 1, len(pad), comma) + ("," * comma))
        return "[\n" + "\n".join(lines) + "\n" + close + "]"
    return _scalar(value)


def dumps(value: JsonValue) -> str:
    return _value(value, 0, 0, 0) + "\n"
