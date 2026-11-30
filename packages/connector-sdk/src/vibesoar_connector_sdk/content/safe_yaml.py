"""The safe YAML loader of connector definitions (ADR 0018 section 5, CN-T4).

The document is built from the parser's events, never by PyYAML's constructors, so no
object is ever made from a tag. Refused, each with the schema path where it occurs:

- anchors, aliases and the merge key ``<<`` (no "billion laughs", no hidden reuse);
- every explicit tag (``!!python/object``, ``!!str``, ``!custom``);
- duplicate keys, non-string keys, keys outside printable ASCII (Unicode look-alikes);
- plain scalars that YAML 1.1 and YAML 1.2 read differently (``yes``, ``on``, ``0777``,
  ``0x1f``, ``1:30``, ``2026-11-02``, ``.inf``, ``1e3``): quote them;
- control, format (bidi, zero width), private-use and unassigned characters in strings;
- more than one document, a document that is not a mapping, nesting deeper than 32;
- more than ``max_bytes`` (256 KiB for ``connector.yaml``), or bytes that are not UTF-8.

The result is plain JSON: ``dict``, ``list``, ``str``, ``int``, ``float``, ``bool``,
``None``. The loader stops at the first refusal.
"""

import math
import re
import unicodedata
from dataclasses import dataclass, field

import yaml
from yaml.events import (
    AliasEvent,
    CollectionEndEvent,
    CollectionStartEvent,
    DocumentStartEvent,
    MappingStartEvent,
    NodeEvent,
    ScalarEvent,
    SequenceStartEvent,
)

from vibesoar_connector_sdk.content.refusals import (
    ROOT_PATH,
    DefinitionRefusedError,
    Refusal,
    RefusalReason,
    schema_path,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import MAX_DEFINITION_BYTES

MAX_DEPTH = 32
MAX_KEY_LENGTH = 128
MAX_SAFE_INTEGER = 2**53

_NULL = frozenset({"null", "~", ""})
_INT = re.compile(r"^-?(0|[1-9][0-9]*)$")
_FLOAT = re.compile(r"^-?(0|[1-9][0-9]*)\.[0-9]+$")
_KEY = re.compile(r"^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$")
_YAML11_TYPED = (
    re.compile(r"^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$"),
    re.compile(
        r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?"
        r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
    ),
    re.compile(
        r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+"
        r"|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$"
    ),
    re.compile(r"^(?:<<|=|~|null|Null|NULL)$"),
    re.compile(
        r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)"
        r"[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$"
    ),
)
_YAML12_TYPED = (
    re.compile(r"^(?:null|Null|NULL|~|true|True|TRUE|false|False|FALSE)$"),
    re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$"),
    re.compile(
        r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
        r"|[-+]?\.(?:inf|Inf|INF)|\.nan|\.NaN|\.NAN)$"
    ),
)
_ALLOWED_CONTROLS = frozenset({"\n", "\t"})
_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"})


def has_refused_character(text: str) -> bool:
    """A control, format, private-use, unassigned or line-separator character (other than
    a newline or a tab): the characters a reviewer cannot see (CN-T4)."""
    return any(
        char not in _ALLOWED_CONTROLS and unicodedata.category(char) in _REFUSED_CATEGORIES
        for char in text
    )


class _RefusedError(Exception):
    def __init__(self, path: str, reason: RefusalReason) -> None:
        super().__init__(reason.value)
        self.refusal = Refusal(path, reason)


@dataclass
class _Frame:
    path: tuple[str | int, ...]
    container: dict[str, JsonValue] | list[JsonValue]
    key: str | None = None
    keys: set[str] = field(default_factory=set)


class _Builder:
    def __init__(self, max_depth: int) -> None:
        self.max_depth = max_depth
        self.stack: list[_Frame] = []
        self.root: JsonValue = None
        self.has_root = False
        self.documents = 0

    def current_path(self) -> str:
        if not self.stack:
            return ROOT_PATH
        top = self.stack[-1]
        if isinstance(top.container, dict):
            return schema_path(*top.path, *([top.key] if top.key is not None else []))
        return schema_path(*top.path, len(top.container))

    def _child_path(self) -> tuple[str | int, ...]:
        top = self.stack[-1]
        if isinstance(top.container, dict):
            return (*top.path, top.key or "")
        return (*top.path, len(top.container))

    def _expects_key(self) -> bool:
        return (
            bool(self.stack)
            and isinstance(self.stack[-1].container, dict)
            and (self.stack[-1].key is None)
        )

    def _attach(self, value: JsonValue) -> None:
        if not self.stack:
            self.root, self.has_root = value, True
            return
        top = self.stack[-1]
        if isinstance(top.container, dict):
            top.container[top.key or ""] = value
            top.key = None
        else:
            top.container.append(value)

    def event(self, event: object) -> None:
        if isinstance(event, DocumentStartEvent):
            self.documents += 1
            if self.documents > 1:
                raise _RefusedError(ROOT_PATH, RefusalReason.MULTIPLE_DOCUMENTS)
            return
        if isinstance(event, CollectionEndEvent):
            self.stack.pop()
            return
        if not isinstance(event, NodeEvent):
            return
        if isinstance(event, AliasEvent):
            raise _RefusedError(self.current_path(), RefusalReason.YAML_ALIAS)
        if event.anchor is not None:
            raise _RefusedError(self.current_path(), RefusalReason.YAML_ANCHOR)
        if isinstance(event, ScalarEvent | CollectionStartEvent) and event.tag is not None:
            raise _RefusedError(self.current_path(), RefusalReason.YAML_TAG)
        if self._expects_key():
            self._key(event)
        elif isinstance(event, ScalarEvent):
            self._attach(self._scalar(event))
        elif isinstance(event, MappingStartEvent | SequenceStartEvent):
            self._collection(event)

    def _key(self, event: NodeEvent) -> None:
        top = self.stack[-1]
        if not isinstance(event, ScalarEvent):
            raise _RefusedError(schema_path(*top.path), RefusalReason.KEY_NOT_STRING)
        key = event.value
        path = schema_path(*top.path, key)
        if event.style is None:
            if key == "<<":
                raise _RefusedError(path, RefusalReason.YAML_MERGE_KEY)
            if _typed(key):
                raise _RefusedError(path, RefusalReason.KEY_NOT_STRING)
        if not _KEY.match(key) or len(key) > MAX_KEY_LENGTH:
            reason = (
                RefusalReason.NON_ASCII_KEY
                if any(not char.isascii() or not char.isprintable() for char in key)
                else RefusalReason.INVALID_KEY
            )
            raise _RefusedError(path, reason)
        if key in top.keys:
            raise _RefusedError(path, RefusalReason.DUPLICATE_KEY)
        top.keys.add(key)
        top.key = key

    def _scalar(self, event: ScalarEvent) -> JsonValue:
        value = event.value
        path = self.current_path()
        if event.style is not None:
            if has_refused_character(value):
                raise _RefusedError(path, RefusalReason.CONTROL_CHARACTER)
            return value
        if value in _NULL:
            return None
        if value in {"true", "false"}:
            return value == "true"
        if _INT.match(value):
            number = int(value)
            if abs(number) > MAX_SAFE_INTEGER:
                raise _RefusedError(path, RefusalReason.NUMBER_TOO_LARGE)
            return number
        if _FLOAT.match(value):
            real = float(value)
            if not math.isfinite(real) or abs(real) > MAX_SAFE_INTEGER:
                raise _RefusedError(path, RefusalReason.NUMBER_TOO_LARGE)
            return real
        if _typed(value):
            raise _RefusedError(path, RefusalReason.AMBIGUOUS_SCALAR)
        if has_refused_character(value):
            raise _RefusedError(path, RefusalReason.CONTROL_CHARACTER)
        return value

    def _collection(self, event: MappingStartEvent | SequenceStartEvent) -> None:
        if len(self.stack) >= self.max_depth:
            raise _RefusedError(self.current_path(), RefusalReason.TOO_DEEP)
        path = self._child_path() if self.stack else ()
        container: dict[str, JsonValue] | list[JsonValue] = (
            {} if isinstance(event, MappingStartEvent) else []
        )
        self._attach(container)
        self.stack.append(_Frame(path=path, container=container))


def _typed(plain: str) -> bool:
    """A plain scalar YAML 1.1 or YAML 1.2 would read as something other than a string."""
    return any(p.match(plain) for p in (*_YAML11_TYPED, *_YAML12_TYPED))


def decode_text(data: str | bytes, *, max_bytes: int, path: str = ROOT_PATH) -> str:
    """UTF-8 text of at most ``max_bytes``, or a refusal (``too_large``, ``not_utf8``)."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if len(raw) > max_bytes:
        raise DefinitionRefusedError([Refusal(path, RefusalReason.TOO_LARGE)])
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DefinitionRefusedError([Refusal(path, RefusalReason.NOT_UTF8)]) from None


def load_yaml(
    data: str | bytes,
    *,
    max_bytes: int = MAX_DEFINITION_BYTES,
    max_depth: int = MAX_DEPTH,
) -> dict[str, JsonValue]:
    """Parse one YAML document into a JSON object, or raise ``DefinitionRefusedError``
    with the path and reason of the first problem."""
    text = decode_text(data, max_bytes=max_bytes)
    builder = _Builder(max_depth)
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            builder.event(event)
    except _RefusedError as refused:
        raise DefinitionRefusedError([refused.refusal]) from None
    except yaml.YAMLError:
        refusal = Refusal(builder.current_path(), RefusalReason.YAML_SYNTAX)
        raise DefinitionRefusedError([refusal]) from None
    if not builder.has_root or not isinstance(builder.root, dict):
        raise DefinitionRefusedError([Refusal(ROOT_PATH, RefusalReason.NOT_A_MAPPING)])
    return builder.root
