"""A YAML reader for configuration documents that refuses every trick (CF-T3).

It reads the event stream of PyYAML's safe parser and builds plain values itself, so no
constructor runs and nothing is resolved implicitly beyond what a document needs:

- **refused:** anchors, aliases, explicit tags (``!!python/...``, ``!!str``), directives
  (``%YAML``, ``%TAG``), more than one document per file, a duplicate key, a key that is
  not a string, an empty file, bytes that are not UTF-8;
- **nesting:** more than ``MAX_DEPTH`` (32) levels of mappings and sequences is refused
  (``too_large``, CF-T3) at the node that crosses it, and reading stops there: no
  document of the schema nests that deep, and nothing after the reader (the schema, the
  compiler) ever walks a structure deep enough to exhaust the stack;
- **plain scalars:** ``true`` and ``false`` are booleans, ``null``, ``~`` and nothing are
  null, an optional sign and decimal digits are an integer; everything else, quoted or
  not, is a string. No YAML 1.1 surprises: ``on``, ``no`` and ``yes`` are strings, there
  are no dates, floats, octals, sexagesimals or merge keys (``<<``).

Every refusal names the path of the node it found the problem at.
"""

import re
from dataclasses import dataclass, field

import yaml

from vibesoar_policy.config.refusals import ConfigRefusedError, Refusal, RefusalReason, path_of

type Plain = str | int | bool | list[Plain] | dict[str, Plain] | None
"""What a document is made of after reading."""

MAX_DEPTH = 32
"""Levels of mappings and sequences in one document (the schema needs at most six)."""
MAX_PATH = 300
"""The longest schema path a failure carries (``SchemaPath`` of the contract)."""
_INT = re.compile(r"^[-+]?[0-9]+$")
_MAX_DIGITS = 18
_NULL = frozenset({"", "~", "null"})


def _plain_scalar(value: str) -> Plain:
    if value in _NULL:
        return None
    if value == "true":
        return True
    if value == "false":
        return False
    if _INT.match(value) and len(value.lstrip("+-")) <= _MAX_DIGITS:
        return int(value)
    return value


@dataclass
class _Frame:
    """A mapping or sequence being built, and where it is."""

    path: list[str | int]
    mapping: dict[str, Plain] | None = None
    sequence: list[Plain] | None = None
    key: str | None = None
    key_pending: bool = True
    invalid_key: bool = False
    seen: set[str] = field(default_factory=set)


class _TooDeepError(Exception):
    """Stops reading at the first node nested deeper than ``MAX_DEPTH``."""


def _short_path(document: str, parts: list[str | int]) -> str:
    """The path of ``parts``, cut back to its deepest parent of at most ``MAX_PATH``
    characters (a deep node's full path may be longer than a failure carries)."""
    for end in range(len(parts), -1, -1):
        path = path_of(document, parts[:end])
        if len(path) <= MAX_PATH:
            return path
    return document


class _Reader:
    def __init__(self, document: str) -> None:
        self.document = document
        self.refusals: list[Refusal] = []
        self.stack: list[_Frame] = []
        self.root: Plain = None
        self.documents = 0

    def refuse(self, parts: list[str | int], reason: RefusalReason) -> None:
        self.refusals.append(Refusal(path_of(self.document, parts), reason))

    def here(self) -> list[str | int]:
        """The path of the node the next event starts."""
        if not self.stack:
            return []
        frame = self.stack[-1]
        if frame.sequence is not None:
            return [*frame.path, len(frame.sequence)]
        if frame.key_pending or frame.key is None:
            return frame.path
        return [*frame.path, frame.key]

    def check_node(self, event: yaml.ScalarEvent | yaml.CollectionStartEvent) -> None:
        """No anchor and no tag of any kind (``!!str``, ``!``, ``!python/...``)."""
        if event.anchor is not None:
            self.refuse(self.here(), RefusalReason.YAML_ANCHOR)
        if event.tag is not None:
            self.refuse(self.here(), RefusalReason.YAML_TAG)

    def add(self, value: Plain, *, key_text: str | None = None) -> None:
        """Put a finished node into its parent, or make it the root."""
        if not self.stack:
            self.root = value
            return
        frame = self.stack[-1]
        if frame.sequence is not None:
            frame.sequence.append(value)
            return
        if frame.mapping is None:
            return
        if frame.key_pending:
            frame.key_pending = False
            if key_text is None:
                self.refuse(frame.path, RefusalReason.NON_STRING_KEY)
                frame.invalid_key = True
                frame.key = None
                return
            if key_text in frame.seen:
                self.refuse([*frame.path, key_text], RefusalReason.DUPLICATE_KEY)
                frame.invalid_key = True
            frame.seen.add(key_text)
            frame.key = key_text
            return
        if frame.key is not None and not frame.invalid_key:
            frame.mapping[frame.key] = value
        frame.key = None
        frame.key_pending = True
        frame.invalid_key = False

    def read(self, text: str) -> Plain:
        try:
            for event in yaml.parse(text, Loader=yaml.SafeLoader):
                self.event(event)
        except _TooDeepError:
            pass
        except yaml.YAMLError:
            self.refuse([], RefusalReason.YAML_SYNTAX)
        if self.documents == 0 and not self.refusals:
            self.refuse([], RefusalReason.EMPTY_DOCUMENT)
        if self.refusals:
            raise ConfigRefusedError(self.refusals)
        return self.root

    def event(self, event: yaml.Event) -> None:
        if isinstance(event, yaml.DocumentStartEvent):
            self.documents += 1
            if self.documents > 1:
                self.refuse([], RefusalReason.MULTIPLE_DOCUMENTS)
            if event.version is not None or event.tags:
                self.refuse([], RefusalReason.YAML_DIRECTIVE)
            return
        if isinstance(event, yaml.AliasEvent):
            self.refuse(self.here(), RefusalReason.YAML_ALIAS)
            self.add(None)
            return
        if isinstance(event, yaml.ScalarEvent):
            self.scalar(event)
            return
        if isinstance(event, yaml.CollectionStartEvent) and len(self.stack) >= MAX_DEPTH:
            self.refusals.append(
                Refusal(_short_path(self.document, self.here()), RefusalReason.TOO_LARGE)
            )
            raise _TooDeepError
        if isinstance(event, yaml.MappingStartEvent):
            self.check_node(event)
            self.stack.append(_Frame(path=self.here(), mapping={}))
            return
        if isinstance(event, yaml.SequenceStartEvent):
            self.check_node(event)
            self.stack.append(_Frame(path=self.here(), sequence=[]))
            return
        if isinstance(event, yaml.MappingEndEvent | yaml.SequenceEndEvent):
            frame = self.stack.pop()
            value: Plain = frame.mapping if frame.mapping is not None else frame.sequence
            self.add(value)

    def scalar(self, event: yaml.ScalarEvent) -> None:
        self.check_node(event)
        plain = event.style is None or event.style == ""
        value: Plain = _plain_scalar(event.value) if plain else event.value
        top = self.stack[-1] if self.stack else None
        if top is not None and top.mapping is not None and top.key_pending:
            self.add(value, key_text=value if isinstance(value, str) else None)
        else:
            self.add(value)


def read_yaml(document: str, raw: bytes) -> Plain:
    """The plain value of one configuration file. ``document`` names it in paths
    (``roles`` for ``config/rbac/roles.yaml``). Raises :class:`ConfigRefusedError`."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigRefusedError([Refusal(document, RefusalReason.NOT_UTF8)]) from None
    if text.startswith("﻿"):
        raise ConfigRefusedError([Refusal(document, RefusalReason.NOT_UTF8)])
    return _Reader(document).read(text)
