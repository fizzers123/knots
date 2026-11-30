"""The YAML front end (AN-073): playbook and detection rule files as the :class:`Content`
the checks read, and scenario files as their context.

The only module of the engine that imports ``yaml``, and :mod:`knots.lint` does not import
it, so the sandbox never loads a YAML parser. The loading is the playbook loader's
(``vibesoar_worker.playbooks.loader``): the safe loader only, no anchors or aliases, no
tags, no duplicate keys, at most ``MAX_YAML_BYTES``. A refusal names a line, never content.

The parser drops comments, so :func:`comments` finds them in the text (AN-082, KL-33):
a ``#`` at the start of a line or after whitespace that no scalar token of the scanner
covers. A ``#`` inside a quoted, plain or block scalar is part of its value, never a
comment; a block scalar's header line (``key: | # note``) is outside its value.
"""

import json
from collections.abc import Iterable
from dataclasses import replace
from typing import Final

import yaml

from knots._json import Json
from knots.lint._documents import MAX_YAML_BYTES, YamlRefusedError
from knots.lint._model import Content, ContentKind, LintContext, Sample, YamlComment

__all__ = [
    "MAX_YAML_BYTES",
    "YamlRefusedError",
    "comments",
    "documents",
    "kind_of",
    "parse",
    "yaml_content",
]


class _StrictLoader(yaml.SafeLoader):
    pass


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode) -> dict[object, object]:
    keys: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node)
        if key in keys:
            msg = f"a key is used twice on line {key_node.start_mark.line + 1}"
            raise YamlRefusedError(msg)
        keys.add(key)
    return loader.construct_mapping(node)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def _line(event: yaml.Event) -> int:
    mark = event.start_mark
    return 0 if mark is None else int(mark.line) + 1


def _refuse_anchors_and_tags(text: str) -> None:
    for event in yaml.parse(text, Loader=_StrictLoader):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            msg = f"a YAML anchor or alias on line {_line(event)}: write the value out"
            raise YamlRefusedError(msg)
        tag = getattr(event, "tag", None)
        if isinstance(event, yaml.NodeEvent) and tag is not None and tag != "!":
            msg = f"a YAML tag on line {_line(event)}: write plain data"
            raise YamlRefusedError(msg)


def parse(data: bytes) -> Json:
    """The JSON value of a YAML document, or :class:`YamlRefusedError`."""
    if len(data) > MAX_YAML_BYTES:
        msg = f"the file is larger than {MAX_YAML_BYTES} bytes"
        raise YamlRefusedError(msg)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        msg = "the file is not UTF-8 text"
        raise YamlRefusedError(msg) from None
    try:
        _refuse_anchors_and_tags(text)
        loaded: object = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - strict safe loader
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" on line {mark.line + 1}" if mark is not None else ""
        msg = f"not valid YAML{where}"
        raise YamlRefusedError(msg) from None
    try:
        value: Json = json.loads(json.dumps(loaded, allow_nan=False))
    except (TypeError, ValueError):
        msg = "the YAML holds a value that is not JSON (a date, a binary or a set)"
        raise YamlRefusedError(msg) from None
    return value


BLOCK_STYLES: Final = frozenset({"|", ">"})
WHITESPACE: Final = frozenset(" \t\r\n")


def _scalar_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for token in yaml.scan(text, Loader=_StrictLoader):
        if not isinstance(token, yaml.ScalarToken):
            continue
        start = int(token.start_mark.index)
        if token.style in BLOCK_STYLES:
            header_end = text.find("\n", start)
            start = len(text) if header_end < 0 else header_end
        spans.append((start, int(token.end_mark.index)))
    return spans


def comments(text: str) -> tuple[YamlComment, ...] | None:
    """The comments of a YAML text, or ``None`` when the scanner cannot read it (the
    file's own refusal, KL-31, says why)."""
    try:
        spans = _scalar_spans(text)
    except yaml.YAMLError:
        return None
    found: list[YamlComment] = []
    line_start = 0
    for number, line in enumerate(text.splitlines(keepends=True), start=1):
        for offset, char in enumerate(line):
            index = line_start + offset
            if char != "#" or (offset and line[offset - 1] not in WHITESPACE):
                continue
            if any(start <= index < end for start, end in spans):
                continue
            found.append(YamlComment(number, line[offset:].rstrip("\r\n")))
            break
        line_start += len(line)
    return tuple(found)


def with_comments(content: Content, text: str) -> Content:
    """The content with the comments of its YAML text."""
    return replace(content, yaml_comments=comments(text))


def yaml_content(kind: ContentKind, data: bytes, context: LintContext | None = None) -> Content:
    """A playbook or a detection rule file. Anything but a mapping is unreadable."""
    ctx = LintContext() if context is None else context
    try:
        document = parse(data)
    except YamlRefusedError as error:
        return Content(kind, unreadable=str(error), context=ctx)
    if not isinstance(document, dict):
        return Content(kind, unreadable="the YAML is not a mapping", context=ctx)
    return with_comments(Content(kind, document=document, context=ctx), data.decode("utf-8"))


def kind_of(document: Json) -> ContentKind | None:
    """A detection rule has ``detection``; a playbook has ``appliesTo``."""
    if not isinstance(document, dict):
        return None
    if "detection" in document:
        return ContentKind.DETECTION_RULE
    if "appliesTo" in document:
        return ContentKind.PLAYBOOK
    return None


def documents(files: Iterable[bytes]) -> tuple[Json, ...]:
    """Scenario or rule files as context. A file that cannot be read is left out: its own
    test refuses it, and a rule it would have covered then has no test."""
    found: list[Json] = []
    for data in files:
        try:
            found.append(parse(data))
        except YamlRefusedError:
            continue
    return tuple(found)


def sample_context(sample: Sample) -> LintContext:
    def texts(values: tuple[str, ...] | None) -> tuple[Json, ...] | None:
        return None if values is None else documents(v.encode() for v in values)

    return LintContext(
        actions=None if sample.actions is None else dict(sample.actions),
        scenarios=texts(sample.scenarios),
        rule_files=texts(sample.rule_files),
    )
