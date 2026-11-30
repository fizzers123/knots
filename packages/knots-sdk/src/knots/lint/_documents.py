"""What the YAML rules share (AN-073): reading parsed JSON without trusting its shape, and
the rule for a YAML file that cannot be read (KL-31). Pure; the parsing itself is
:mod:`knots.lint._yaml`."""

from collections.abc import Iterator
from typing import Final

from knots._json import Json, JsonObject
from knots.lint._model import (
    YAML_KINDS,
    Content,
    ContentKind,
    Hit,
    Location,
    Rule,
    Sample,
    Severity,
)

YAML_UNREADABLE: Final = "KL-31"

MAX_YAML_BYTES: Final = 256 * 1024
"""``vibesoar_worker.playbooks.loader.MAX_BYTES`` (a test keeps them equal)."""


class YamlRefusedError(ValueError):
    """The text is not plain YAML data. The message names a line, never a value. Defined
    here, without the parser, so :mod:`knots.lint` can export it."""


PLAYBOOK_EXAMPLE: Final = (
    "apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml"
)
RULE_EXAMPLE: Final = "flows/simple-detection/rules/vs-builtin-0001-archive-motw-bypass.yaml"


def mapping(value: Json) -> JsonObject:
    return value if isinstance(value, dict) else {}


def items(value: Json) -> list[Json]:
    return value if isinstance(value, list) else []


def text(value: Json) -> str | None:
    return value if isinstance(value, str) else None


def document_of(content: Content, kind: ContentKind) -> JsonObject | None:
    if content.kind is not kind or not isinstance(content.document, dict):
        return None
    return content.document


def check_yaml_readable(content: Content) -> Iterator[Hit]:
    if content.kind in YAML_KINDS and content.unreadable is not None:
        yield Hit(YAML_UNREADABLE, Location(), content.unreadable)


GOOD_RULE: Final = """title: Executable extracted from an archive without Mark-of-the-Web
id: vs-sample-0001
level: high
logsource: {product: defender-endpoint, category: device_event}
detection:
  selection: {actionType: FileCreated, zoneIdentifierPropagated: false}
  condition: selection
tags: [attack.defense_evasion, attack.t1553.005]
"""
GOOD_RULE_TEST: Final = """name: The archive rule fires on the story
expect:
  decisions:
    - {id: fires, subject: "signal:defender-endpoint:evt-1", ruleIds: [vs-sample-0001]}
"""

RULES: Final = (
    Rule(
        id=YAML_UNREADABLE,
        source="VS-022",
        severity=Severity.BLOCKING,
        title="The YAML is not plain data",
        applies_to=YAML_KINDS,
        fix=(
            "Write the file as plain YAML data of at most 256 KiB in UTF-8: one mapping, no "
            "anchors or aliases (write each value out), no tags, every key once."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "The playbook loader refuses anchors (no billion laughs), tags and duplicate "
            "keys (YAML would keep the last one silently); the lint says so at the edit."
        ),
        origin="VS-022 (the playbook loader), AN-073",
        bad=Sample(
            ContentKind.DETECTION_RULE,
            ("id: vs-sample-0001\nlevel: high\nlevel: low\n",),
        ),
        good=Sample(ContentKind.DETECTION_RULE, (GOOD_RULE,), scenarios=(GOOD_RULE_TEST,)),
        waivable=False,
    ),
)
