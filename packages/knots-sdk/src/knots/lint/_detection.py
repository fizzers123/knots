"""The detection rule rules (AN-073, KL-26 to KL-30): Sigma-style rules as YAML files
(``flows/simple-detection/rules``) and as the ``rules`` parameter of a detection notebook
(``capabilities/detection/decide/decide-detection-rules.ipynb``), and the mirror of the two
in a flow folder (what ``flow_rules.py --check`` did by hand)."""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from knots._json import Json, JsonObject
from knots.lint._documents import GOOD_RULE, GOOD_RULE_TEST, RULE_EXAMPLE, items, mapping, text
from knots.lint._model import Content, ContentKind, Hit, Location, Rule, Sample, Severity
from knots.notebook import NotebookError

NO_LEVEL: Final = "KL-26"
NO_TECHNIQUE: Final = "KL-27"
NO_TEST: Final = "KL-28"
BARE_WILDCARD: Final = "KL-29"
MIRROR: Final = "KL-30"

LEVELS: Final = ("informational", "low", "medium", "high", "critical")
TECHNIQUE_TAG: Final = re.compile(r"^attack\.t[0-9]{4}(\.[0-9]{3})?$")
WILDCARD: Final = "*"
RULES_PARAMETER: Final = "rules"
DETECTION_KINDS: Final = frozenset(
    {ContentKind.DETECTION_RULE, ContentKind.NOTEBOOK, ContentKind.LEGACY_FLOW}
)
NOTEBOOKS: Final = frozenset({ContentKind.NOTEBOOK, ContentKind.LEGACY_FLOW})
TEST_EXAMPLE: Final = "flows/simple-detection/scenarios/archive-motw-bypass.yaml"
FLOW_EXAMPLE: Final = "flows/simple-detection/flow.ipynb"
WRITE_COMMAND: Final = "uv run python -m vibesoar_worker.detection.flow_rules <flow folder>"


@dataclass(frozen=True)
class Placed:
    rule: JsonObject
    cell: int | None
    prefix: str
    """``""`` for a rule file, ``rules[<n>].`` for a notebook's parameter."""

    def label(self) -> str:
        if not self.prefix:
            return "the detection rule"
        return f"the detection rule at {self.prefix.removesuffix('.')}"

    def at(self, key: str) -> Location:
        return Location(cell=self.cell, path=f"{self.prefix}{key}")


def _parameters(content: Content) -> tuple[int, Json] | None:
    """The parameters cell's index and its ``rules`` default, when it has one."""
    notebook = content.notebook
    if content.kind not in NOTEBOOKS or notebook is None:
        return None
    cell = notebook.parameters_cell
    if cell is None:
        return None
    try:
        defaults = notebook.parameter_defaults()
    except NotebookError:
        return None
    if RULES_PARAMETER not in defaults:
        return None
    return cell.index, defaults[RULES_PARAMETER]


def detection_rules(content: Content) -> list[Placed]:
    if content.kind is ContentKind.DETECTION_RULE:
        document = content.document
        return [Placed(document, None, "")] if isinstance(document, dict) else []
    found = _parameters(content)
    if found is None:
        return []
    cell, rules = found
    return [
        Placed(mapping(rule), cell, f"rules[{index}].")
        for index, rule in enumerate(items(rules))
        if "detection" in mapping(rule)
    ]


def tested_rule_ids(scenarios: tuple[Json, ...]) -> set[str]:
    """Every rule id a scenario's expectation names (``ruleIds``)."""
    found: set[str] = set()

    def walk(value: Json) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "ruleIds":
                    found.update(v for v in items(item) if isinstance(v, str))
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for scenario in scenarios:
        walk(scenario)
    return found


def _bare_wildcard(selection: Json) -> bool:
    for fields in items(selection) if isinstance(selection, list) else [selection]:
        for value in mapping(fields).values():
            if value == WILDCARD or (isinstance(value, list) and WILDCARD in value):
                return True
    return False


def check_rules(content: Content) -> Iterator[Hit]:
    scenarios = content.context.scenarios
    tested = None if scenarios is None else tested_rule_ids(scenarios)
    for placed in detection_rules(content):
        rule = placed.rule
        where = placed.label()
        if rule.get("level") not in LEVELS:
            yield Hit(NO_LEVEL, placed.at("level"), f"{where} has no level of the five")
        tags = [tag for tag in items(rule.get("tags")) if isinstance(tag, str)]
        if not any(TECHNIQUE_TAG.fullmatch(tag) for tag in tags):
            yield Hit(NO_TECHNIQUE, placed.at("tags"), f"{where} has no ATT&CK technique tag")
        rule_id = text(rule.get("id"))
        if tested is not None and (rule_id is None or rule_id not in tested):
            yield Hit(NO_TEST, placed.at("id"), f"{where} is named by no scenario's ruleIds")
        detection = mapping(rule.get("detection"))
        if any(_bare_wildcard(v) for k, v in detection.items() if k != "condition"):
            yield Hit(
                BARE_WILDCARD,
                placed.at("detection"),
                f"a selection of {where} matches a whole field with a bare *",
            )


def check_mirror(content: Content) -> Iterator[Hit]:
    files = content.context.rule_files
    found = _parameters(content)
    if files is None or found is None:
        return
    cell, rules = found
    if rules != list(files):
        yield Hit(
            MIRROR,
            Location(cell=cell, path=RULES_PARAMETER),
            "the rules parameter of the notebook and the folder's rules/*.yaml differ",
        )


CHECKS: Final = (check_rules, check_mirror)

TESTS: Final = (GOOD_RULE_TEST,)
FLOW_META: Final = (
    '{"name": "Simple detection", "stage": "detect", "sourceId": "defender-endpoint"}'
)
MIRRORED_RULE: Final = (
    '{"title": "Executable extracted from an archive", "id": "vs-sample-0001", '
    '"level": "high", "logsource": {"product": "defender-endpoint"}, '
    '"detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"}, '
    '"tags": ["attack.defense_evasion", "attack.t1553.005"]}'
)

MIRRORED_PARAMETERS: Final = """rules = [
    {
        "title": "Executable extracted from an archive",
        "id": "vs-sample-0001",
        "level": "high",
        "logsource": {"product": "defender-endpoint"},
        "detection": {"selection": {"actionType": "FileCreated"}, "condition": "selection"},
        "tags": ["attack.defense_evasion", "attack.t1553.005"],
    }
]
"""


def rule_sample(rule: str, tests: tuple[str, ...] | None = TESTS) -> Sample:
    return Sample(ContentKind.DETECTION_RULE, (rule,), scenarios=tests)


def flow_sample(files: tuple[str, ...]) -> Sample:
    return Sample(
        ContentKind.LEGACY_FLOW,
        ("import knots\n",),
        FLOW_META,
        parameters=MIRRORED_PARAMETERS,
        scenarios=TESTS,
        rule_files=files,
    )


GOOD_SAMPLE: Final = rule_sample(GOOD_RULE)

RULES: Final = (
    Rule(
        id=NO_LEVEL,
        source="SM-013",
        severity=Severity.BLOCKING,
        title="A detection rule without a level",
        applies_to=DETECTION_KINDS,
        fix=(
            "Set level to informational, low, medium, high or critical: the level the "
            "detection's signal gets, which routing and the SLA read."
        ),
        example=RULE_EXAMPLE,
        why=(
            "Without a level the decision flow cannot rank the detection, and a reviewer "
            "cannot tell how loud the rule is meant to be."
        ),
        origin="SM-013, AN-073",
        bad=rule_sample(GOOD_RULE.replace("level: high\n", "")),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=NO_TECHNIQUE,
        source="SM-013",
        severity=Severity.BLOCKING,
        title="A detection rule without an ATT&CK technique tag",
        applies_to=DETECTION_KINDS,
        fix=(
            "Add the ATT&CK technique the rule detects to tags, as attack.t<nnnn> or "
            "attack.t<nnnn>.<nnn> (a tactic tag such as attack.defense_evasion may stay)."
        ),
        example=RULE_EXAMPLE,
        why=(
            "The ATT&CK coverage of the detection capability and the incident's technique "
            "come from the tag; a rule without one is invisible to both."
        ),
        origin="SM-013, AN-073",
        bad=rule_sample(GOOD_RULE.replace(", attack.t1553.005", "")),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=NO_TEST,
        source="SM-013",
        severity=Severity.BLOCKING,
        title="A detection rule without a test",
        applies_to=DETECTION_KINDS,
        fix=(
            "Add a scenario beside the rules (scenarios/*.yaml of the flow folder, or "
            "capabilities/<capability>/scenarios/<notebook>/) with a decision whose ruleIds "
            "names the rule, and a near miss that stays quiet."
        ),
        example=TEST_EXAMPLE,
        why=(
            "A rule nobody has seen fire on an event may never fire, or fire on everything; "
            "the scenario is its evidence for the promotion."
        ),
        origin="SM-013, AN-073",
        bad=rule_sample(GOOD_RULE, tests=()),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=BARE_WILDCARD,
        source="AN-073",
        severity=Severity.WARNING,
        title="A bare * wildcard on a whole field",
        applies_to=DETECTION_KINDS,
        fix=(
            "Match the values the rule means (a list, or a modifier such as |endswith), or "
            "leave the field out: a bare * matches any value, so it adds no condition."
        ),
        example=RULE_EXAMPLE,
        why=(
            "A field matched with a bare * looks like a condition in review and filters "
            "nothing; it is usually a placeholder that was never filled in."
        ),
        origin="AN-073",
        bad=rule_sample(GOOD_RULE.replace("actionType: FileCreated", "actionType: '*'")),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=MIRROR,
        source="SM-013",
        severity=Severity.BLOCKING,
        title="The rules parameter and rules/*.yaml differ",
        applies_to=NOTEBOOKS,
        fix=(
            f"Edit the YAML file, then write the parameters cell from the folder: {WRITE_COMMAND} "
            "(it also formats the notebook with ruff)."
        ),
        example=FLOW_EXAMPLE,
        why=(
            "The files are what a reviewer reads and the parameters cell is what the flow "
            "runs (ADR 0011 gives a flow no other file); they must be the same rules."
        ),
        origin="SM-013 (flow_rules.py --check), AN-073",
        bad=flow_sample((MIRRORED_RULE.replace('"high"', '"low"'),)),
        good=flow_sample((MIRRORED_RULE,)),
    ),
)
