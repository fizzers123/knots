"""The playbook rules (AN-073: KL-21 to KL-25, and KL-32 guaranteed by design) over a
parsed playbook YAML of VS-022.

The engine cannot import the contracts, so the checks read the JSON defensively; the
playbook loader validates the same file with ``PlaybookDefinition``. Locations are YAML
paths of indexes (``steps[6].then[0]``), never names or values of the content.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from knots._json import Json, JsonObject
from knots.lint._documents import PLAYBOOK_EXAMPLE, document_of, items, mapping, text
from knots.lint._model import (
    ActionFacts,
    Content,
    ContentKind,
    DesignedRule,
    Hit,
    Location,
    Rule,
    Sample,
    Severity,
)

UNGATED_RISK: Final = "KL-21"
BLAST_RADIUS: Final = "KL-22"
UNREACHABLE: Final = "KL-23"
UNUSED: Final = "KL-24"
UNTESTED_BRANCH: Final = "KL-25"
DRY_RUN: Final = "KL-32"

PLAYBOOK: Final = ContentKind.PLAYBOOK
RISKS: Final = ("low", "medium", "high", "critical")
GATED_RISKS: Final = frozenset({"high", "critical"})
ENGINE_KEYS: Final = frozenset({"approvalFromRisk", "excludedServiceTiers"})
"""Configuration names the playbook engine reads itself (``engine.py``): never unused."""
APPROVAL_FROM_RISK: Final = "approvalFromRisk"
TEMPLATE: Final = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")
LIMIT_REF: Final = re.compile(r"^config\.([a-z][A-Za-z0-9]{1,63}Limit)$")
SUITE_EXAMPLE: Final = "config/response/tests/shipped-playbooks.yaml"
DRY_RUN_PROOF: Final = "apps/worker/tests/playbooks/test_lint.py"


class _Unknown:
    """A value a condition cannot know before the run (a step's status in a preview)."""


UNKNOWN: Final = _Unknown()
type Value = Json | _Unknown


@dataclass(frozen=True)
class Placed:
    path: str
    step: JsonObject
    gated: bool
    """An approval step runs before it on every path."""


def _steps(steps: Json, prefix: str, gated: bool) -> Iterator[Placed]:
    for index, raw in enumerate(items(steps)):
        step = mapping(raw)
        path = f"{prefix}[{index}]"
        yield Placed(path, step, gated)
        kind = step.get("type", "action")
        if kind == "approval":
            gated = True
        elif kind == "condition":
            yield from _steps(step.get("then"), f"{path}.then", gated)
            yield from _steps(step.get("otherwise"), f"{path}.otherwise", gated)


def placed_steps(document: JsonObject) -> list[Placed]:
    """Every step in run order, branches included."""
    return list(_steps(document.get("steps"), "steps", gated=False))


def _properties(document: JsonObject) -> JsonObject:
    return mapping(mapping(mapping(document.get("configuration")).get("schema")).get("properties"))


def _required_config(document: JsonObject) -> set[str]:
    schema = mapping(mapping(document.get("configuration")).get("schema"))
    return {name for name in items(schema.get("required")) if isinstance(name, str)}


def refs(value: Json) -> Iterator[str]:
    if isinstance(value, str):
        for match in TEMPLATE.finditer(value):
            yield match.group(1)
    elif isinstance(value, list):
        for item in value:
            yield from refs(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from refs(item)


def _step_refs(step: JsonObject) -> Iterator[str]:
    yield from refs(step.get("params"))
    yield from refs(step.get("taskTitle"))
    yield from refs(step.get("blastRadius"))
    var = text(mapping(step.get("when")).get("var"))
    if var is not None:
        yield var


def _gate_floor(document: JsonObject) -> int | None:
    """The lowest risk the configured gate ``approvalFromRisk`` can be set to."""
    spec = mapping(_properties(document).get(APPROVAL_FROM_RISK))
    ranks = [RISKS.index(v) for v in items(spec.get("enum")) if isinstance(v, str) and v in RISKS]
    return min(ranks) if ranks else None


def check_approval(content: Content) -> Iterator[Hit]:
    document = document_of(content, PLAYBOOK)
    actions = content.context.actions
    if document is None or actions is None:
        return
    floor = _gate_floor(document)
    for placed in placed_steps(document):
        facts = _facts(placed.step, actions)
        if facts is None or facts.risk not in GATED_RISKS or placed.gated:
            continue
        if floor is not None and floor <= RISKS.index(facts.risk):
            continue
        yield Hit(
            UNGATED_RISK,
            Location(path=placed.path),
            f"the action step at {placed.path} is of risk class {facts.risk}, and neither an "
            "approval step before it on every path nor the configuration (approvalFromRisk) "
            "gates it",
        )


def _facts(step: JsonObject, actions: Mapping[str, ActionFacts]) -> ActionFacts | None:
    action_id = step.get("actionId")
    if step.get("type", "action") != "action" or not isinstance(action_id, str):
        return None
    return actions.get(action_id)


def check_blast_radius(content: Content) -> Iterator[Hit]:
    document = document_of(content, PLAYBOOK)
    if document is None:
        return
    declared = _properties(document)
    for placed in placed_steps(document):
        if "blastRadius" not in placed.step:
            continue
        value = text(placed.step.get("blastRadius"))
        whole = None if value is None else TEMPLATE.fullmatch(value.strip())
        match = None if whole is None else LIMIT_REF.match(whole.group(1))
        if match is None or match.group(1) not in declared:
            yield Hit(
                BLAST_RADIUS,
                Location(path=f"{placed.path}.blastRadius"),
                f"the blastRadius of the step at {placed.path} is not a placeholder of a "
                "<name>Limit the configuration declares",
            )


def verdict(found: Value, op: Json, value: Json) -> bool | None:
    """``vibesoar_worker.playbooks.context.evaluate``: None while the value is unknown."""
    if isinstance(found, _Unknown):
        return None
    empty = found is None or found in ("", [], {})
    if op == "empty":
        return empty
    if op == "not_empty":
        return not empty
    if op == "equals":
        return found == value
    if op == "not_equals":
        return found != value
    return found in (value if isinstance(value, list) else [])


def _domain(document: JsonObject, var: str, condition_path: str) -> list[Value] | None:
    """Every value ``var`` can have when the condition runs, or None when it is open."""
    head, _, rest = var.partition(".")
    if var == "ticket.type":
        return list(items(document.get("appliesTo")))
    if head == "config":
        spec = mapping(_properties(document).get(rest))
        values: list[Value] = list(items(spec.get("enum")))
        if spec.get("type") == "boolean":
            values = [True, False]
        if not values:
            return None
        if rest not in _required_config(document):
            values.append(None)
        return values
    if head == "steps":
        return _status_domain(document, rest.removesuffix(".status"), condition_path)
    return None


def _status_domain(document: JsonObject, step_id: str, condition_path: str) -> list[Value]:
    """A step's status as a later condition reads it: only steps that ran are known
    (succeeded, or failed with ``continueOnFailure``); a condition or a skipped step is
    unknown (``engine.py``, ``_walk``)."""
    for placed in placed_steps(document):
        if placed.step.get("id") != step_id:
            continue
        kind = placed.step.get("type", "action")
        if kind == "condition":
            return [UNKNOWN]
        values: list[Value] = ["succeeded"]
        if kind == "action" and placed.step.get("continueOnFailure") is True:
            values.append("failed")
        sequence = placed.path.rsplit("[", 1)[0]
        if not condition_path.startswith(sequence):
            values.append(UNKNOWN)
        return values
    return [UNKNOWN]


@dataclass(frozen=True)
class Branch:
    condition: str
    name: str
    """``then`` or ``otherwise``."""
    first: str
    """The path of the branch's first step."""


def _branches(placed: Placed) -> list[Branch]:
    return [
        Branch(placed.path, name, f"{placed.path}.{name}[0]")
        for name in ("then", "otherwise")
        if items(placed.step.get(name))
    ]


def unreachable(document: JsonObject) -> list[Branch]:
    found: list[Branch] = []
    for placed in placed_steps(document):
        if placed.step.get("type") != "condition":
            continue
        if any(placed.path.startswith(b.first.rsplit("[", 1)[0]) for b in found):
            continue
        when = mapping(placed.step.get("when"))
        var, op, value = text(when.get("var")), when.get("op"), when.get("value")
        if var is None:
            continue
        domain = _domain(document, var, placed.path)
        if domain is None:
            outcomes: set[bool | None] = {False} if op == "in" and value == [] else {True, False}
        else:
            outcomes = {verdict(v, op, value) for v in domain}
        for branch in _branches(placed):
            runs = True in outcomes if branch.name == "then" else outcomes - {True} != set()
            if not runs:
                found.append(branch)
    return found


def check_reachable(content: Content) -> Iterator[Hit]:
    document = document_of(content, PLAYBOOK)
    if document is None:
        return
    for branch in unreachable(document):
        never = "true" if branch.name == "then" else "false"
        yield Hit(
            UNREACHABLE,
            Location(path=branch.first),
            f"the condition at {branch.condition} is never {never}, so the steps of its "
            f"{branch.name} branch never run",
        )


def check_unused(content: Content) -> Iterator[Hit]:
    document = document_of(content, PLAYBOOK)
    if document is None:
        return
    used = {ref for placed in placed_steps(document) for ref in _step_refs(placed.step)}
    for index, raw in enumerate(items(document.get("inputs"))):
        name = text(mapping(raw).get("name"))
        if name is not None and f"inputs.{name}" not in used:
            yield Hit(
                UNUSED,
                Location(path=f"inputs[{index}]"),
                f"the input at inputs[{index}] is used by no step",
            )
    for index, name in enumerate(_properties(document)):
        if name not in ENGINE_KEYS and f"config.{name}" not in used:
            path = f"configuration.schema.properties[{index}]"
            yield Hit(
                UNUSED, Location(path=path), f"the configuration value at {path} is used by no step"
            )


@dataclass(frozen=True)
class _Case:
    inputs: JsonObject
    ticket: JsonObject | None
    config: JsonObject | None

    def lookup(self, document: JsonObject, var: str) -> Value:
        head, _, rest = var.partition(".")
        if head == "inputs":
            if rest in self.inputs:
                return self.inputs[rest]
            for raw in items(document.get("inputs")):
                if mapping(raw).get("name") == rest:
                    return mapping(raw).get("default")
            return None
        if head == "ticket":
            return UNKNOWN if self.ticket is None or rest not in self.ticket else self.ticket[rest]
        if head == "config":
            return UNKNOWN if self.config is None else self.config.get(rest)
        return UNKNOWN


def _cases(content: Content, playbook_id: Json) -> list[_Case]:
    found: list[_Case] = []
    for suite in content.context.scenarios or ():
        for raw in items(mapping(suite).get("cases")):
            case = mapping(raw)
            if case.get("playbookId") != playbook_id:
                continue
            preview = mapping(case.get("preview"))
            ticket = preview.get("ticket")
            values = case.get("values")
            found.append(
                _Case(
                    mapping(preview.get("inputs")),
                    ticket if isinstance(ticket, dict) else None,
                    values if isinstance(values, dict) else None,
                )
            )
    return found


def _covered(document: JsonObject, steps: Json, prefix: str, case: _Case) -> Iterator[str]:
    """The branches (``<condition path>.then``) one case runs."""
    for index, raw in enumerate(items(steps)):
        step = mapping(raw)
        if step.get("type") != "condition":
            continue
        path = f"{prefix}[{index}]"
        when = mapping(step.get("when"))
        var = text(when.get("var"))
        found = UNKNOWN if var is None else case.lookup(document, var)
        result = verdict(found, when.get("op"), when.get("value"))
        if result is None:
            continue
        name = "then" if result else "otherwise"
        yield f"{path}.{name}"
        yield from _covered(document, step.get(name), f"{path}.{name}", case)


def check_branch_scenarios(content: Content) -> Iterator[Hit]:
    document = document_of(content, PLAYBOOK)
    if document is None or content.context.scenarios is None:
        return
    cases = _cases(content, document.get("id"))
    covered = {
        b for case in cases for b in _covered(document, document.get("steps"), "steps", case)
    }
    dead = set(unreachable(document))
    for placed in placed_steps(document):
        if placed.step.get("type") != "condition":
            continue
        for branch in _branches(placed):
            if branch in dead or f"{placed.path}.{branch.name}" in covered:
                continue
            yield Hit(
                UNTESTED_BRANCH,
                Location(path=branch.first),
                f"no case of the response suite runs the {branch.name} branch of the "
                f"condition at {placed.path}",
            )


CHECKS: Final = (
    check_approval,
    check_blast_radius,
    check_reachable,
    check_unused,
    check_branch_scenarios,
)

ACTIONS: Final = (("endpoint.isolate", ActionFacts("high", destructive=True)),)
HEAD: Final = """id: isolate-device
version: 1
title: Isolate a device
appliesTo: [incident]
inputs:
  - {name: deviceId, title: Infected device, type: entity_id}
  - {name: otherDevices, title: Further devices, type: entity_ids, required: false}
configuration:
  schema:
    type: object
    additionalProperties: false
    required: [approvalFromRisk, furtherDevicesLimit]
    properties:
      approvalFromRisk: {enum: [medium, high, critical]}
      furtherDevicesLimit: {type: integer, minimum: 1, maximum: 5}
"""
ISOLATE: Final = """  - id: isolate-device
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["{{ inputs.deviceId }}"], comment: "{{ ticket.id }}: contain"}
"""
FURTHER: Final = """  - id: further-devices
    type: condition
    title: Further devices affected
    when: {var: inputs.otherDevices, op: not_empty}
    then:
      - id: isolate-further
        type: action
        title: Isolate the further devices
        actionId: endpoint.isolate
        blastRadius: "{{ config.furtherDevicesLimit }}"
        params: {deviceIds: "{{ inputs.otherDevices }}", comment: "{{ ticket.id }}: same"}
"""
GOOD: Final = HEAD + "steps:\n" + ISOLATE + FURTHER
SUITE: Final = """suite: sample
cases:
  - id: one-device
    playbookId: isolate-device
    preview: {inputs: {deviceId: "device:laptop-zh-0412"}}
  - id: further-devices
    playbookId: isolate-device
    preview:
      inputs: {deviceId: "device:laptop-zh-0412", otherDevices: ["device:laptop-zh-0413"]}
"""


def playbook(text: str, *, suite: bool = True) -> Sample:
    return Sample(PLAYBOOK, (text,), scenarios=(SUITE,) if suite else None, actions=ACTIONS)


GOOD_SAMPLE: Final = playbook(GOOD)

RULES: Final = (
    Rule(
        id=UNGATED_RISK,
        source="AN-073",
        severity=Severity.BLOCKING,
        title="A high or critical action step without an approval",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            "Put an approval step (type: approval) before the step on every path, or declare "
            "approvalFromRisk in the configuration (enum medium, high, critical) so the "
            "response domain's owners gate it. The action engine's own approval of the risk "
            "class stays on top of either."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "A playbook can be started by an automation rule; the reviewer of the playbook "
            "must see where a person decides before a high or critical change, not only "
            "trust the approval floor of the action engine (NFR-05, NFR-16)."
        ),
        origin="AN-073",
        bad=playbook(
            GOOD.replace("      approvalFromRisk: {enum: [medium, high, critical]}\n", "").replace(
                "[approvalFromRisk, furtherDevicesLimit]", "[furtherDevicesLimit]"
            )
        ),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=BLAST_RADIUS,
        source="FT-031",
        severity=Severity.BLOCKING,
        title="A blast radius that is not a configured limit",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            'Write blastRadius: "{{ config.<name>Limit }}" and declare <name>Limit in the '
            "configuration schema as an integer with a minimum of 1 and a maximum at or "
            "below the action kind's ceiling."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "The limit is the bank's to set within the code's ceiling (FT-031); a literal "
            "would hide it from the response domain. The playbook loader refuses it "
            "(PlaybookDefinition), so no waiver lifts it."
        ),
        origin="FT-031, NFR-16",
        bad=playbook(GOOD.replace('"{{ config.furtherDevicesLimit }}"', "5")),
        good=GOOD_SAMPLE,
        waivable=False,
    ),
    Rule(
        id=UNREACHABLE,
        source="AN-073",
        severity=Severity.BLOCKING,
        title="A step that can never run",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            "Remove the branch, or compare with a value the field can have: a ticket type of "
            "appliesTo, a value of the configuration's enum, the status succeeded (or failed, "
            "for an action step with continueOnFailure) of a step that ran before; never the "
            "status of a condition, and never in with an empty list."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "A step that cannot run is reviewed, approved and promoted for nothing, and "
            "usually means the condition is wrong: the step the author meant never runs."
        ),
        origin="AN-073",
        bad=playbook(
            GOOD.replace(
                "{var: inputs.otherDevices, op: not_empty}",
                "{var: ticket.type, op: equals, value: firewall_change}",
            ),
            suite=False,
        ),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=UNUSED,
        source="AN-073",
        severity=Severity.WARNING,
        title="An input or configuration value that no step uses",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            "Remove the input or the configuration value, or use it in a step as "
            "{{ inputs.<name> }} or {{ config.<name> }}. approvalFromRisk and "
            "excludedServiceTiers are read by the engine and always count as used."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "An analyst fills an input and a response owner sets a value believing they "
            "change the run; one that nothing reads is a mistake or dead weight. Playbooks "
            "have no outputs; a step's status is read through steps.<id>.status."
        ),
        origin="AN-073",
        bad=playbook(
            GOOD.replace(
                "  - {name: otherDevices",
                "  - {name: reason, title: Reason, type: string}\n  - {name: otherDevices",
            )
        ),
        good=GOOD_SAMPLE,
    ),
    Rule(
        id=UNTESTED_BRANCH,
        source="FT-031",
        severity=Severity.WARNING,
        title="A branch that no case of the response suite runs",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            "Add a case to the response suite (config/response/tests/*.yaml) whose preview "
            "inputs, ticket and values make the condition take that branch."
        ),
        example=SUITE_EXAMPLE,
        why=(
            "The response suite is the evidence the promotion takes instead of a shadow "
            "evaluation (ADR 0025 S6); a branch it never runs was never previewed."
        ),
        origin="FT-031, AN-073",
        bad=Sample(
            PLAYBOOK,
            (GOOD,),
            scenarios=(SUITE.split("  - id: further-devices")[0],),
            actions=ACTIONS,
        ),
        good=GOOD_SAMPLE,
    ),
)

DESIGNED: Final = (
    DesignedRule(
        id=DRY_RUN,
        source="AN-073",
        title="A destructive action without a dry-run preview before it",
        applies_to=frozenset({PLAYBOOK}),
        fix=(
            "Nothing to write: the playbook engine previews the whole run (every step's "
            "action, targets, blast radius and approvals) and engine.start refuses a run "
            "whose preview is not ready, before any step is requested."
        ),
        example=PLAYBOOK_EXAMPLE,
        why=(
            "NFR-16 asks for a dry-run preview before a destructive action. A playbook has "
            "no way to skip it: the preview is the dry run of the whole playbook, and "
            "PlaybookEngine.start raises PlaybookNotReadyError without writing anything when "
            "it is not ready. The wrong choice is designed away, so there is no check."
        ),
        origin="AN-073 (guaranteed by design: PlaybookEngine.start)",
        proven_by=DRY_RUN_PROOF,
    ),
)
