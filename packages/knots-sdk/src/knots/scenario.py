"""Scenario tests of flows and automation rules (LIVE L7, ADR 0015): the file format, how
scenarios are read from a commit or a folder, and how their expectations are checked.

A scenario is a YAML file next to its subject, with its payloads beside it::

    flows/<flow id>/scenarios/<scenario id>.yaml
    flows/<flow id>/scenarios/payloads/<name>.json
    flows/automations/<rule id>/scenarios/<scenario id>.yaml   (automation rules)

The YAML has the fields of the contract ``FlowScenario`` in camelCase, without the ones
KNOTS sets itself (``id`` is the file name, ``path``, ``sha256``, ``flowId`` and
``automationId`` come from where the file is)::

    name: Credential stealer on a managed laptop
    description: ...
    inputs:
      - product: defender-xdr
        kind: alert
        payloadRef: payloads/credential-stealer.json
        offsetSeconds: 60
    expect:
      signals:
        - id: xdr-alert
          kind: alert
          severity: high
          entityRefs: [device:laptop-zh-0412, ip:203.0.113.47]
          titlePattern: "^Credential stealer"
      workItem: {id: work-item, type: incident, priority: high, assignmentGroupId: soc-l1}
      contextSections:
        - {id: endpoint, kind: endpoint}
      automationRuns:
        - {id: isolate, ruleId: isolate-critical-edr, outcome: skipped}

A **decision flow** (SIMPLE S3) has scenarios of another shape: ``decisionInputs`` (the
subject and a context payload KNOTS would build for it), an optional ``lookupsRef``
(synthetic lookups the run answers from) and ``expect.decisions``::

    decisionInputs:
      - {subject: user:sample-quiet, contextRef: payloads/quiet-user.json}
    lookupsRef: payloads/lookups.json
    expect:
      decisions:
        - {id: low, subject: user:sample-quiet, verdict: low_risk, scoreMax: 29}

Rules the loader enforces (:class:`ScenarioError` names the file and the rule, never a
value): the subject's own folder only, files of at most 64 KiB, YAML without tags or
anchors beyond plain data, payloads only as ``payloads/<name>.json`` next to the scenario
(each a JSON object), and an expected entity only if its key appears in the scenario's
own input, so an expectation cannot carry anything from PROD.

:func:`check` compares the expectations with what a run observed and returns
``ScenarioFailure``\\ s: expectation IDs, a reason and field names, never values.

Platform code (the API and the worker); a flow never imports it.
"""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

import yaml
from pydantic import JsonValue, ValidationError

from knots.repository import FLOW_ID, LocalGitRepository, RepositoryError
from vibesoar_contracts.content_tests import (
    ExpectedAutomationRun,
    ExpectedContextSection,
    ExpectedDecision,
    ExpectedSignal,
    ExpectedWorkItem,
    FlowScenario,
    ScenarioExpectation,
    ScenarioFailure,
    ScenarioFailureReason,
)

SCENARIOS: Final = "scenarios"
PAYLOADS: Final = "payloads"
AUTOMATIONS: Final = "automations"
"""``flows/automations/<rule id>/``: the scenarios of an automation rule."""
SUFFIX: Final = ".yaml"
MAX_FILE_BYTES: Final = 64 * 1024
MAX_SCENARIOS: Final = 50
SCENARIO_NAME: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\.yaml$")
PAYLOAD_NAME: Final = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}\.json$")
OWN_FIELDS: Final = frozenset({"id", "path", "sha256", "flowId", "automationId"})
"""Set by the loader from the file's place and content; a scenario may not name them."""
IGNORED_SECTION_KEYS: Final = frozenset({"sources", "notFound", "nacNotFound", "devicesWithoutIp"})
"""Bookkeeping keys of a context section: an ``ok`` section with only these is empty."""

type JsonObject = dict[str, JsonValue]


class ScenarioError(ValueError):
    """A scenario file cannot be used. The message names the file and the rule only."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ScenarioSource(Protocol):
    """Read-only access to the files of one commit (or a working tree)."""

    def list(self, folder: str) -> list[str]:
        """Names of the files directly in ``folder`` (repository-relative, no slash at the
        end); empty if the folder does not exist."""
        ...

    def read(self, path: str) -> bytes: ...


def _safe(path: str) -> str:
    parts = path.split("/")
    if not path or path.startswith("/") or any(p in ("", ".", "..") for p in parts):
        msg = "invalid scenario path"
        raise ScenarioError(msg)
    return path


class GitSource:
    """The files of ``commit`` in a :class:`LocalGitRepository` (never a working copy)."""

    def __init__(self, repository: LocalGitRepository, commit: str) -> None:
        self.repository = repository
        self.commit = repository._check_commit(commit)

    def list(self, folder: str) -> list[str]:
        prefix = _safe(folder) + "/"
        out = self.repository._git("ls-tree", "--name-only", self.commit, "--", prefix)
        names = [line.removeprefix(prefix) for line in out.decode(errors="replace").splitlines()]
        return sorted(n for n in names if n and "/" not in n)

    def read(self, path: str) -> bytes:
        spec = f"{self.commit}:{_safe(path)}"
        try:
            kind = self.repository._git("cat-file", "-t", spec).decode().strip()
            size = self.repository._git("cat-file", "-s", spec).decode().strip()
        except RepositoryError:
            msg = f"{path}: not found"
            raise ScenarioError(msg) from None
        if kind != "blob" or not size.isdigit() or int(size) > MAX_FILE_BYTES:
            msg = f"{path}: not a file of at most {MAX_FILE_BYTES} bytes"
            raise ScenarioError(msg)
        return self.repository._git("cat-file", "blob", spec)


class FolderSource:
    """A working tree (``make flows-scenarios``): ``root`` holds ``flows/``."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, path: str) -> Path:
        target = (self.root / _safe(path)).resolve()
        if not target.is_relative_to(self.root) or target.is_symlink():
            msg = "invalid scenario path"
            raise ScenarioError(msg)
        return target

    def list(self, folder: str) -> list[str]:
        target = self._path(folder)
        if not target.is_dir():
            return []
        return sorted(p.name for p in target.iterdir() if p.is_file() and not p.is_symlink())

    def read(self, path: str) -> bytes:
        target = self._path(path)
        if not target.is_file() or target.stat().st_size > MAX_FILE_BYTES:
            msg = f"{path}: not a file of at most {MAX_FILE_BYTES} bytes"
            raise ScenarioError(msg)
        return target.read_bytes()


def subject_folder(
    subdir: str, *, flow_id: str | None = None, automation_id: str | None = None
) -> str:
    """``flows/<flow id>`` or ``flows/automations/<rule id>``."""
    if (flow_id is None) == (automation_id is None):
        msg = "name exactly one of flow_id and automation_id"
        raise ScenarioError(msg)
    name = flow_id if flow_id is not None else automation_id
    if name is None or not FLOW_ID.match(name) or name == AUTOMATIONS:
        msg = "invalid subject id"
        raise ScenarioError(msg)
    return f"{subdir}/{name}" if flow_id is not None else f"{subdir}/{AUTOMATIONS}/{name}"


@dataclass(frozen=True)
class LoadedScenario:
    """A validated scenario and its payloads (``payloadRef`` to the parsed JSON object)."""

    scenario: FlowScenario
    payloads: dict[str, JsonObject]


def _yaml(raw: bytes, path: str) -> JsonObject:
    try:
        text = raw.decode("utf-8")
        if any(isinstance(e, yaml.AliasEvent) for e in yaml.parse(text, Loader=yaml.SafeLoader)):
            msg = f"{path}: YAML aliases are not allowed"
            raise ScenarioError(msg)
        data: object = yaml.safe_load(text)
    except (UnicodeDecodeError, yaml.YAMLError):
        msg = f"{path}: not valid YAML"
        raise ScenarioError(msg) from None
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        msg = f"{path}: a scenario is a mapping"
        raise ScenarioError(msg)
    try:
        return _json_object(json.loads(json.dumps(data)), path)
    except (TypeError, ValueError):
        msg = f"{path}: only plain data (no dates or binary values)"
        raise ScenarioError(msg) from None


def _json_object(value: object, path: str) -> JsonObject:
    if not isinstance(value, dict):
        msg = f"{path}: must be an object"
        raise ScenarioError(msg)
    found: JsonObject = {}
    for key, item in value.items():
        found[str(key)] = item
    return found


def _payload(source: ScenarioSource, folder: str, ref: str, path: str) -> JsonObject:
    name = ref.removeprefix(f"{PAYLOADS}/")
    if not PAYLOAD_NAME.match(name):
        msg = f"{path}: payloads are {PAYLOADS}/<name>.json"
        raise ScenarioError(msg)
    target = f"{folder}/{SCENARIOS}/{PAYLOADS}/{name}"
    raw = source.read(target)
    try:
        parsed: object = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        msg = f"{target}: not valid JSON"
        raise ScenarioError(msg) from None
    return _json_object(parsed, target)


def _input_text(payloads: Mapping[str, JsonObject]) -> str:
    return json.dumps(payloads, sort_keys=True, ensure_ascii=False).lower()


def _own_values(scenario: FlowScenario, payloads: Mapping[str, JsonObject]) -> None:
    """An expected entity's key must appear in the scenario's own input (ADR 0015 trust
    model): nothing from PROD can be named in an expectation or its failure."""
    text = _input_text(payloads)
    for expected in scenario.expect.signals:
        for ref in expected.entity_refs:
            key = ref.split(":", 1)[1].lower()
            if key not in text:
                msg = (
                    f"{scenario.path}: expectation {expected.id} names an entity outside its input"
                )
                raise ScenarioError(msg)


def parse_scenario(
    source: ScenarioSource,
    folder: str,
    name: str,
    *,
    flow_id: str | None = None,
    automation_id: str | None = None,
) -> LoadedScenario:
    """One scenario file of ``folder`` (see :func:`subject_folder`) with its payloads."""
    if not SCENARIO_NAME.match(name):
        msg = f"{folder}/{SCENARIOS}/{name}: invalid scenario file name"
        raise ScenarioError(msg)
    path = f"{folder}/{SCENARIOS}/{name}"
    raw = source.read(path)
    data = _yaml(raw, path)
    if OWN_FIELDS & set(data):
        msg = f"{path}: {', '.join(sorted(OWN_FIELDS & set(data)))} are set by KNOTS"
        raise ScenarioError(msg)
    data.update(
        {
            "id": name.removesuffix(SUFFIX),
            "path": path,
            "sha256": sha256(raw),
            "flowId": flow_id,
            "automationId": automation_id,
        }
    )
    try:
        scenario = FlowScenario.model_validate(data)
    except ValidationError as error:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in error.errors()})[:5]
        msg = f"{path}: invalid scenario ({', '.join(fields)})"
        raise ScenarioError(msg) from None
    refs = [
        *(i.payload_ref for i in scenario.inputs),
        *(i.context_ref for i in scenario.decision_inputs),
        *(i.payload_ref for i in scenario.silver_inputs),
        *(i.payload_ref for i in scenario.gold_inputs),
        *([scenario.lookups_ref] if scenario.lookups_ref is not None else []),
    ]
    payloads = {ref: _payload(source, folder, ref, path) for ref in dict.fromkeys(refs)}
    _own_values(scenario, payloads)
    return LoadedScenario(scenario, payloads)


def scenario_names(source: ScenarioSource, folder: str) -> list[str]:
    names = [n for n in source.list(f"{folder}/{SCENARIOS}") if n.endswith(SUFFIX)]
    if len(names) > MAX_SCENARIOS:
        msg = f"{folder}: at most {MAX_SCENARIOS} scenarios"
        raise ScenarioError(msg)
    return names


def load_scenarios(
    source: ScenarioSource,
    subdir: str,
    *,
    flow_id: str | None = None,
    automation_id: str | None = None,
) -> list[LoadedScenario]:
    """Every scenario of a flow or an automation rule, sorted by id. One broken file
    fails the whole set: a scenario that cannot be read must never count as absent."""
    folder = subject_folder(subdir, flow_id=flow_id, automation_id=automation_id)
    return [
        parse_scenario(source, folder, name, flow_id=flow_id, automation_id=automation_id)
        for name in scenario_names(source, folder)
    ]


@dataclass(frozen=True)
class ObservedSignal:
    kind: str
    severity: str
    entity_refs: tuple[str, ...]
    title: str


@dataclass(frozen=True)
class ObservedSection:
    kind: str
    status: str
    non_empty: bool


@dataclass(frozen=True)
class ObservedWorkItem:
    id: str
    type: str
    priority: str
    assignment_group_id: str | None
    tags: tuple[str, ...] = ()
    sections: tuple[ObservedSection, ...] = ()


@dataclass(frozen=True)
class ObservedAutomationRun:
    rule_id: str
    status: str
    dry_run: bool = True


@dataclass(frozen=True)
class ObservedDecision:
    """A decision as a decision-flow scenario run reached it (ids and catalog keys)."""

    subject: str
    status: str
    verdict: str | None = None
    risk_class: str | None = None
    score: int | None = None
    finding_kinds: tuple[str, ...] = ()
    factors: tuple[str, ...] = ()
    """Names of the factors that added points."""
    rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Observed:
    """The effects of one scenario run, read back from its scratch store."""

    signals: tuple[ObservedSignal, ...] = ()
    work_items: tuple[ObservedWorkItem, ...] = ()
    automation_runs: tuple[ObservedAutomationRun, ...] = ()
    decisions: tuple[ObservedDecision, ...] = ()


def section_has_items(data: Mapping[str, object]) -> bool:
    """A section is non-empty when a key other than the bookkeeping ones holds something."""
    for key, value in data.items():
        if key in IGNORED_SECTION_KEYS or value is None:
            continue
        if isinstance(value, list | dict | str) and not value:
            continue
        return True
    return False


def _failure(
    expectation: str, reason: ScenarioFailureReason, fields: Sequence[str] = ()
) -> ScenarioFailure:
    return ScenarioFailure(
        expectation_id=expectation, reason=reason, fields=list(dict.fromkeys(fields))
    )


def _signal_fields(expected: ExpectedSignal, signal: ObservedSignal) -> list[str]:
    differs: list[str] = []
    if expected.severity is not None and signal.severity != expected.severity.value:
        differs.append("severity")
    if not set(expected.entity_refs) <= set(signal.entity_refs):
        differs.append("entityRefs")
    if expected.title_pattern is not None and not re.search(expected.title_pattern, signal.title):
        differs.append("title")
    return differs


def _check_signal(
    expected: ExpectedSignal, signals: Sequence[ObservedSignal]
) -> ScenarioFailure | None:
    same_kind = [s for s in signals if s.kind == expected.kind.value]
    matching = [s for s in same_kind if not _signal_fields(expected, s)]
    if len(matching) == expected.count:
        return None
    if expected.count == 0:
        return _failure(expected.id, ScenarioFailureReason.UNEXPECTED)
    if matching:
        return _failure(expected.id, ScenarioFailureReason.MISMATCH, ["count"])
    if not same_kind:
        return _failure(expected.id, ScenarioFailureReason.MISSING)
    closest = min((_signal_fields(expected, s) for s in same_kind), key=len)
    return _failure(expected.id, ScenarioFailureReason.MISMATCH, closest)


def _item_fields(expected: ExpectedWorkItem, item: ObservedWorkItem) -> list[str]:
    differs: list[str] = []
    if expected.type is not None and item.type != expected.type.value:
        differs.append("type")
    if expected.priority is not None and item.priority != expected.priority.value:
        differs.append("priority")
    if (
        expected.assignment_group_id is not None
        and item.assignment_group_id != expected.assignment_group_id
    ):
        differs.append("assignmentGroupId")
    if not set(expected.tags) <= set(item.tags):
        differs.append("tags")
    return differs


def chosen_work_item(
    expected: ExpectedWorkItem | None, items: Sequence[ObservedWorkItem]
) -> ObservedWorkItem | None:
    """The work item the expectations are about: the first that matches, else the first."""
    if not items:
        return None
    if expected is not None and not expected.none:
        for item in items:
            if not _item_fields(expected, item):
                return item
    return items[0]


def _check_work_item(
    expected: ExpectedWorkItem, items: Sequence[ObservedWorkItem]
) -> ScenarioFailure | None:
    if expected.none:
        return _failure(expected.id, ScenarioFailureReason.UNEXPECTED) if items else None
    item = chosen_work_item(expected, items)
    if item is None:
        return _failure(expected.id, ScenarioFailureReason.MISSING)
    differs = _item_fields(expected, item)
    return _failure(expected.id, ScenarioFailureReason.MISMATCH, differs) if differs else None


def _check_section(
    expected: ExpectedContextSection, item: ObservedWorkItem | None
) -> ScenarioFailure | None:
    section = next(
        (s for s in (item.sections if item else ()) if s.kind == expected.kind.value), None
    )
    if section is None:
        return _failure(expected.id, ScenarioFailureReason.MISSING)
    differs: list[str] = []
    if section.status != expected.status.value:
        differs.append("status")
    if expected.non_empty and not section.non_empty:
        differs.append("data")
    return _failure(expected.id, ScenarioFailureReason.MISMATCH, differs) if differs else None


def _check_run(
    expected: ExpectedAutomationRun, runs: Sequence[ObservedAutomationRun]
) -> ScenarioFailure | None:
    of_rule = [r for r in runs if r.rule_id == expected.rule_id]
    if not of_rule:
        return _failure(expected.id, ScenarioFailureReason.MISSING)
    if any(r.status == expected.outcome.value and r.dry_run == expected.dry_run for r in of_rule):
        return None
    differs: list[str] = []
    if not any(r.status == expected.outcome.value for r in of_rule):
        differs.append("outcome")
    if not any(r.dry_run == expected.dry_run for r in of_rule):
        differs.append("dryRun")
    return _failure(expected.id, ScenarioFailureReason.MISMATCH, differs or ["outcome"])


def _decision_fields(expected: ExpectedDecision, decision: ObservedDecision) -> list[str]:
    differs: list[str] = []
    if decision.status != expected.status.value:
        differs.append("status")
    if expected.verdict is not None and decision.verdict != expected.verdict.value:
        differs.append("verdict")
    if expected.risk_class is not None and decision.risk_class != expected.risk_class.value:
        differs.append("riskClass")
    if (expected.score_min is not None or expected.score_max is not None) and (
        decision.score is None
        or (expected.score_min is not None and decision.score < expected.score_min)
        or (expected.score_max is not None and decision.score > expected.score_max)
    ):
        differs.append("score")
    found = set(decision.finding_kinds)
    if not set(expected.finding_kinds) <= found or found & set(expected.absent_finding_kinds):
        differs.append("findingKinds")
    if not set(expected.factors) <= set(decision.factors):
        differs.append("factors")
    if not set(expected.rule_ids) <= set(decision.rule_ids) or (
        expected.no_detections and decision.rule_ids
    ):
        differs.append("ruleIds")
    return differs


def _check_decision(
    expected: ExpectedDecision, decisions: Sequence[ObservedDecision]
) -> ScenarioFailure | None:
    decision = next((d for d in decisions if d.subject == expected.subject), None)
    if decision is None:
        return _failure(expected.id, ScenarioFailureReason.MISSING)
    differs = _decision_fields(expected, decision)
    return _failure(expected.id, ScenarioFailureReason.MISMATCH, differs) if differs else None


def check(expect: ScenarioExpectation, observed: Observed) -> list[ScenarioFailure]:
    """Every expectation that did not hold, in the order of the scenario."""
    found: list[ScenarioFailure | None] = [
        _check_signal(e, observed.signals) for e in expect.signals
    ]
    if expect.work_item is not None:
        found.append(_check_work_item(expect.work_item, observed.work_items))
    item = chosen_work_item(expect.work_item, observed.work_items)
    found.extend(_check_section(e, item) for e in expect.context_sections)
    found.extend(_check_run(e, observed.automation_runs) for e in expect.automation_runs)
    found.extend(_check_decision(e, observed.decisions) for e in expect.decisions)
    return [f for f in found if f is not None]


__all__ = [
    "AUTOMATIONS",
    "PAYLOADS",
    "SCENARIOS",
    "FolderSource",
    "GitSource",
    "LoadedScenario",
    "Observed",
    "ObservedAutomationRun",
    "ObservedDecision",
    "ObservedSection",
    "ObservedSignal",
    "ObservedWorkItem",
    "ScenarioError",
    "ScenarioSource",
    "check",
    "chosen_work_item",
    "load_scenarios",
    "parse_scenario",
    "scenario_names",
    "section_has_items",
    "subject_folder",
]
