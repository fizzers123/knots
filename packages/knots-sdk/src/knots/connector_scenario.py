"""Scenario tests of connector definitions (ADR 0018 section 5 step 4, CN-022): the file
format, how a scenario file is read, and how its expectations are checked.

A scenario is ``connectors/<id>/scenarios/<scenario id>.yaml``. It runs against a fresh
TEST tenant of the mock world with the version under test, step by step, in order::

    name: Isolate one laptop
    description: The lookup finds one machine; only that machine is isolated.
    baseline: demo                      # the tenant's world: demo (default) or inventory
    steps:
      - id: alert-arrives               # an expectation id: [a-z0-9][a-z0-9_-]*
        inject:                         # through the mock world admin API, its own token
          kind: alert
          at: "2026-10-28T09:00:00Z"
          eventId: xdr-scn-0001
          entityIds: [device:laptop-zh-0412]
          payload: {title: Synthetic alert}
      - id: alerts
        fetch: events                   # or inventory; role: source | connector
        since: "2026-10-27T00:00:00Z"
        expect: {count: 1, ids: [xdr-scn-0001], kinds: [alert], worldChanged: false}
      - id: device
        query: device
        params: {deviceId: device:laptop-zh-0388}
        expect: {count: 1}
      - id: isolate
        action: endpoint.isolate
        params: {deviceIds: [device:laptop-zh-0388], isolationType: Full, comment: Test}
        dryRun: false
        idempotencyKey: scn-isolate-1
        expect: {status: ok, worldChanged: true, changed: [device:laptop-zh-0388]}

Exactly one of ``inject``, ``fetch``, ``query`` and ``action`` per step. Expectations:

- ``count``: the number of items (events, inventory items, query items; an action's
  result targets);
- ``ids``: event ids or entity ids that must be among the items (an action: its targets);
- ``kinds``: event kinds or entity kinds that must be among the items;
- ``status``: how the step ended, ``ok`` or an error family (``refused``,
  ``rate_limited``, ``unavailable``, ``timeout``, ``invalid_response``); without it, any
  error fails the step;
- ``worldChanged``: whether the tenant's digest changed during the step;
- ``changed``: the entities the step may change: each one has a changed object, and every
  object the step changed belongs to one of them (target confinement for one step).

A failure names the step (``expectationId``), a reason (``missing``, ``unexpected``,
``mismatch``, ``timeout``), the request name where one is known, and field names only,
never a value. Files of at most 64 KiB, YAML without aliases or tags, unknown keys
refused. Platform code (the worker and ``make connectors-test``); content never imports it.
"""

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Final, Literal, Self

import yaml
from pydantic import AwareDatetime, Field, StringConstraints, ValidationError, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.connector_content import (
    ConnectorScenarioFailure,
    QueryKindId,
    RequestName,
    ScenarioId,
)
from vibesoar_contracts.connector_content import ConnectorScenarioFailureReason as Reason
from vibesoar_contracts.ids import ActionId, EntityId

SCENARIOS: Final = "scenarios/"
SUFFIX: Final = ".yaml"
MAX_SCENARIO_BYTES: Final = 64 * 1024
MAX_STEPS: Final = 50
MAX_FAILURES: Final = 50
SCENARIO_FILE: Final = re.compile(r"^scenarios/([a-z0-9][a-z0-9_-]{0,63})\.yaml$")

StepStatus = Literal["ok", "refused", "rate_limited", "unavailable", "timeout", "invalid_response"]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,100}$")]
EventId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")]
Kind = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]


class ConnectorScenarioError(ValueError):
    """A scenario file cannot be used. The message names the file and the rule only."""


class InjectSpec(ContractModel):
    """One raw product event, published into the tenant through the admin API."""

    kind: Kind
    payload: dict[str, JsonValue] = Field(default_factory=dict)
    at: AwareDatetime | None = None
    event_id: EventId | None = None
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=20)
    target: Literal["source", "connector"] | None = None
    """For a product that is both (``defender-office``): which of the two gets it."""


class Expect(ContractModel):
    count: int | None = Field(default=None, ge=0, le=100_000)
    ids: list[Annotated[str, StringConstraints(min_length=1, max_length=250)]] = Field(
        default_factory=list, max_length=50
    )
    kinds: list[Kind] = Field(default_factory=list, max_length=20)
    status: StepStatus | None = None
    world_changed: bool | None = None
    changed: list[EntityId] | None = Field(default=None, max_length=50)


class ScenarioStep(ContractModel):
    id: ScenarioId
    inject: InjectSpec | None = None
    fetch: Literal["events", "inventory"] | None = None
    role: Literal["source", "connector"] | None = None
    since: AwareDatetime | None = None
    query: QueryKindId | None = None
    action: ActionId | None = None
    params: dict[str, JsonValue] = Field(default_factory=dict)
    dry_run: bool = False
    idempotency_key: IdempotencyKey | None = None
    expect: Expect = Field(default_factory=Expect)

    @model_validator(mode="after")
    def _one(self) -> Self:
        chosen = [x for x in (self.inject, self.fetch, self.query, self.action) if x is not None]
        if len(chosen) != 1:
            msg = "a step is exactly one of inject, fetch, query and action"
            raise ValueError(msg)
        if self.since is not None and self.fetch != "events":
            msg = "since belongs to a fetch of events"
            raise ValueError(msg)
        if self.role is not None and self.fetch is None:
            msg = "role belongs to a fetch"
            raise ValueError(msg)
        if self.params and self.query is None and self.action is None:
            msg = "params belong to a query or an action"
            raise ValueError(msg)
        if (self.dry_run or self.idempotency_key is not None) and self.action is None:
            msg = "dryRun and idempotencyKey belong to an action"
            raise ValueError(msg)
        return self

    @property
    def operation(self) -> str:
        if self.inject is not None:
            return "inject"
        if self.fetch is not None:
            return f"fetch:{self.fetch}"
        if self.query is not None:
            return f"query:{self.query}"
        return f"action:{self.action}"


class ConnectorScenario(ContractModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    baseline: Literal["demo", "inventory"] = "demo"
    steps: list[ScenarioStep] = Field(min_length=1, max_length=MAX_STEPS)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [s.id for s in self.steps]
        if len(set(ids)) != len(ids):
            msg = "step ids are unique"
            raise ValueError(msg)
        return self


@dataclass(frozen=True)
class LoadedConnectorScenario:
    scenario_id: str
    sha256: str
    scenario: ConnectorScenario


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _yaml(raw: bytes, path: str) -> dict[str, object]:
    if len(raw) > MAX_SCENARIO_BYTES:
        msg = f"{path}: larger than {MAX_SCENARIO_BYTES} bytes"
        raise ConnectorScenarioError(msg)
    try:
        text = raw.decode("utf-8")
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or (
                isinstance(event, yaml.NodeEvent) and getattr(event, "anchor", None)
            ):
                msg = f"{path}: YAML anchors and aliases are not allowed"
                raise ConnectorScenarioError(msg)
            tag = getattr(event, "tag", None)
            if isinstance(event, yaml.NodeEvent) and tag is not None and tag != "!":
                msg = f"{path}: YAML tags are not allowed"
                raise ConnectorScenarioError(msg)
        data: object = yaml.safe_load(text)
    except (UnicodeDecodeError, yaml.YAMLError):
        msg = f"{path}: not valid YAML"
        raise ConnectorScenarioError(msg) from None
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        msg = f"{path}: a scenario is a mapping"
        raise ConnectorScenarioError(msg)
    return {str(k): v for k, v in data.items()}


def _quote_times(value: object) -> object:
    """YAML reads an unquoted time as a ``datetime``; the model takes ISO text."""
    if isinstance(value, dict):
        return {k: _quote_times(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_quote_times(v) for v in value]
    isoformat = getattr(value, "isoformat", None)
    if callable(isoformat) and not isinstance(value, str | int | float | bool):
        text: object = isoformat()
        return text
    return value


def parse_connector_scenario(raw: bytes, scenario_id: str) -> LoadedConnectorScenario:
    """One scenario file (``scenarios/<scenario_id>.yaml``), validated."""
    path = f"{SCENARIOS}{scenario_id}{SUFFIX}"
    if not SCENARIO_FILE.match(path):
        msg = f"{path}: invalid scenario file name"
        raise ConnectorScenarioError(msg)
    data = _quote_times(_yaml(raw, path))
    try:
        scenario = ConnectorScenario.model_validate(data)
    except ValidationError as error:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in error.errors()})[:5]
        msg = f"{path}: invalid scenario ({', '.join(fields)})"
        raise ConnectorScenarioError(msg) from None
    return LoadedConnectorScenario(scenario_id, sha256(raw), scenario)


def scenario_files(files: Mapping[str, bytes]) -> dict[str, bytes]:
    """Scenario id to its bytes, from the files of one definition folder."""
    found: dict[str, bytes] = {}
    for path, data in sorted(files.items()):
        match = SCENARIO_FILE.match(path)
        if match is not None:
            found[match.group(1)] = data
    return found


@dataclass(frozen=True)
class ObservedStep:
    """What a step did: its status, its items (ids and kinds), and what it changed."""

    status: StepStatus
    request_name: str | None = None
    count: int | None = None
    ids: frozenset[str] = frozenset()
    kinds: frozenset[str] = frozenset()
    world_changed: bool = False
    changed: tuple[frozenset[str], ...] = field(default_factory=tuple)
    """The entity ids of each object the step changed, one set per object."""


def _failure(
    step: ScenarioStep,
    reason: Reason,
    fields: Sequence[str],
    request: str | None,
) -> ConnectorScenarioFailure:
    name: RequestName | None = request
    return ConnectorScenarioFailure(
        expectation_id=step.id, reason=reason, request_name=name, fields=list(fields)
    )


def check_step(step: ScenarioStep, observed: ObservedStep) -> list[ConnectorScenarioFailure]:
    """The step's expectations against what it observed; no failure when all hold."""
    expect = step.expect
    request = observed.request_name
    failures: list[ConnectorScenarioFailure] = []
    wanted: StepStatus = expect.status or "ok"
    if observed.status != wanted:
        reason = Reason.TIMEOUT if observed.status == "timeout" else Reason.MISMATCH
        if expect.status is None:
            reason = Reason.TIMEOUT if observed.status == "timeout" else Reason.UNEXPECTED
        failures.append(_failure(step, reason, ["status"], request))
    if observed.status == "ok":
        if expect.count is not None and observed.count != expect.count:
            failures.append(_failure(step, Reason.MISMATCH, ["count"], request))
        if not set(expect.ids) <= observed.ids:
            failures.append(_failure(step, Reason.MISSING, ["ids"], request))
        if not set(expect.kinds) <= observed.kinds:
            failures.append(_failure(step, Reason.MISSING, ["kinds"], request))
    if expect.world_changed is not None and observed.world_changed != expect.world_changed:
        reason = Reason.UNEXPECTED if observed.world_changed else Reason.MISSING
        failures.append(_failure(step, reason, ["worldChanged"], request))
    if expect.changed is not None:
        wanted_changed = set(expect.changed)
        touched = set().union(*observed.changed) if observed.changed else set()
        if not wanted_changed <= touched:
            failures.append(_failure(step, Reason.MISSING, ["changed"], request))
        if any(not (entities & wanted_changed) for entities in observed.changed):
            failures.append(_failure(step, Reason.UNEXPECTED, ["changed"], request))
    return failures


__all__ = [
    "MAX_FAILURES",
    "MAX_SCENARIO_BYTES",
    "ConnectorScenario",
    "ConnectorScenarioError",
    "Expect",
    "InjectSpec",
    "LoadedConnectorScenario",
    "ObservedStep",
    "ScenarioStep",
    "StepStatus",
    "check_step",
    "parse_connector_scenario",
    "scenario_files",
    "sha256",
]
