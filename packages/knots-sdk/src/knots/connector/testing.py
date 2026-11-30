"""Test an action script with replayed product responses (``actions/test_<action>.py``).

```python
from knots.connector import Refused
from knots.connector.testing import ReplayBroker, fixture

PARAMS = {"deviceIds": ["device:laptop-zh-0412"], "isolationType": "Full", "comment": "..."}


def test_isolates_the_machine() -> None:
    broker = ReplayBroker()
    broker.answer("machines_by_name", fixture("machines_by_name"))
    broker.answer("machine_isolate", fixture("machine_isolate"))
    result = broker.run(PARAMS)
    assert result.targets == ["device:laptop-zh-0412"]
    assert [call.name for call in broker.calls] == ["machines_by_name", "machine_isolate"]
```

The KNOTS test runner (``knots.sandbox action`` with a test) configures the broker with
the script, the action's ``uses`` from the compiled definition (effect, declared params
with their type and pattern, the envelope) and the definition's ``fixtures/``; it runs
the test with line coverage of the script, and 100 % is required (``# pragma: no cover``
does not count). Each :meth:`ReplayBroker.run` loads the script afresh, through the same
loader and import allowlist as a live run.

The replay enforces what the broker enforces, so a test fails where a live run would be
stopped (:class:`ReplayRefused` with the broker's code): a request outside ``uses``
(``unknown_request``), an undeclared or malformed param (``input_refused``), a write in a
dry run (``write_in_read_mode``) or a ``testing`` run (``testing_dry_run_only``), more
writes than the targets times ``writesPerTarget`` (``write_budget_exceeded``), too many
requests (``request_budget_exceeded``), a wait beyond the timeout (``wait_refused``) and a
result that names another target or carries a value it read or sent (``result_*``).

Synthetic data only: a test never reaches a product.
"""

import json
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from knots.connector import ActionContext
from knots.connector._runner import ImportGuard, ImportRefused, RunFunction, load_script
from knots.connector.protocol import MAX_WAIT_SECONDS, Json, JsonObject
from knots.connector.rules import entity_ids, param_allowed, result_refusal, taint

__all__ = [
    "Call",
    "Manifest",
    "ParamRule",
    "ReplayBroker",
    "ReplayExhausted",
    "ReplayRefused",
    "RequestInfo",
    "Result",
    "configure",
    "fixture",
]

MAX_REQUESTS: Final = 100
"""Requests per run, as the worker's default (``VIBESOAR_CONNECTOR_SCRIPTS_MAX_REQUESTS``)."""


class ReplayRefused(BaseException):
    """A live run would be stopped here with ``code``. A ``BaseException``, as a live stop
    is: a script's ``except Exception`` does not hide it."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ReplayExhausted(AssertionError):  # noqa: N818 - a public SDK name scripts' tests catch
    """The script asked for more answers of a request than the test gave."""


@dataclass(frozen=True)
class ParamRule:
    type: Literal["hostname", "entity_id", "string"] = "string"
    pattern: str | None = None
    max_length: int = 256


@dataclass(frozen=True)
class RequestInfo:
    """What the script may know about one request of its ``uses``."""

    effect: Literal["read", "write"]
    params: Mapping[str, ParamRule] = field(default_factory=dict)
    items: str | None = None
    """The envelope's list field (``value``); without one, ``items`` stays empty."""
    next: str | None = None


def _rule(raw: Json) -> ParamRule:
    if not isinstance(raw, dict):
        return ParamRule()
    kind = raw.get("type")
    pattern = raw.get("pattern")
    length = raw.get("maxLength")
    found: Literal["hostname", "entity_id", "string"] = "string"
    if kind == "hostname":
        found = "hostname"
    elif kind == "entity_id":
        found = "entity_id"
    return ParamRule(
        type=found,
        pattern=pattern if isinstance(pattern, str) else None,
        max_length=length if isinstance(length, int) and not isinstance(length, bool) else 256,
    )


@dataclass(frozen=True)
class Manifest:
    """The action's ``uses`` and limits, from the compiled definition (the worker writes
    it next to the test as ``manifest.json``)."""

    action_id: str
    uses: Mapping[str, RequestInfo]
    writes_per_target: int = 1
    timeout_seconds: float = 30.0

    @classmethod
    def from_json(cls, raw: Json) -> "Manifest":
        if not isinstance(raw, dict):
            msg = "a manifest is an object"
            raise TypeError(msg)
        uses: dict[str, RequestInfo] = {}
        found = raw.get("uses")
        for name, info in (found if isinstance(found, dict) else {}).items():
            if not isinstance(info, dict):
                continue
            params = info.get("params")
            items, link = info.get("items"), info.get("next")
            uses[name] = RequestInfo(
                effect="write" if info.get("effect") == "write" else "read",
                params={
                    k: _rule(v) for k, v in (params if isinstance(params, dict) else {}).items()
                },
                items=items if isinstance(items, str) else None,
                next=link if isinstance(link, str) else None,
            )
        writes = raw.get("writesPerTarget")
        timeout = raw.get("timeoutSeconds")
        return cls(
            action_id=str(raw.get("actionId", "")),
            uses=uses,
            writes_per_target=writes if isinstance(writes, int) and writes > 0 else 1,
            timeout_seconds=float(timeout) if isinstance(timeout, int | float) else 30.0,
        )

    def to_json(self) -> JsonObject:
        uses: JsonObject = {}
        for name, info in sorted(self.uses.items()):
            params: JsonObject = {
                k: {"type": r.type, "pattern": r.pattern, "maxLength": r.max_length}
                for k, r in sorted(info.params.items())
            }
            uses[name] = {
                "effect": info.effect,
                "params": params,
                "items": info.items,
                "next": info.next,
            }
        return {
            "actionId": self.action_id,
            "uses": uses,
            "writesPerTarget": self.writes_per_target,
            "timeoutSeconds": self.timeout_seconds,
        }


@dataclass
class _Harness:
    script: Path | None = None
    manifest: Manifest | None = None
    fixtures: Path | None = None


_HARNESS: Final = _Harness()


def configure(*, script: Path, manifest: Manifest, fixtures: Path | None) -> None:
    """Set by the KNOTS test runner before the test runs."""
    _HARNESS.script, _HARNESS.manifest, _HARNESS.fixtures = script, manifest, fixtures


def fixture(name: str) -> Json:
    """``fixtures/<name>.json`` of the definition: a synthetic product response."""
    if _HARNESS.fixtures is None or not name.replace("-", "_").isidentifier():
        msg = "no fixtures configured, or not a fixture name"
        raise LookupError(msg)
    data: Json = json.loads((_HARNESS.fixtures / f"{name}.json").read_text(encoding="utf-8"))
    return data


@dataclass(frozen=True)
class Call:
    """A request the script made: its name and the params it passed."""

    name: str
    params: Mapping[str, str]


@dataclass(frozen=True)
class Result:
    """What the script's ``ctx.result`` recorded, with the run's dry-run flag."""

    dry_run: bool
    targets: list[str]
    message: str | None
    data: JsonObject


@dataclass(frozen=True)
class _Failure:
    code: str


class _Run:
    """The ``Backend`` of one replayed run."""

    def __init__(
        self,
        broker: "ReplayBroker",
        params: JsonObject,
        *,
        dry_run: bool,
        testing: bool,
        targets: list[str],
    ) -> None:
        self.broker = broker
        self.params = params
        self.dry_run = dry_run
        self.testing = testing
        self.targets = targets
        self.writes = 0
        self.requests = 0
        self.waited = 0.0
        self.seen: list[Json] = []
        self.recorded: Result | None = None

    def request(self, name: str, params: dict[str, str]) -> JsonObject:
        manifest = self.broker.manifest
        info = manifest.uses.get(name)
        self.requests += 1
        if self.requests > self.broker.max_requests:
            raise ReplayRefused("request_budget_exceeded")
        if info is None:
            raise ReplayRefused("unknown_request")
        for key, value in params.items():
            rule = info.params.get(key)
            if rule is None or not param_allowed(rule.type, rule.pattern, rule.max_length, value):
                raise ReplayRefused("input_refused")
        if info.effect == "write":
            if self.testing and not self.dry_run:
                raise ReplayRefused("testing_dry_run_only")
            if self.dry_run or self.testing:
                raise ReplayRefused("write_in_read_mode")
            if self.writes + 1 > len(set(self.targets)) * manifest.writes_per_target:
                raise ReplayRefused("write_budget_exceeded")
            self.writes += 1
        self.broker.calls.append(Call(name, dict(params)))
        self.seen.extend(params.values())
        answer = self.broker.next_answer(name)
        if isinstance(answer, _Failure):
            return {"ok": False, "error": answer.code}
        self.seen.append(answer)
        return _page(info, answer)

    def wait(self, seconds: float) -> None:
        self.waited += seconds
        if self.waited > self.broker.manifest.timeout_seconds - 1 or seconds > MAX_WAIT_SECONDS:
            raise ReplayRefused("wait_refused")
        self.broker.waited += seconds

    def result(self, targets: list[str], message: str | None, data: JsonObject) -> None:
        found: list[Json] = list(targets)
        refusal = result_refusal(
            found,
            message,
            data,
            allowed_targets=self.targets,
            tainted=taint(self.seen, known=[self.params]),
        )
        if refusal is not None:
            raise ReplayRefused(refusal)
        self.recorded = Result(
            dry_run=self.dry_run, targets=list(targets), message=message, data=dict(data)
        )


def _page(info: RequestInfo, body: Json) -> JsonObject:
    if info.items is None:
        return {"ok": True, "items": [], "body": body, "next": None}
    if not isinstance(body, dict) or not isinstance(body.get(info.items), list):
        return {"ok": False, "error": "envelope_invalid"}
    items = body[info.items]
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        return {"ok": False, "error": "envelope_invalid"}
    link = body.get(info.next) if info.next is not None else None
    if link is not None and not isinstance(link, str):
        return {"ok": False, "error": "envelope_invalid"}
    return {"ok": True, "items": items, "body": body, "next": link}


class ReplayBroker:
    """Replayed answers for a script's requests, in the order the test gives them."""

    def __init__(
        self,
        *,
        script: Path | None = None,
        manifest: Manifest | None = None,
        max_requests: int = MAX_REQUESTS,
    ) -> None:
        found_script = script or _HARNESS.script
        found_manifest = manifest or _HARNESS.manifest
        if found_script is None or found_manifest is None:
            msg = "no script configured: run the test with the KNOTS test runner"
            raise LookupError(msg)
        self.script = found_script
        self.manifest = found_manifest
        self.max_requests = max_requests
        self.calls: list[Call] = []
        self.waited = 0.0
        self._answers: dict[str, deque[Json | _Failure]] = {}

    def __repr__(self) -> str:
        return f"ReplayBroker(calls={len(self.calls)})"

    def import_guard(self) -> ImportGuard:
        """The ``__import__`` of one run (``knots.testing.ActReplay``: a notebook's)."""
        return ImportGuard()

    def load_run(self, guard: ImportGuard) -> RunFunction:
        """The code under test as ``run(ctx)``, loaded afresh for each run."""
        return load_script(self.script, guard)

    def answer(self, name: str, body: Json) -> "ReplayBroker":
        """The next answer of ``name``: a product response body (the broker unwraps the
        declared envelope)."""
        self._answers.setdefault(name, deque()).append(body)
        return self

    def fail(self, name: str, code: str) -> "ReplayBroker":
        """The next call of ``name`` fails with a broker code (``timeout``,
        ``product_refused``, ...): the script gets ``Unavailable`` or ``Refused``."""
        self._answers.setdefault(name, deque()).append(_Failure(code))
        return self

    def has_answer(self, name: str) -> bool:
        """The test gave an answer of ``name`` that no call took yet."""
        return bool(self._answers.get(name))

    def next_answer(self, name: str) -> Json | _Failure:
        queue = self._answers.get(name)
        if not queue:
            msg = "the test gave no answer left for this request"
            raise ReplayExhausted(msg)
        return queue.popleft()

    def run(
        self,
        params: Mapping[str, Json],
        *,
        dry_run: bool = False,
        testing: bool = False,
        targets: Sequence[str] | None = None,
    ) -> Result:
        """Run the script once. Its exceptions (``Refused``, ``Unavailable``, any other)
        propagate; so does :class:`ReplayRefused`. ``targets`` defaults to every entity
        id in ``params`` (the kinds' ``targets()``)."""
        run_params: JsonObject = dict(params)
        found_targets = list(targets) if targets is not None else entity_ids(run_params)
        backend = _Run(self, run_params, dry_run=dry_run, testing=testing, targets=found_targets)
        guard = self.import_guard()
        ctx = ActionContext(backend, run_params, dry_run=dry_run)
        function = self.load_run(guard)
        function(ctx)
        if guard.refused:
            msg = "import refused"
            raise ImportRefused(msg)
        if backend.recorded is None:
            msg = "the script ended without ctx.result(...)"
            raise AssertionError(msg)
        return backend.recorded
