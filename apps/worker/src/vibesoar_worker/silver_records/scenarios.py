"""Scenarios of a Silver record notebook (NB-036): ``silverInputs`` in, ``expect.records``
and ``expect.rejected`` checked.

A scenario's inputs are items as the product's page lists them, each named by the declared
request of the source's Bronze intake notebook that fetched it (its payload file next to
the scenario). The runner seals them as the broker does (``sealing``), runs the notebook
in the flow sandbox on exactly those items (``runner``) and checks what it emitted after
the store's own preparation (``RecordWriter.prepare``: the full contract, the record-level
rules included) and what it rejected. Nothing is written anywhere: no database is needed.

- ``records``: exactly ``count`` prepared records of the dataset whose top-level fields
  have every expected value; fewer is ``missing``, more ``unexpected``;
- ``rejected``: exactly ``count`` items rejected with the reason code; same rule;
- an expected string value comes from the scenario's own input (it appears in a payload)
  or is a short token (an enum value, an id): nothing from PROD can be named
  (ADR 0015's trust model), checked before the run (``ScenarioInvalid``).

A record the contract refuses at ``knots.emit`` is a rejected item with the reason
``contract`` (``expect.rejected`` can name it), as in PROD. A run that fails as a whole is
an ``error`` with the run's summary (type, cell and line, never a value). Failures name
expectation ids and field names only.
"""

import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Final

from knots.scenario import LoadedScenario
from pydantic import JsonValue

from vibesoar_contracts.content_tests import (
    ScenarioFailure,
    ScenarioFailureReason,
    ScenarioRunStatus,
)
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.scenarios import ScenarioResult
from vibesoar_worker.silver_records.batch import JsonObject
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import RecordRun, run_records
from vibesoar_worker.silver_records.sealing import SealingError, seal

TOKEN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$")
SCENARIO_START: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""A scenario's fixed read time (``observed_at``): the same records every run."""
MAX_RECORDS: Final = 10_000


def _error(summary: str) -> ScenarioResult:
    return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=summary[:500])


def own_values(loaded: LoadedScenario) -> bool:
    """Every expected string value is a token or appears in the scenario's own input."""
    text = json.dumps(loaded.payloads, sort_keys=True, ensure_ascii=False).lower()
    for expected in loaded.scenario.expect.records:
        for value in expected.fields.values():
            if isinstance(value, str) and not TOKEN.match(value) and value.lower() not in text:
                return False
    return True


def _matches(document: JsonObject, fields: dict[str, JsonValue]) -> bool:
    return all(document.get(name) == value for name, value in fields.items())


def check(loaded: LoadedScenario, run: RecordRun) -> list[ScenarioFailure]:
    failures: list[ScenarioFailure] = []
    for expected in loaded.scenario.expect.records:
        dataset = expected.dataset.removeprefix("silver.")
        values: dict[str, JsonValue] = dict(expected.fields)
        found = sum(
            1
            for p in run.prepared
            if p.target.name == dataset and _matches(dict(p.valid.document), values)
        )
        failure = _count(expected.id, found, expected.count)
        if failure is not None:
            failures.append(failure)
    reasons = Counter(s.reason for s in run.skips)
    for rejected in loaded.scenario.expect.rejected:
        failure = _count(rejected.id, reasons.get(rejected.reason, 0), rejected.count)
        if failure is not None:
            failures.append(failure)
    return failures


def _count(expectation: str, found: int, wanted: int) -> ScenarioFailure | None:
    if found == wanted:
        return None
    reason = ScenarioFailureReason.MISSING if found < wanted else ScenarioFailureReason.UNEXPECTED
    return ScenarioFailure(expectation_id=expectation, reason=reason)


async def run_scenario(
    notebook: RecordNotebook,
    intake: NotebookMeta,
    loaded: LoadedScenario,
    *,
    sandbox: SandboxSettings | None = None,
) -> ScenarioResult:
    """One scenario of ``notebook``, whose source's intake notebook declares ``intake``."""
    scenario = loaded.scenario
    if not scenario.silver_inputs or not scenario.expect.silver:
        return _error("ScenarioInvalid: not a Silver scenario")
    if not own_values(loaded):
        return _error("ScenarioInvalid: expected value outside its input")
    try:
        sealed = seal(
            notebook.source,
            intake,
            [(i.request, loaded.payloads[i.payload_ref]) for i in scenario.silver_inputs],
            SCENARIO_START,
        )
    except (SealingError, KeyError):
        return _error("ScenarioInvalid: request_undeclared")
    if sealed.rejects:
        return _error("ScenarioInvalid: transport_schema")
    run = await run_records(
        notebook,
        sealed.batch(notebook.source, SCENARIO_START),
        sandbox=sandbox if sandbox is not None else SandboxSettings(),
        max_records=MAX_RECORDS,
    )
    if not run.succeeded:
        return _error(f"RunFailed: {run.status.value}: {run.summary or ''}".rstrip(": "))
    failures = check(loaded, run)
    status = ScenarioRunStatus.FAILED if failures else ScenarioRunStatus.PASSED
    return ScenarioResult(status=status, failures=failures)


__all__ = ["SCENARIO_START", "check", "own_values", "run_scenario"]
