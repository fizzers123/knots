"""The previews of the ``response`` suite (``config/response/tests/*.yaml``, FT-031).

The policy's runner (``vibesoar_policy.config.response.suite``) checks the values each case
names; the previews need the playbook and the action catalog, so they run here, through
the engine's pure dry run (``PlaybookEngine.plan``) on the case's synthetic ticket. They
are the evidence that waives the shadow evaluation of the domain (ADR 0025 S6): a case's
preview under PROD and under a candidate (:func:`compare_previews`) shows what a version
changes in steps, targets, limits and approvals. Failures name case ids and reason codes,
never values.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import JsonValue

from vibesoar_contracts.playbooks import PlaybookPreview
from vibesoar_policy.config.response.suite import CaseDocument, ResponseSuite
from vibesoar_worker.playbooks.configuration import ConfigRefusal, ResponseInForce, resolve
from vibesoar_worker.playbooks.context import PlaybookInputError, TicketFacts, validate_inputs
from vibesoar_worker.playbooks.engine import PlaybookEngine

UNKNOWN_PLAYBOOK = "unknown_playbook"
INPUTS_INVALID = "inputs_invalid"
READY_CHANGED = "ready_changed"
APPROVALS_CHANGED = "approvals_changed"
STEP_MISSING = "step_missing"
WILL_RUN_CHANGED = "will_run_changed"
LIMIT_CHANGED = "blast_radius_limit_changed"
STEP_APPROVALS_CHANGED = "step_approvals_changed"
ERROR_CHANGED = "error_changed"


@dataclass(frozen=True)
class PreviewFailure:
    case_id: str
    reason: str


def preview_of(
    engine: PlaybookEngine, case: CaseDocument, response: ResponseInForce | None
) -> PlaybookPreview | str:
    """The dry run of a case's playbook on its synthetic ticket, or a reason code."""
    expected = case.preview
    if expected is None or case.playbook_id not in engine.library:
        return UNKNOWN_PLAYBOOK
    definition = engine.library.get(case.playbook_id)
    config = resolve(definition, response)
    if isinstance(config, ConfigRefusal):
        return config.reason.value
    ticket = TicketFacts(
        id=expected.ticket.id,
        type=expected.ticket.type.value,
        priority=expected.ticket.priority.value,
        classification=expected.ticket.classification.value,
        state=expected.ticket.state,
    )
    raw: dict[str, JsonValue] = {
        k: list(v) if isinstance(v, list) else v for k, v in expected.inputs.items()
    }
    try:
        inputs = validate_inputs(definition, raw)
    except PlaybookInputError:
        return INPUTS_INVALID
    return engine.plan(definition, ticket, inputs, started_by="knots-suite", config=config)


def _case_failure(preview: PlaybookPreview, case: CaseDocument) -> str | None:
    expected = case.preview
    if expected is None:
        return None
    if preview.ready is not expected.ready:
        return READY_CHANGED
    if (
        expected.approvals_needed is not None
        and preview.approvals_needed != expected.approvals_needed
    ):
        return APPROVALS_CHANGED
    items = {item.step_id: item for item in preview.items}
    for step in expected.steps:
        item = items.get(step.step_id)
        if item is None:
            return STEP_MISSING
        if step.will_run is not None and item.will_run is not step.will_run:
            return WILL_RUN_CHANGED
        if (
            step.blast_radius_limit is not None
            and item.blast_radius_limit != step.blast_radius_limit
        ):
            return LIMIT_CHANGED
        if step.approvals_needed is not None and item.approvals_needed != step.approvals_needed:
            return STEP_APPROVALS_CHANGED
        if step.has_error is not None and (item.error is not None) is not step.has_error:
            return ERROR_CHANGED
    return None


def run_preview_suites(
    engine: PlaybookEngine, suites: Sequence[ResponseSuite], response: ResponseInForce | None
) -> tuple[int, tuple[PreviewFailure, ...]]:
    """Every case with a ``preview``: how many ran, and the failures."""
    total = 0
    failures: list[PreviewFailure] = []
    for suite in suites:
        for case in suite.cases:
            if case.preview is None:
                continue
            total += 1
            found = preview_of(engine, case, response)
            reason = found if isinstance(found, str) else _case_failure(found, case)
            if reason is not None:
                failures.append(PreviewFailure(case.id, reason))
    return total, tuple(failures)


def canonical(preview: PlaybookPreview | str) -> str:
    """Canonical JSON of a preview (or of a refusal), for byte-for-byte comparison."""
    if isinstance(preview, str):
        return json.dumps({"refusal": preview})
    return json.dumps(preview.model_dump(mode="json", by_alias=True), sort_keys=True)


def compare_previews(
    engine: PlaybookEngine,
    suites: Sequence[ResponseSuite],
    prod: ResponseInForce | None,
    candidate: ResponseInForce | None,
) -> tuple[str, ...]:
    """The case ids whose preview differs between PROD and the candidate, apart from the
    configuration shown (its version and hashes differ by construction)."""
    changed: list[str] = []
    for suite in suites:
        for case in suite.cases:
            if case.preview is None:
                continue
            before, after = (preview_of(engine, case, r) for r in (prod, candidate))
            if canonical(_without_config(before)) != canonical(_without_config(after)):
                changed.append(case.id)
    return tuple(changed)


def _without_config(preview: PlaybookPreview | str) -> PlaybookPreview | str:
    if isinstance(preview, str):
        return preview
    return preview.model_copy(update={"configuration": None})
