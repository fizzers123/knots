"""The structural diff of two notebook versions (NB-011): today's request diff with the
paths the author wrote, plus inputs, outputs, schedule and the code hash, summarised as
``vibesoar_policy.notebooks.owner_approval_required`` reads it (NB-002)."""

import copy
import dataclasses

import pytest

from vibesoar_connector_sdk.content.notebooks import (
    CODE_PATH,
    NotebookDiff,
    NotebookDiffSummary,
    notebook_diff,
)
from vibesoar_contracts.config import ImpactDirection
from vibesoar_contracts.connector_content import ConnectorDiffArea, ConnectorDiffLine
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_policy import notebooks as policy

from .conftest import (
    INTAKE,
    ISOLATE,
    REQUESTS,
    Json,
    act,
    compiled,
    gold,
    intake,
    manifest_text,
    requests,
    script_act,
)


def declared(meta: Json, name: str) -> Json:
    found = meta["requests"]
    assert isinstance(found, dict)
    request = found[name]
    assert isinstance(request, dict)
    return request


def diff(stem: str, before: Json, after: Json, manifest: str | None = None) -> NotebookDiff:
    return notebook_diff(compiled(stem, before), compiled(stem, after, manifest))


def line(result: NotebookDiff, path: str) -> ConnectorDiffLine:
    (found,) = [item for item in result.lines if item.path == path]
    return found


def to_policy(summary: NotebookDiffSummary) -> policy.NotebookDiffSummary:
    return policy.NotebookDiffSummary(
        requests_changed=summary.requests_changed,
        effects_changed=summary.effects_changed,
        inputs_changed=summary.inputs_changed,
        outputs_changed=summary.outputs_changed,
        schedule_changed=summary.schedule_changed,
        code_changed=summary.code_changed,
        named_statements=summary.named_statements,
    )


def with_filter() -> Json:
    meta = intake()
    query = declared(meta, "alerts_v2")["query"]
    assert isinstance(query, dict)
    query["$filter"] = "severity ne {{ cursor.since | odata_datetime }}"
    return meta


def test_the_summary_is_the_policys_field_for_field() -> None:
    mine = {f.name: (f.type, f.default) for f in dataclasses.fields(NotebookDiffSummary)}
    theirs = {f.name: (f.type, f.default) for f in dataclasses.fields(policy.NotebookDiffSummary)}
    assert mine == theirs


def test_the_same_version_has_no_lines() -> None:
    result = diff(INTAKE, intake(), intake())
    assert result.lines == ()
    assert result.summary() == NotebookDiffSummary()
    assert not policy.owner_approval_required(
        NotebookKind.BRONZE_INTAKE, to_policy(result.summary())
    )


def test_an_added_filter_is_narrower_with_its_metadata_path() -> None:
    result = diff(INTAKE, intake(), with_filter())
    added = line(result, "metadata.knots.requests.alerts_v2.query._filter")
    assert added.area is ConnectorDiffArea.REQUEST
    assert added.direction is ImpactDirection.NARROWER
    assert added.request_name == "alerts_v2"
    assert not added.owner_approval
    assert result.reads_changed
    summary = result.summary()
    assert summary == NotebookDiffSummary(requests_changed=frozenset({"alerts_v2"}))
    assert not policy.owner_approval_required(NotebookKind.BRONZE_INTAKE, to_policy(summary))
    removed = diff(INTAKE, with_filter(), intake())
    assert line(removed, "metadata.knots.requests.alerts_v2.query._filter").direction is (
        ImpactDirection.WIDER
    )


def test_a_changed_filter_is_both() -> None:
    other = with_filter()
    query = declared(other, "alerts_v2")["query"]
    assert isinstance(query, dict)
    query["$filter"] = "severity eq {{ cursor.since | odata_datetime }}"
    changed = line(
        diff(INTAKE, with_filter(), other), "metadata.knots.requests.alerts_v2.query._filter"
    )
    assert changed.direction is ImpactDirection.BOTH


def test_a_changed_effect_needs_the_owner() -> None:
    before = script_act()
    after = copy.deepcopy(before)
    declared(after, "machines_by_name").update({"effect": "write", "idempotency": "none"})
    result = diff(ISOLATE, before, after)
    effect = line(result, "metadata.knots.requests.machines_by_name.effect")
    assert (effect.before, effect.after) == ("read", "write")
    assert effect.direction is ImpactDirection.WIDER
    assert effect.owner_approval
    summary = result.summary()
    assert summary.effects_changed == frozenset({"machines_by_name"})
    assert "machines_by_name" in summary.requests_changed
    for kind in (NotebookKind.ACT, NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS):
        assert policy.owner_approval_required(kind, to_policy(summary)), kind
    assert not policy.owner_approval_required(NotebookKind.SILVER, to_policy(summary))


def test_an_added_write_counts_as_an_effect_change() -> None:
    before = act(
        machines_by_name=copy.deepcopy(declared(script_act(), "machines_by_name")),
        lookup=copy.deepcopy(declared(script_act(), "machines_by_name")),
    )
    after = script_act()
    result = diff(ISOLATE, before, after)
    assert result.summary().effects_changed == frozenset({"machine_isolate"})


def test_the_code_hash_of_an_act_notebook() -> None:
    before = compiled(ISOLATE, script_act())
    after = compiled(ISOLATE, script_act(), code="import knots\n\nknots.connector()\n")
    result = notebook_diff(before, after)
    code = line(result, CODE_PATH)
    assert code.area is ConnectorDiffArea.ACTION
    assert code.owner_approval
    assert (code.before, code.after) == (before.notebook.code_sha256, after.notebook.code_sha256)
    assert result.summary().code_changed
    assert result.actions_changed
    declarative = notebook_diff(compiled(ISOLATE, act()), compiled(ISOLATE, act(), code="x = 1\n"))
    assert declarative.lines == ()
    assert declarative.summary() == NotebookDiffSummary(code_changed=True)
    assert policy.owner_approval_required(NotebookKind.ACT, to_policy(declarative.summary()))


def test_a_mapping_and_a_manifest_change_have_their_paths() -> None:
    after = intake()
    record = declared(after, "alerts_v2")["record"]
    assert isinstance(record, dict)
    record["occurredAt"] = "/createdDateTime"
    result = diff(INTAKE, intake(), after)
    mapping = line(result, "metadata.knots.requests.alerts_v2.record.occurredAt")
    assert mapping.area is ConnectorDiffArea.MAPPING
    assert result.summary().requests_changed == frozenset({"alerts_v2"})
    slot = diff(
        INTAKE,
        intake(),
        intake(),
        manifest=manifest_text("slot: api-token\n    headers", "slot: other-token\n    headers"),
    )
    assert line(slot, "sources.defender-xdr.auth.slot").area is ConnectorDiffArea.AUTH
    assert slot.summary() == NotebookDiffSummary()


def test_an_added_query_kind_has_its_metadata_path() -> None:
    after = requests()
    kinds = after["queryKinds"]
    assert isinstance(kinds, list)
    after["queryKinds"] = [*kinds, "indicator"]
    result = diff(REQUESTS, requests(), after)
    added = line(result, "metadata.knots.queryKinds[5]")
    assert added.area is ConnectorDiffArea.QUERY
    assert added.direction is ImpactDirection.WIDER
    removed = diff(REQUESTS, after, requests())
    assert line(removed, "metadata.knots.queryKinds[5]").direction is ImpactDirection.NARROWER


def test_inputs_outputs_and_schedule() -> None:
    after = gold()
    after["inputs"] = [{"dataset": "silver.signals"}, {"dataset": "silver.events"}]
    after["outputs"] = ["gold.detection.detection_events"]
    after["schedule"] = {"everySeconds": 10}
    result = diff("gold", gold(), after)
    assert result.lines == ()
    assert (result.inputs_added, result.inputs_removed) == (("silver.events",), ())
    assert (result.outputs_added, result.outputs_removed) == (
        ("gold.detection.detection_events",),
        ("gold.detection.alerts",),
    )
    assert (result.schedule_before, result.schedule_after) == (5, 10)
    summary = result.summary()
    assert summary == NotebookDiffSummary(
        inputs_changed=True, outputs_changed=True, schedule_changed=True
    )
    assert not policy.owner_approval_required(NotebookKind.GOLD, to_policy(summary))


def test_named_statements_need_the_owner() -> None:
    meta = requests()
    meta["queryKinds"] = ["hunt"]
    statement: Json = {
        "views": ["sec_lake.hunting.sign_ins"],
        "entityKind": "user",
        "text": "SELECT user_id, count(*) AS n FROM sec_lake.hunting.sign_ins"
        " WHERE user_id = :user GROUP BY user_id",
        "parameters": {"user": {"type": "STRING", "value": "{{ params.entityId }}"}},
    }
    meta["requests"] = {
        "hunt": {
            "effect": "read",
            "method": "POST",
            "path": "/statements",
            "body": {"warehouse_id": "5f3a9c1e7b2d4a60", "disposition": "INLINE"},
            "statements": {"sign_ins": statement},
            "response": {
                "envelope": {"list": "data_array", "next": "next_chunk_internal_link"},
                "truncated": "/manifest/truncated",
            },
            "paging": {"strategy": "statement_chunks"},
        }
    }
    unchanged_because_the_source_holds_them = copy.deepcopy(meta)
    result = diff(REQUESTS, meta, unchanged_because_the_source_holds_them)
    assert result.named_statements
    assert policy.owner_approval_required(NotebookKind.BRONZE_REQUESTS, to_policy(result.summary()))


def test_two_notebooks_are_not_diffed() -> None:
    with pytest.raises(ValueError, match="one notebook"):
        notebook_diff(compiled(INTAKE, intake()), compiled(REQUESTS, requests()))
