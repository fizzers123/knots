"""The structural diff: what changes, in which direction, and what needs the owner (K5)."""

from collections.abc import Callable
from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import (
    Compilation,
    StructuralDiff,
    compile_definition,
    diff_value,
    structural_diff,
)
from vibesoar_contracts.config import ImpactDirection
from vibesoar_contracts.connector_content import ConnectorDiffArea, ConnectorDiffLine


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


Compile = Callable[[str], Compilation]

XDR = "defender-xdr-v1"
MDE = "defender-endpoint-v1"
MDE2 = "defender-endpoint-v2"
ISOLATE = "endpoint.isolate: { request: action }"


def diff_of(
    compiled: Compile, name: str, changed: bytes, scripts: dict[str, bytes] | None = None
) -> StructuralDiff:
    return structural_diff(
        compiled(name).compiled, compile_definition(changed, scripts=scripts).compiled
    )


def line(diff: StructuralDiff, path: str) -> ConnectorDiffLine:
    (found,) = [line for line in diff.lines if line.path == path]
    return found


def test_the_same_definition_has_no_lines(compiled: Compile) -> None:
    diff = structural_diff(compiled(MDE).compiled, compiled(MDE).compiled)
    assert diff == StructuralDiff(
        (), reads_changed=False, actions_changed=False, owner_approval_required=False
    )


def test_a_changed_read_mapping_is_read_only(compiled: Compile) -> None:
    """defender-xdr v1 to v2 (K16): reads changed, no action, no owner approval."""
    diff = structural_diff(compiled(XDR).compiled, compiled("defender-xdr-v2").compiled)
    assert diff.reads_changed
    assert not diff.actions_changed
    assert not diff.owner_approval_required
    mapping = line(diff, "source.events.record.occurredAt")
    assert mapping.area is ConnectorDiffArea.MAPPING
    assert mapping.field == "occurredAt"
    assert mapping.direction is ImpactDirection.BOTH
    assert not mapping.owner_approval
    added = line(diff, "requests.alerts.query._filter")
    assert added.direction is ImpactDirection.WIDER
    assert added.after == "createdDateTime ge {{ cursor.since | odata_datetime }}"
    removed = line(diff, "requests.alerts.query.since")
    assert removed.direction is ImpactDirection.NARROWER
    contract = diff.to_contract("defender-xdr", version=2, against_version=1)
    assert contract.reads_changed
    assert not contract.owner_approval_required


def test_a_changed_effect_needs_the_owner(
    compiled: Compile, variant: Variant, scripts: dict[str, bytes]
) -> None:
    diff = diff_of(compiled, MDE2, _effect_change(variant), scripts)
    effect = line(diff, "requests.machines_by_name.effect")
    assert (effect.before, effect.after) == ("read", "write")
    assert effect.direction is ImpactDirection.WIDER
    assert effect.owner_approval
    assert diff.owner_approval_required
    assert diff.actions_changed


def _effect_change(variant: Variant) -> bytes:
    """The script's lookup becomes a write."""
    return variant(
        MDE2,
        "  machines_by_name:\n    effect: read\n",
        "  machines_by_name:\n    idempotency: none\n    effect: write\n",
    )


def test_a_raised_risk_needs_the_owner_and_is_narrower(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(
        compiled,
        MDE,
        variant(MDE, ISOLATE, "endpoint.isolate: { request: action, riskClass: critical }"),
    )
    risk = line(diff, "connector.actions.endpoint.isolate.riskClass")
    assert (risk.before, risk.after) == ("high", "critical")
    assert risk.direction is ImpactDirection.NARROWER
    assert risk.owner_approval
    assert risk.action_id == "endpoint.isolate"
    assert diff.actions_changed
    assert diff.owner_approval_required
    assert not diff.reads_changed


def test_the_floor_written_out_is_no_change(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(
        compiled,
        MDE,
        variant(
            MDE,
            ISOLATE,
            "endpoint.isolate: { request: action, riskClass: high, blastRadiusLimit: 5 }",
        ),
    )
    assert diff.lines == ()


def test_a_lowered_blast_radius_needs_the_owner(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(
        compiled,
        MDE,
        variant(MDE, ISOLATE, "endpoint.isolate: { request: action, blastRadiusLimit: 2 }"),
    )
    limit = line(diff, "connector.actions.endpoint.isolate.blastRadiusLimit")
    assert (limit.before, limit.after) == ("5", "2")
    assert limit.direction is ImpactDirection.NARROWER
    assert diff.owner_approval_required


def test_a_changed_script_needs_the_owner(
    compiled: Compile, scripts: dict[str, bytes], fixture_text: Callable[[str], bytes]
) -> None:
    before = compiled("defender-endpoint-v2").compiled
    scripts["actions/endpoint_isolate.py"] += b"\n# a second look\n"
    after = compile_definition(fixture_text("defender-endpoint-v2"), scripts=scripts).compiled
    diff = structural_diff(before, after)
    sha = line(diff, "connector.actions.endpoint.isolate.scriptSha256")
    assert sha.area is ConnectorDiffArea.ACTION
    assert sha.direction is ImpactDirection.BOTH
    assert sha.owner_approval
    assert diff.owner_approval_required
    assert diff.actions_changed
    assert not diff.reads_changed


def test_v1_to_v2_of_defender_endpoint(compiled: Compile) -> None:
    diff = structural_diff(compiled(MDE).compiled, compiled("defender-endpoint-v2").compiled)
    implementation = line(diff, "connector.actions.endpoint.isolate.implementation")
    assert (implementation.before, implementation.after) == ("request", "script")
    assert (
        line(diff, "connector.actions.endpoint.isolate.dryRun").direction
        is ImpactDirection.NARROWER
    )
    assert line(diff, "requests.machine_isolate").owner_approval
    sent_by_an_action = "requests.machines_by_name"
    assert line(diff, sent_by_an_action).owner_approval
    assert diff.actions_changed
    assert diff.owner_approval_required
    assert not diff.reads_changed


def test_a_changed_action_request_marks_the_action(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(
        compiled,
        MDE,
        variant(
            MDE, '"/actions/{{ action.id | segment }}"', '"/v2/actions/{{ action.id | segment }}"'
        ),
    )
    path = line(diff, "requests.action.path")
    assert path.owner_approval
    assert path.direction is ImpactDirection.BOTH
    sends = {x.action_id for x in diff.lines if x.path.endswith(".requests")}
    assert sends == {
        "endpoint.block_ioc",
        "endpoint.isolate",
        "endpoint.live_response",
        "endpoint.release_isolation",
    }
    assert diff.actions_changed
    assert not diff.reads_changed


def test_a_changed_query_request_is_a_read_change(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(
        compiled,
        MDE,
        variant(
            MDE, '"/query/{{ query.kind | segment }}"', '"/v2/query/{{ query.kind | segment }}"'
        ),
    )
    assert diff.reads_changed
    assert not diff.actions_changed
    assert not diff.owner_approval_required


@pytest.mark.parametrize(
    ("old", "new", "direction"),
    [
        ("pageSize: 500", "pageSize: 100", ImpactDirection.NARROWER),
        ("maxPages: 200", "maxPages: 10", ImpactDirection.NARROWER),
    ],
)
def test_limits_have_a_direction(
    compiled: Compile, variant: Variant, old: str, new: str, direction: ImpactDirection
) -> None:
    diff = diff_of(compiled, XDR, variant(XDR, old, new))
    (limit,) = diff.lines
    assert limit.area is ConnectorDiffArea.LIMIT
    assert limit.direction is direction
    assert diff.reads_changed
    assert not diff.owner_approval_required


def test_an_added_and_a_removed_action(compiled: Compile, variant: Variant) -> None:
    removed = diff_of(compiled, MDE, variant(MDE, f"    {ISOLATE}\n", ""))
    gone = line(removed, "connector.actions.endpoint.isolate")
    assert gone.direction is ImpactDirection.NARROWER
    assert gone.owner_approval
    added = structural_diff(
        compile_definition(variant(MDE, f"    {ISOLATE}\n", "")).compiled, compiled(MDE).compiled
    )
    assert line(added, "connector.actions.endpoint.isolate").direction is ImpactDirection.WIDER


def test_a_header_change_with_actions_needs_the_owner(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(compiled, MDE, variant(MDE, "X-Mock-World-Tenant", "X-Tenant"))
    assert line(diff, "headers.X-Tenant").direction is ImpactDirection.WIDER
    assert line(diff, "headers.X-Mock-World-Tenant").direction is ImpactDirection.NARROWER
    assert diff.owner_approval_required
    assert diff.reads_changed
    assert diff.actions_changed


def test_a_header_change_of_a_source_is_read_only(compiled: Compile, variant: Variant) -> None:
    diff = diff_of(compiled, XDR, variant(XDR, "X-Mock-World-Tenant", "X-Tenant"))
    assert diff.reads_changed
    assert not diff.owner_approval_required


def test_values_never_carry_a_query_string_or_quotes() -> None:
    assert diff_value("/alerts_v2") == "/alerts_v2"
    hidden = diff_value("name eq '{{ name | odata_string }}'")
    assert hidden is not None
    assert hidden.startswith("sha256:")
    assert "'" not in hidden
    assert diff_value("a=b&c") != "a=b&c"
    assert diff_value("x" * 300) != "x" * 300


def test_the_diff_compares_one_connector(compiled: Compile) -> None:
    with pytest.raises(ValueError, match="one connector"):
        structural_diff(compiled(XDR).compiled, compiled(MDE).compiled)


def test_the_contract_accepts_every_diff(
    compiled: Compile, variant: Variant, scripts: dict[str, bytes]
) -> None:
    for diff in (
        structural_diff(compiled(MDE).compiled, compiled("defender-endpoint-v2").compiled),
        diff_of(compiled, MDE2, _effect_change(variant), scripts),
        structural_diff(compiled(XDR).compiled, compiled("defender-xdr-v2").compiled),
    ):
        contract = diff.to_contract("defender-endpoint", version=3, against_version=2)
        assert contract.owner_approval_required == diff.owner_approval_required
        assert len(contract.lines) == len(diff.lines)
