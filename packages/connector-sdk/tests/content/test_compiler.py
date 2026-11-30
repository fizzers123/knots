"""The schema and the compiler: ADR 0018 section 4's examples compile; refusals name paths.

The guardrails have their own module (``test_guardrails.py``).
"""

import hashlib
import json
from collections.abc import Callable
from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import (
    Compilation,
    DefinitionRefusedError,
    RefusalReason,
    canonical_json,
    compile_definition,
    compiled_sha256,
    parse_document,
    verify_compiled,
)
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    ConstMapping,
    Filter,
    FromMapping,
    IdempotencyKind,
    LiteralPart,
    Placeholder,
    PointerMapping,
    RequestImplementation,
    ScriptImplementation,
    Template,
)
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorFailure,
    ConnectorRole,
    DryRunMode,
)
from vibesoar_contracts.enums import ConnectorImplementation, RiskClass


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


Compile = Callable[[str], Compilation]
Text = Callable[[str], bytes]


def reasons(data: bytes, scripts: dict[str, bytes] | None = None) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(data, scripts=scripts)
    for refusal in caught.value.refusals:
        ConnectorFailure.model_validate(refusal.failure().model_dump())
    return caught.value.reasons()


def test_defender_xdr_v1_compiles_as_today(compiled: Compile) -> None:
    result = compiled("defender-xdr-v1").compiled
    assert result.id == "defender-xdr"
    assert result.role is ConnectorRole.SOURCE
    assert result.source is not None
    assert result.source.base_path == "/graph/defender-xdr/v1.0/security"
    assert result.source.health == "health"
    alerts = result.requests["alerts"]
    assert alerts.path == Template.literal("/alerts_v2")
    assert alerts.query["since"] == Template(
        parts=(Placeholder(ref=("cursor", "since"), filter=Filter.ISO8601),)
    )
    assert alerts.paging.keep == ("since", "until", "skip", "top")
    assert alerts.response is not None
    assert alerts.response.envelope is not None
    assert alerts.response.envelope.next_link_field == "@odata.nextLink"
    events = result.source.events
    assert events is not None
    assert events.record.fields["id"] == PointerMapping(pointer="/@knots.event/id")
    assert events.record.fields["payload"] == FromMapping(pointer="", drop=("/@knots.event",))
    assert result.headers["X-Mock-World-Tenant"].placeholders()[0].ref == ("instance", "tenant")
    assert (result.limits.page_size, result.limits.max_pages) == (500, 200)


def test_defender_xdr_v2_maps_the_native_graph_shape(compiled: Compile) -> None:
    result = compiled("defender-xdr-v2").compiled
    assert result.source is not None
    events = result.source.events
    assert events is not None
    assert events.record.fields["kind"] == ConstMapping(value="alert")
    assert events.record.fields["entityIds"] == ConstMapping(value=[])
    template = result.requests["alerts"].query["$filter"]
    assert template.parts == (
        LiteralPart(text="createdDateTime ge "),
        Placeholder(ref=("cursor", "since"), filter=Filter.ODATA_DATETIME),
    )


def test_defender_endpoint_v1_has_four_declarative_actions(compiled: Compile) -> None:
    """The isolate request declares its dry-run field, so its dry run is native."""
    result = compiled("defender-endpoint-v1")
    connector = result.compiled.connector
    assert connector is not None
    assert sorted(connector.actions) == [
        "endpoint.block_ioc",
        "endpoint.isolate",
        "endpoint.live_response",
        "endpoint.release_isolation",
    ]
    isolate = connector.actions["endpoint.isolate"]
    assert isinstance(isolate, RequestImplementation)
    assert isolate.dry_run_mode is DryRunMode.NATIVE
    action = result.compiled.requests["action"]
    assert action.idempotency.kind is IdempotencyKind.HEADER
    assert action.native_dry_run_pointer == "/dryRun"
    assert result.purity.non_get_reads == ("query",)
    assert len(result.purity.native_dry_runs) == 4
    summary = result.summary()
    assert (summary.reads, summary.writes) == (2, 1)
    assert summary.query_kinds == [
        "alerts",
        "device",
        "device_timeline",
        "indicators",
        "machine_actions",
    ]


def test_defender_endpoint_v2_implements_isolate_as_a_script(compiled: Compile) -> None:
    result = compiled("defender-endpoint-v2")
    connector = result.compiled.connector
    assert connector is not None
    isolate = connector.actions["endpoint.isolate"]
    assert isinstance(isolate, ScriptImplementation)
    assert isolate.script == "connectors/defender-endpoint/actions/endpoint_isolate.py"
    assert isolate.uses == ("machines_by_name", "machine_isolate")
    assert isolate.risk_class is RiskClass.HIGH
    assert isolate.dry_run_mode is DryRunMode.PREVIEW
    assert (
        isolate.script_sha256
        == (result.script_hashes["connectors/defender-endpoint/actions/endpoint_isolate.py"])
    )
    assert "connectors/defender-endpoint/actions/test_endpoint_isolate.py" in result.script_hashes
    script = next(a for a in result.summary().actions if a.action_id == "endpoint.isolate")
    assert script.implementation is ConnectorImplementation.SCRIPT
    assert "endpoint.isolate" not in result.purity.native_dry_runs


def test_the_hash_is_of_the_canonical_json(compiled: Compile) -> None:
    result = compiled("defender-xdr-v1")
    assert result.sha256 == compiled_sha256(result.compiled)
    assert result.canonical_json == canonical_json(result.compiled)
    assert result.canonical_json.isascii()
    assert b" " not in result.canonical_json.replace(b"Microsoft Defender XDR", b"")
    parsed = json.loads(result.canonical_json)
    assert list(parsed) == sorted(parsed)


def test_comments_order_and_flow_style_do_not_change_the_hash(
    compiled: Compile, fixture_text: Text
) -> None:
    original = compiled("defender-xdr-v1").sha256
    text = fixture_text("defender-xdr-v1").decode("utf-8")
    without_comments = "\n".join(
        line.split(" #")[0] for line in text.splitlines() if not line.startswith("#")
    )
    reordered = without_comments.replace(
        "limits: { pageSize: 500, maxPages: 200 }", "limits:\n  maxPages: 200\n  pageSize: 500"
    )
    assert compile_definition(reordered.encode()).sha256 == original


def test_a_change_changes_the_hash(compiled: Compile, variant: Variant) -> None:
    changed = compile_definition(variant("defender-xdr-v1", "pageSize: 500", "pageSize: 400"))
    assert changed.sha256 != compiled("defender-xdr-v1").sha256


def test_defaults_are_explicit_in_the_canonical_json(compiled: Compile) -> None:
    parsed = json.loads(compiled("defender-xdr-v1").canonical_json)
    assert parsed["requests"]["health"]["idempotency"] == {
        "bodyPointer": None,
        "header": None,
        "kind": "none",
    }


def test_verify_compiled_round_trips(compiled: Compile) -> None:
    result = compiled("defender-endpoint-v2")
    assert verify_compiled(result.canonical_json, result.sha256) == result.compiled


def test_verify_compiled_refuses_another_hash(compiled: Compile) -> None:
    result = compiled("defender-xdr-v1")
    with pytest.raises(DefinitionRefusedError) as caught:
        verify_compiled(result.canonical_json, "0" * 64)
    assert caught.value.reasons() == {("document", RefusalReason.HASH_MISMATCH)}


def test_verify_compiled_refuses_a_value_that_is_not_canonical(compiled: Compile) -> None:
    result = compiled("defender-xdr-v1")
    pretty = json.dumps(json.loads(result.canonical_json), indent=2).encode()
    with pytest.raises(DefinitionRefusedError) as caught:
        verify_compiled(pretty, _sha(pretty))
    assert caught.value.reasons() == {("document", RefusalReason.NOT_CANONICAL)}


def test_verify_compiled_runs_the_guardrails_again(compiled: Compile) -> None:
    """A compiled value written past the compiler (a tampered row) is refused on load."""
    result = compiled("defender-endpoint-v1").compiled
    assert result.connector is not None
    isolate = result.connector.actions["endpoint.isolate"]
    tampered_action = isolate.model_copy(update={"risk_class": RiskClass.LOW})
    connector = result.connector.model_copy(
        update={"actions": {**result.connector.actions, "endpoint.isolate": tampered_action}}
    )
    tampered = CompiledDefinition.model_validate(
        result.model_copy(update={"connector": connector}).model_dump(by_alias=True)
    )
    data = canonical_json(tampered)
    with pytest.raises(DefinitionRefusedError) as caught:
        verify_compiled(data, _sha(data))
    assert caught.value.reasons() == {
        ("connector.actions.endpoint.isolate.riskClass", RefusalReason.RISK_BELOW_FLOOR)
    }
    assert caught.value.refusals[0].check is ConnectorCheckKind.KINDS


def test_verify_compiled_refuses_a_structurally_broken_value() -> None:
    data = b'{"id":"x"}'
    with pytest.raises(DefinitionRefusedError) as caught:
        verify_compiled(data, _sha(data))
    assert {r.reason for r in caught.value.refusals} == {RefusalReason.PLAN_INVALID}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_unknown_keys_are_refused_with_their_path(variant: Variant) -> None:
    data = variant(
        "defender-xdr-v1",
        "    method: GET\n    path: /health",
        "    method: GET\n    path: /health\n    timeout: 5",
    )
    assert reasons(data) == {("requests.health.timeout", RefusalReason.UNKNOWN_KEY)}


def test_snake_case_keys_are_refused(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "basePath:", "base_path:")
    assert reasons(data) == {
        ("source.base_path", RefusalReason.UNKNOWN_KEY),
        ("source.basePath", RefusalReason.MISSING_KEY),
    }


def test_a_missing_key_is_refused(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "product: Microsoft Defender XDR\n", "")
    assert reasons(data) == {("product", RefusalReason.MISSING_KEY)}


def test_a_wrong_type_is_refused(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "pageSize: 500", "pageSize: '500'")
    assert reasons(data) == {("limits.pageSize", RefusalReason.WRONG_TYPE)}


@pytest.mark.parametrize(
    ("old", "new", "path"),
    [
        ("schemaVersion: 1", "schemaVersion: 2", "schemaVersion"),
        (
            "method: GET\n    path: /health",
            "method: TRACE\n    path: /health",
            "requests.health.method",
        ),
        (
            "effect: read\n    method: GET\n    path: /health",
            "effect: maybe\n    method: GET\n    path: /health",
            "requests.health.effect",
        ),
        ("capabilities: [detection]", "capabilities: [mind_control]", "capabilities[0]"),
        ("id: defender-xdr", "id: Defender_XDR!", "id"),
    ],
)
def test_an_invalid_value_is_refused(variant: Variant, old: str, new: str, path: str) -> None:
    assert reasons(variant("defender-xdr-v1", old, new)) == {(path, RefusalReason.INVALID_VALUE)}


def test_parse_document_is_the_schema_check(fixture_text: Text) -> None:
    document = parse_document(fixture_text("defender-xdr-v1"))
    assert document.source is not None
    assert document.source.base_path == "/graph/defender-xdr/v1.0/security"


def test_a_path_placeholder_without_segment_is_refused(variant: Variant) -> None:
    data = variant(
        "defender-endpoint-v1",
        '"/actions/{{ action.id | segment }}"',
        '"/actions/{{ action.id }}"',
    )
    assert reasons(data) == {
        ("requests.action.path", RefusalReason.PATH_PLACEHOLDER_WITHOUT_SEGMENT)
    }


@pytest.mark.parametrize(
    ("template", "reason"),
    [
        ("{{ cursor.since | upper }}", RefusalReason.FILTER_UNKNOWN),
        ("{{ cursor.since | iso8601 | json }}", RefusalReason.FILTER_CHAIN),
        ("{{ cursor.since + 1 }}", RefusalReason.TEMPLATE_SYNTAX),
        ("{% if x %}1{% endif %}", RefusalReason.TEMPLATE_SYNTAX),
        ("{{ cursor.since", RefusalReason.TEMPLATE_SYNTAX),
        ("x }}", RefusalReason.TEMPLATE_SYNTAX),
        ("{{ cursor.until }}", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED),
        ("{{ token }}", RefusalReason.PLACEHOLDER_NOT_DECLARED),
        ("", RefusalReason.TEMPLATE_EMPTY),
    ],
)
def test_templates_are_parsed_never_evaluated(
    variant: Variant, template: str, reason: RefusalReason
) -> None:
    data = variant(
        "defender-xdr-v1", 'since: "{{ cursor.since | iso8601 }}"', f"since: {json.dumps(template)}"
    )
    assert {r for _, r in reasons(data)} == {reason}


def test_an_undeclared_request_is_refused(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "request: alerts", "request: incidents")
    assert reasons(data) == {
        ("source.events.request", RefusalReason.REQUEST_NOT_DECLARED),
        ("requests.alerts", RefusalReason.REQUEST_UNUSED),
    }


def test_an_unused_request_is_refused(variant: Variant) -> None:
    data = variant(
        "defender-xdr-v1",
        "requests:\n",
        "requests:\n  spare:\n    effect: read\n    method: GET\n    path: /spare\n",
    )
    assert reasons(data) == {("requests.spare", RefusalReason.REQUEST_UNUSED)}


def test_a_record_maps_the_sdk_fields_only(variant: Variant) -> None:
    data = variant(
        "defender-xdr-v1",
        "      kind: /@knots.event/kind\n",
        "      severity: /severity\n",
    )
    assert reasons(data) == {
        ("source.events.record.kind", RefusalReason.MAPPING_FIELD_MISSING),
        ("source.events.record.severity", RefusalReason.MAPPING_FIELD_UNKNOWN),
    }


@pytest.mark.parametrize(
    "mapping", ["id", "{ const: 1, from: /x }", "{ from: /x, drop: /y }", "{ eval: x }"]
)
def test_a_mapping_is_a_pointer_a_const_or_from(variant: Variant, mapping: str) -> None:
    data = variant("defender-xdr-v1", "id: /@knots.event/id", f"id: {mapping}")
    assert {path for path, _ in reasons(data)} <= {
        "source.events.record.id",
        "source.events.record.id.drop",
    }


def test_a_write_names_its_idempotency(variant: Variant) -> None:
    data = variant("defender-endpoint-v1", "    idempotency: { header: Idempotency-Key }", "")
    assert reasons(data) == {("requests.action.idempotency", RefusalReason.IDEMPOTENCY_UNDECLARED)}


def test_a_get_has_no_body(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "    path: /health\n", "    path: /health\n    body: x\n")
    assert reasons(data) == {("requests.health.body", RefusalReason.BODY_NOT_ALLOWED)}


def test_a_native_dry_run_belongs_to_a_write(variant: Variant) -> None:
    data = variant(
        "defender-endpoint-v1",
        '    body: "{{ params | json }}"\n',
        '    body: "{{ params | json }}"\n    dryRun: { native: /dryRun }\n',
    )
    assert reasons(data) == {("requests.query.dryRun", RefusalReason.DRY_RUN_MODE_NOT_ALLOWED)}


def test_a_definition_needs_a_block(variant: Variant) -> None:
    data = variant("defender-xdr-v1", "source: #", "unused_source: #")
    found = reasons(data)
    assert ("unused_source", RefusalReason.UNKNOWN_KEY) in found


def test_an_action_is_a_request_or_a_script(variant: Variant) -> None:
    data = variant(
        "defender-endpoint-v1",
        "endpoint.isolate: { request: action }",
        "endpoint.isolate: { request: action, script: actions/endpoint_isolate.py }",
    )
    assert reasons(data) == {("connector.actions.endpoint.isolate", RefusalReason.INVALID_VALUE)}


def test_a_for_each_names_a_params_list(variant: Variant, compiled: Compile) -> None:
    data = variant(
        "defender-endpoint-v1",
        "endpoint.isolate: { request: action }",
        "endpoint.isolate: { request: action, forEach: params.deviceIds }",
    )
    result = compile_definition(data)
    assert result.compiled.connector is not None
    isolate = result.compiled.connector.actions["endpoint.isolate"]
    assert isolate.kind == "for_each"
    bad = variant(
        "defender-endpoint-v1",
        "endpoint.isolate: { request: action }",
        "endpoint.isolate: { request: action, forEach: item.deviceIds }",
    )
    assert reasons(bad) == {
        ("connector.actions.endpoint.isolate.forEach", RefusalReason.INVALID_VALUE)
    }
    assert compiled("defender-endpoint-v1").sha256 != result.sha256


def test_a_script_must_be_in_the_folder(fixture_text: Text) -> None:
    assert reasons(fixture_text("defender-endpoint-v2"), scripts={}) == {
        ("connector.actions.endpoint.isolate.script", RefusalReason.SCRIPT_MISSING)
    }


def test_a_script_needs_its_test(fixture_text: Text, scripts: dict[str, bytes]) -> None:
    del scripts["actions/test_endpoint_isolate.py"]
    assert reasons(fixture_text("defender-endpoint-v2"), scripts=scripts) == {
        ("connector.actions.endpoint.isolate.script", RefusalReason.SCRIPT_TEST_MISSING)
    }


def test_a_script_is_named_after_its_action(variant: Variant, scripts: dict[str, bytes]) -> None:
    data = variant("defender-endpoint-v2", "actions/endpoint_isolate.py", "actions/isolate.py")
    scripts["actions/isolate.py"] = scripts["actions/endpoint_isolate.py"]
    scripts["actions/test_isolate.py"] = b""
    assert reasons(data, scripts=scripts) == {
        ("connector.actions.endpoint.isolate.script", RefusalReason.SCRIPT_NAME_MISMATCH)
    }


@pytest.mark.parametrize(
    "script", ["../endpoint_isolate.py", "actions/test_endpoint_isolate.py", "/etc/passwd"]
)
def test_a_script_path_is_actions_name_py(
    variant: Variant, scripts: dict[str, bytes], script: str
) -> None:
    data = variant("defender-endpoint-v2", "actions/endpoint_isolate.py", script)
    assert reasons(data, scripts=scripts) == {
        ("connector.actions.endpoint.isolate.script", RefusalReason.INVALID_VALUE)
    }


def test_a_script_uses_declared_requests_only(variant: Variant, scripts: dict[str, bytes]) -> None:
    data = variant(
        "defender-endpoint-v2",
        "uses: [machines_by_name, machine_isolate]",
        "uses: [machines_by_name, machine_isolate, wipe]",
    )
    assert reasons(data, scripts=scripts) == {
        ("connector.actions.endpoint.isolate.uses[2]", RefusalReason.REQUEST_NOT_DECLARED)
    }


def test_a_script_dry_run_is_a_preview(variant: Variant, scripts: dict[str, bytes]) -> None:
    data = variant(
        "defender-endpoint-v2",
        "      riskClass: high",
        "      riskClass: high\n      dryRun: native",
    )
    assert reasons(data, scripts=scripts) == {
        ("connector.actions.endpoint.isolate.dryRun", RefusalReason.DRY_RUN_MODE_NOT_ALLOWED)
    }


def test_a_script_request_declares_its_params(variant: Variant, scripts: dict[str, bytes]) -> None:
    data = variant("defender-endpoint-v2", "      comment: { maxLength: 1000 }\n", "")
    assert reasons(data, scripts=scripts) == {
        ("requests.machine_isolate.body.Comment", RefusalReason.PLACEHOLDER_NOT_DECLARED)
    }


def test_refusals_carry_no_values(variant: Variant) -> None:
    data = variant(
        "defender-xdr-v1", 'since: "{{ cursor.since | iso8601 }}"', 'since: "{{ secrets.hunter2 }}"'
    )
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(data)
    assert "hunter2" not in str(caught.value)
    assert "requests.alerts.query.since" in str(caught.value)


def test_a_body_field_may_be_a_fixed_list_of_strings(variant: Variant) -> None:
    """FT-021: a search API that takes the fields to return as an array (Exabeam's
    ``fields``). The list is content, sent as it is written; the diff shows it."""
    data = variant(
        "defender-endpoint-v1",
        '      parametersType: "{{ action.paramsType }}" # from the kind, as today\n',
        '      parametersType: "{{ action.paramsType }}" # from the kind, as today\n'
        "      fields: [alertId, riskScore]\n",
    )
    request = compile_definition(data).compiled.requests["action"]
    assert isinstance(request.body, dict)
    fields = request.body["fields"]
    assert not isinstance(fields, Template)
    assert fields.items == ("alertId", "riskScore")


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("[alertId, 3]", RefusalReason.WRONG_TYPE),
        ('[alertId, "{{ params.x }}"]', RefusalReason.INVALID_VALUE),
        ('[""]', RefusalReason.INVALID_VALUE),
    ],
)
def test_a_body_list_holds_literal_text_only(
    variant: Variant, value: str, reason: RefusalReason
) -> None:
    data = variant(
        "defender-endpoint-v1",
        '      parametersType: "{{ action.paramsType }}" # from the kind, as today\n',
        '      parametersType: "{{ action.paramsType }}" # from the kind, as today\n'
        f"      fields: {value}\n",
    )
    assert reasons(data) == {("requests.action.body.fields", reason)}


READ_ONLY: str = """
schemaVersion: 1
id: exabeam
product: "A read-only product"
capabilities: [ueba]
auth: { scheme: bearer, slot: api-token }
connector:
  basePath: /exabeam
  events:
    request: search
    record: { id: /id, kind: { const: alert }, occurredAt: /at, payload: { from: "" } }
requests:
  search:
    effect: read
    method: POST
    path: /search
    body: { fields: [id, at], since: "{{ cursor.since | iso8601 }}" }
    response: { envelope: { list: rows } }
"""


def test_a_product_knots_only_reads_has_a_connector_block_of_reads() -> None:
    """FT-021: a connector block with its own reads and neither actions, queries nor a
    health request (Exabeam's alert search); without any of them it is still missing."""
    compiled = compile_definition(READ_ONLY.encode()).compiled
    assert compiled.connector is not None
    assert compiled.connector.events is not None
    assert compiled.connector.health is None
    empty = READ_ONLY.replace(
        """  events:
    request: search
    record: { id: /id, kind: { const: alert }, occurredAt: /at, payload: { from: "" } }
""",
        "",
    )
    assert ("connector", RefusalReason.BLOCK_MISSING) in reasons(empty.encode())
