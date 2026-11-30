"""The compiled request model (CN-010): types and structural validation only.

The valid examples are ADR 0018 section 4 compiled by hand: Defender XDR version 1 (a
source) and Defender for Endpoint versions 1 and 2 (declarative actions, a query, a script).
Every refusal starts from their canonical JSON and changes one thing.
"""

import copy

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk.plan import (
    MAX_PAGE_SIZE,
    AuthScheme,
    AuthSpec,
    CompiledDefinition,
    ConnectorPlan,
    ConstMapping,
    Effect,
    Envelope,
    EventsPlan,
    Filter,
    ForEachImplementation,
    FromMapping,
    IdempotencyCarriage,
    IdempotencyKind,
    LiteralPart,
    Method,
    Paging,
    PagingStrategy,
    Placeholder,
    PointerMapping,
    RecordMapping,
    RecordTarget,
    RequestImplementation,
    RequestParamSpec,
    RequestParamType,
    RequestSpec,
    ResponseModel,
    ResponseSpec,
    ScriptImplementation,
    SourcePlan,
    Template,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorRole, DryRunMode
from vibesoar_contracts.enums import Capability, ConnectorImplementation, RiskClass

Json = dict[str, JsonValue]


def lit(text: str) -> LiteralPart:
    return LiteralPart(text=text)


def ph(ref: str, filter_: Filter | None = None) -> Placeholder:
    return Placeholder(ref=tuple(ref.split(".")), filter=filter_)


def tpl(*parts: LiteralPart | Placeholder) -> Template:
    return Template(parts=parts)


ODATA = Envelope(items_field="value", next_link_field="@odata.nextLink")

HEALTH = RequestSpec(
    name="health",
    effect=Effect.READ,
    method=Method.GET,
    path=Template.literal("/health"),
    response=ResponseSpec(model=ResponseModel.HEALTH_REPORT),
)

ALERTS = RequestSpec(
    name="alerts",
    effect=Effect.READ,
    method=Method.GET,
    path=Template.literal("/alerts_v2"),
    query={"since": tpl(ph("cursor.since", Filter.ISO8601)), "top": tpl(ph("page.size"))},
    response=ResponseSpec(envelope=ODATA),
    paging=Paging(strategy=PagingStrategy.NEXT_LINK, keep=("since", "until", "skip", "top")),
)

ACTION = RequestSpec(
    name="action",
    effect=Effect.WRITE,
    method=Method.POST,
    path=tpl(lit("/actions/"), ph("action.id", Filter.SEGMENT)),
    body={
        "parameters": tpl(ph("params", Filter.JSON)),
        "parametersType": tpl(ph("action.paramsType")),
    },
    native_dry_run_pointer="/dryRun",
    idempotency=IdempotencyCarriage(kind=IdempotencyKind.HEADER, header="Idempotency-Key"),
    response=ResponseSpec(model=ResponseModel.EXECUTION_RESULT),
)

QUERY = RequestSpec(
    name="query",
    effect=Effect.READ,
    method=Method.POST,
    path=tpl(lit("/query/"), ph("query.kind", Filter.SEGMENT)),
    body=tpl(ph("params", Filter.JSON)),
    response=ResponseSpec(
        envelope=Envelope(
            items_field="value",
            next_link_field="@odata.nextLink",
            truncated_pointer="/@knots.truncated",
        )
    ),
)

MACHINES_BY_NAME = RequestSpec(
    name="machines_by_name",
    effect=Effect.READ,
    method=Method.GET,
    path=Template.literal("/machines"),
    params={"name": RequestParamSpec(type=RequestParamType.HOSTNAME)},
    query={
        "$filter": tpl(lit("computerDnsName eq "), ph("name", Filter.ODATA_STRING)),
        "$top": Template.literal("2"),
    },
    response=ResponseSpec(envelope=ODATA),
)

MACHINE_ISOLATE = RequestSpec(
    name="machine_isolate",
    effect=Effect.WRITE,
    method=Method.POST,
    path=tpl(lit("/machines/"), ph("machineId", Filter.SEGMENT), lit("/isolate")),
    params={
        "machineId": RequestParamSpec(pattern="^[0-9a-f]{40}$"),
        "comment": RequestParamSpec(),
        "isolationType": RequestParamSpec(),
    },
    body={"Comment": tpl(ph("comment")), "IsolationType": tpl(ph("isolationType"))},
)

EVENT_RECORD = RecordMapping(
    target=RecordTarget.EVENT,
    fields={
        "id": PointerMapping(pointer="/@knots.event/id"),
        "kind": PointerMapping(pointer="/@knots.event/kind"),
        "occurredAt": PointerMapping(pointer="/@knots.event/occurredAt"),
        "entityIds": PointerMapping(pointer="/@knots.event/entityIds"),
        "payload": FromMapping(pointer="", drop=("/@knots.event",)),
    },
)

SCRIPT = ScriptImplementation(
    script="connectors/defender-endpoint/actions/endpoint_isolate.py",
    script_sha256="a" * 64,
    uses=("machines_by_name", "machine_isolate"),
    risk_class=RiskClass.HIGH,
)


def defender_xdr() -> CompiledDefinition:
    return CompiledDefinition(
        id="defender-xdr",
        product="Microsoft Defender XDR",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=AuthScheme.BEARER, slot="api-token"),
        headers={"X-Mock-World-Tenant": tpl(ph("instance.tenant"))},
        requests={"health": HEALTH, "alerts": ALERTS},
        source=SourcePlan(
            base_path="/graph/defender-xdr/v1.0/security",
            health="health",
            events=EventsPlan(request="alerts", record=EVENT_RECORD),
        ),
    )


def defender_endpoint() -> CompiledDefinition:
    return CompiledDefinition(
        id="defender-endpoint",
        product="Microsoft Defender for Endpoint",
        capabilities=(Capability.DETECTION,),
        auth=AuthSpec(scheme=AuthScheme.BEARER, slot="api-token"),
        requests={
            "action": ACTION,
            "query": QUERY,
            "machines_by_name": MACHINES_BY_NAME,
            "machine_isolate": MACHINE_ISOLATE,
        },
        connector=ConnectorPlan(
            base_path="/mde/api",
            actions={
                "endpoint.isolate": SCRIPT,
                "endpoint.release_isolation": RequestImplementation(
                    request="action", dry_run_mode=DryRunMode.NATIVE
                ),
                "endpoint.block_ioc": ForEachImplementation(
                    request="action", for_each=("params", "values")
                ),
            },
            queries={"device": "query", "device_timeline": "query"},
        ),
    )


def as_json(model: CompiledDefinition | RequestSpec) -> Json:
    dumped: Json = model.model_dump(mode="json")
    return copy.deepcopy(dumped)


def _dict(value: JsonValue) -> Json:
    assert isinstance(value, dict)
    return value


def test_the_adr_examples_compile_and_round_trip() -> None:
    for definition in (defender_xdr(), defender_endpoint()):
        text = definition.model_dump_json()
        assert CompiledDefinition.model_validate_json(text) == definition
    assert defender_xdr().role is ConnectorRole.SOURCE
    assert defender_endpoint().role is ConnectorRole.CONNECTOR


def test_the_canonical_json_is_camel_case() -> None:
    raw = as_json(defender_endpoint())
    request = _dict(_dict(raw["requests"])["action"])
    assert request["nativeDryRunPointer"] == "/dryRun"
    assert _dict(request["idempotency"]) == {
        "kind": "header",
        "header": "Idempotency-Key",
        "bodyPointer": None,
    }
    assert raw["schemaVersion"] == 1


def test_implementations_name_their_kind_of_implementation() -> None:
    actions = defender_endpoint().connector
    assert actions is not None
    kinds = {a: impl.implementation for a, impl in actions.actions.items()}
    assert kinds == {
        "endpoint.isolate": ConnectorImplementation.SCRIPT,
        "endpoint.release_isolation": ConnectorImplementation.DECLARATIVE,
        "endpoint.block_ioc": ConnectorImplementation.DECLARATIVE,
    }


def test_summary_helpers() -> None:
    definition = defender_endpoint()
    assert definition.requests_by_effect(Effect.WRITE) == ["action", "machine_isolate"]
    assert definition.non_get_reads() == ["query"]


def test_a_template_keeps_its_literal_text_exactly() -> None:
    template = MACHINES_BY_NAME.query["$filter"]
    assert template.source() == "computerDnsName eq {{ name | odata_string }}"
    assert Template.literal("  two spaces ").literals() == ["  two spaces "]
    assert ALERTS.query["since"].source() == "{{ cursor.since | iso8601 }}"


def test_mappings() -> None:
    record = RecordMapping(
        target=RecordTarget.EVENT,
        fields={
            "id": PointerMapping(pointer="/id"),
            "kind": ConstMapping(value="alert"),
            "occurredAt": PointerMapping(pointer="/createdDateTime"),
            "entityIds": ConstMapping(value=[]),
        },
    )
    assert record.fields["kind"] == ConstMapping(value="alert")
    item = RecordMapping(
        target=RecordTarget.INVENTORY_ITEM,
        fields={
            "entityId": PointerMapping(pointer="/@knots.entity/entityId"),
            "kind": PointerMapping(pointer="/@knots.entity/kind"),
            "displayName": PointerMapping(pointer="/@knots.entity/displayName"),
        },
    )
    assert item.target is RecordTarget.INVENTORY_ITEM


@pytest.mark.parametrize(
    "ref",
    ["secrets.token", "cursor.until", "page", "action.secret", "instance", "instance.a.b", "a-b"],
)
def test_placeholders_name_allowed_roots_only(ref: str) -> None:
    with pytest.raises(ValidationError):
        Placeholder(ref=tuple(ref.split(".")))


def test_a_path_placeholder_must_pass_segment() -> None:
    raw = as_json(ACTION)
    path = _dict(raw["path"])
    parts = path["parts"]
    assert isinstance(parts, list)
    _dict(parts[1])["filter"] = None
    with pytest.raises(ValidationError, match="segment"):
        RequestSpec.model_validate(raw)
    _dict(parts[1])["filter"] = "query"
    with pytest.raises(ValidationError, match="segment"):
        RequestSpec.model_validate(raw)


def test_a_path_starts_with_a_slash() -> None:
    with pytest.raises(ValidationError, match="'/'"):
        RequestSpec(
            name="x",
            effect=Effect.READ,
            method=Method.GET,
            path=tpl(ph("action.id", Filter.SEGMENT)),
        )


def test_a_secret_is_no_placeholder() -> None:
    raw = as_json(ALERTS)
    _dict(raw["query"])["q"] = {"parts": [{"kind": "placeholder", "ref": ["secrets", "token"]}]}
    with pytest.raises(ValidationError):
        RequestSpec.model_validate(raw)
    _dict(raw["query"])["q"] = {"parts": [{"kind": "placeholder", "ref": ["token"]}]}
    with pytest.raises(ValidationError, match="declared param"):
        RequestSpec.model_validate(raw)


def test_a_request_param_must_be_declared() -> None:
    raw = as_json(MACHINES_BY_NAME)
    raw["params"] = {}
    with pytest.raises(ValidationError, match="declared param"):
        RequestSpec.model_validate(raw)


def test_a_param_pattern_is_anchored_and_valid() -> None:
    for pattern in ("[0-9]+", "^([0-9]+$"):
        with pytest.raises(ValidationError):
            RequestParamSpec(pattern=pattern)


def test_a_param_pattern_cannot_backtrack_catastrophically() -> None:
    """CN-040 security review: the broker matches a script's value on the worker's event
    loop; nested repetition (24 characters already take 0.6 s), backreferences and
    lookarounds are refused at compile time."""
    for pattern in ("^([a-z0-9]+-?)+$", "^(?:ab)*$", "^(a)\\1$", "^(?=a)a$", "^(?<!b)a$"):
        with pytest.raises(ValidationError, match="quantified group"):
            RequestParamSpec(pattern=pattern)
    for pattern in ("^[0-9a-f]{40}$", "^(Full|Selective)$", "^[A-Za-z0-9 .,-]{1,200}$"):
        assert RequestParamSpec(pattern=pattern).pattern == pattern


def test_next_link_paging_needs_a_next_link() -> None:
    raw = as_json(ALERTS)
    _dict(_dict(raw["response"])["envelope"])["nextLinkField"] = None
    with pytest.raises(ValidationError, match="next link"):
        RequestSpec.model_validate(raw)


@pytest.mark.parametrize(
    "paging",
    [
        {"strategy": "next_link"},
        {"strategy": "none", "keep": ["top"]},
        {"strategy": "skip_top", "skipParam": "$skip"},
        {"strategy": "none", "skipParam": "$skip", "topParam": "$top"},
        {"strategy": "next_link", "keep": ["top", "top"]},
        {"strategy": "cursor_magic"},
    ],
)
def test_paging_is_a_closed_set_with_its_keys(paging: Json) -> None:
    with pytest.raises(ValidationError):
        Paging.model_validate(paging)


def test_skip_top_paging() -> None:
    paging = Paging(strategy=PagingStrategy.SKIP_TOP, skip_param="$skip", top_param="$top")
    assert paging.keep == ()


def test_a_response_has_a_model_or_an_envelope() -> None:
    with pytest.raises(ValidationError):
        ResponseSpec()
    with pytest.raises(ValidationError):
        ResponseSpec(model=ResponseModel.HEALTH_REPORT, envelope=ODATA)


def test_a_get_has_no_body() -> None:
    raw = as_json(ALERTS)
    raw["body"] = {"parts": [{"kind": "literal", "text": "{}"}]}
    with pytest.raises(ValidationError, match="GET"):
        RequestSpec.model_validate(raw)


def test_a_native_dry_run_belongs_to_a_write_with_a_body() -> None:
    raw = as_json(QUERY)
    raw["nativeDryRunPointer"] = "/dryRun"
    with pytest.raises(ValidationError, match="native dry run"):
        RequestSpec.model_validate(raw)


def test_idempotency_carriage_names_where() -> None:
    with pytest.raises(ValidationError):
        IdempotencyCarriage(kind=IdempotencyKind.HEADER)
    with pytest.raises(ValidationError):
        IdempotencyCarriage(kind=IdempotencyKind.BODY)
    with pytest.raises(ValidationError):
        IdempotencyCarriage(kind=IdempotencyKind.NONE, header="Idempotency-Key")
    assert IdempotencyCarriage(kind=IdempotencyKind.BODY, body_pointer="/requestId").body_pointer


def test_a_record_maps_exactly_the_fields_of_its_model() -> None:
    with pytest.raises(ValidationError):
        RecordMapping(target=RecordTarget.EVENT, fields={"id": PointerMapping(pointer="/id")})
    raw = EVENT_RECORD.model_dump(mode="json")
    _dict(raw["fields"])["secret"] = {"kind": "const", "value": 1}
    with pytest.raises(ValidationError):
        RecordMapping.model_validate(raw)
    with pytest.raises(ValidationError):
        PointerMapping(pointer="no-leading-slash")
    with pytest.raises(ValidationError, match="events map to events"):
        EventsPlan(
            request="alerts",
            record=RecordMapping(
                target=RecordTarget.INVENTORY_ITEM,
                fields={
                    "entityId": PointerMapping(pointer="/a"),
                    "kind": PointerMapping(pointer="/b"),
                    "displayName": PointerMapping(pointer="/c"),
                },
            ),
        )


def test_a_script_is_one_actions_file_with_its_uses_and_a_preview_dry_run() -> None:
    raw: Json = SCRIPT.model_dump(mode="json")
    changes: list[Json] = [
        {"script": "connectors/defender-endpoint/actions/test_endpoint_isolate.py"},
        {"script": "connectors/defender-endpoint/connector.yaml"},
        {"uses": []},
        {"uses": ["machine_isolate", "machine_isolate"]},
        {"dryRunMode": "native"},
        {"riskClass": "extreme"},
        {"timeoutSeconds": 601},
    ]
    for change in changes:
        with pytest.raises(ValidationError):
            ScriptImplementation.model_validate({**raw, **change})


def test_for_each_names_a_list_in_params() -> None:
    for path in (("item", "x"), ("params",), ("params", "a-b")):
        with pytest.raises(ValidationError):
            ForEachImplementation(request="action", for_each=path)


def test_auth_is_a_closed_set_with_a_slot() -> None:
    with pytest.raises(ValidationError):
        AuthSpec.model_validate({"scheme": "api_key_query", "slot": "api-token"})
    with pytest.raises(ValidationError):
        AuthSpec(scheme=AuthScheme.API_KEY_HEADER, slot="api-token")
    with pytest.raises(ValidationError):
        AuthSpec(scheme=AuthScheme.BEARER, slot="api-token", header="X-Api-Key")
    assert AuthSpec(scheme=AuthScheme.API_KEY_HEADER, slot="api-token", header="X-Api-Key")


@pytest.mark.parametrize(
    "limits", [{"pageSize": MAX_PAGE_SIZE + 1}, {"maxPages": 201}, {"pageSize": 0}]
)
def test_limits_are_ceilings(limits: Json) -> None:
    raw = as_json(defender_xdr())
    raw["limits"] = limits
    with pytest.raises(ValidationError):
        CompiledDefinition.model_validate(raw)


@pytest.mark.parametrize("base_path", ["/graph/../admin", "/./x", "graph", "/a?b", "/a b"])
def test_a_base_path_stays_a_plain_path(base_path: str) -> None:
    raw = as_json(defender_xdr())
    _dict(raw["source"])["basePath"] = base_path
    with pytest.raises(ValidationError):
        CompiledDefinition.model_validate(raw)


def test_every_named_request_is_declared() -> None:
    raw = as_json(defender_endpoint())
    requests = _dict(raw["requests"])
    del requests["machine_isolate"]
    with pytest.raises(ValidationError, match="declared"):
        CompiledDefinition.model_validate(raw)
    raw = as_json(defender_endpoint())
    _dict(_dict(raw["connector"])["queries"])["alerts"] = "nowhere"
    with pytest.raises(ValidationError, match="declared"):
        CompiledDefinition.model_validate(raw)


def test_a_request_is_filed_under_its_own_name() -> None:
    raw = as_json(defender_xdr())
    requests = _dict(raw["requests"])
    requests["events"] = requests.pop("alerts")
    with pytest.raises(ValidationError):
        CompiledDefinition.model_validate(raw)


def test_a_native_dry_run_needs_the_requests_dry_run_field() -> None:
    raw = as_json(defender_endpoint())
    _dict(_dict(raw["requests"])["action"])["nativeDryRunPointer"] = None
    with pytest.raises(ValidationError, match="dry-run field"):
        CompiledDefinition.model_validate(raw)


def test_definition_headers_carry_instance_attributes_only() -> None:
    raw = as_json(defender_xdr())
    raw["headers"] = {"X-Ticket": {"parts": [{"kind": "placeholder", "ref": ["params", "id"]}]}}
    with pytest.raises(ValidationError, match="instance attributes"):
        CompiledDefinition.model_validate(raw)


def test_a_definition_has_a_block_and_unknown_keys_are_refused() -> None:
    raw = as_json(defender_xdr())
    del raw["source"]
    with pytest.raises(ValidationError, match="block"):
        CompiledDefinition.model_validate(raw)
    raw = as_json(defender_xdr())
    raw["script"] = "import os"
    with pytest.raises(ValidationError):
        CompiledDefinition.model_validate(raw)
    with pytest.raises(ValidationError):
        ConnectorPlan(base_path="/x")
    with pytest.raises(ValidationError):
        SourcePlan(base_path="/x", health="health")
