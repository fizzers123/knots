"""The static guardrail suite: for each guardrail a definition that breaks it is refused
with its path (CN-011 acceptance criteria), through the compiler and, for a compiled value
written past the compiler, through ``run_guardrails`` (what every process runs on load).
"""

from collections.abc import Callable
from typing import Protocol

import pytest

from vibesoar_connector_sdk.content import (
    DEFAULT_KINDS,
    GUARDRAILS,
    Compilation,
    DefinitionRefusedError,
    Guardrail,
    KindRegistry,
    RefusalReason,
    compile_definition,
    purity_required,
    resolve_query_kind,
    run_guardrails,
)
from vibesoar_connector_sdk.content.guardrails import (
    check_auth,
    check_contract,
    check_inputs,
    check_limits,
    check_paths,
    check_read_mode,
    check_tier0,
    header_name_allowed,
)
from vibesoar_connector_sdk.kinds import ACTION_KINDS, QUERY_KINDS, QueryKind, endpoint
from vibesoar_connector_sdk.plan import (
    AuthScheme,
    CompiledDefinition,
    Effect,
    Limits,
    Template,
)
from vibesoar_contracts.connector_content import ConnectorCheckKind, DryRunMode
from vibesoar_contracts.enums import RiskClass


class Variant(Protocol):
    def __call__(self, name: str, *replacements: str) -> bytes: ...


Compile = Callable[[str], Compilation]
Found = set[tuple[str, RefusalReason, Guardrail | None]]


def refused(data: bytes, kinds: KindRegistry | None = None) -> Found:
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(data, kinds=kinds or DEFAULT_KINDS)
    return {(r.path, r.reason, r.guardrail) for r in caught.value.refusals}


XDR = "defender-xdr-v1"
MDE = "defender-endpoint-v1"
ISOLATE = "endpoint.isolate: { request: action }"


def test_cg3_a_path_with_dot_dot_is_refused(variant: Variant) -> None:
    data = variant(XDR, "path: /alerts_v2", "path: /alerts_v2/../../admin")
    assert refused(data) == {("requests.alerts.path", RefusalReason.PATH_TRAVERSAL, Guardrail.CG3)}


def test_cg4_an_authorization_header_is_refused(variant: Variant) -> None:
    data = variant(XDR, "headers:\n", 'headers:\n  Authorization: "Bearer x"\n')
    assert refused(data) == {
        ("headers.Authorization", RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)
    }


def test_cg1_an_api_key_in_the_query_is_refused(variant: Variant) -> None:
    data = variant(XDR, "scheme: bearer", "scheme: api_key_query")
    assert refused(data) == {("auth.scheme", RefusalReason.AUTH_SCHEME_NOT_ALLOWED, Guardrail.CG1)}


def test_cg5_a_page_size_above_the_ceiling_is_refused(variant: Variant) -> None:
    data = variant(XDR, "pageSize: 500", "pageSize: 5000")
    assert refused(data) == {("limits.pageSize", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5)}


def test_cg10_a_risk_below_the_floor_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, riskClass: low }")
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.riskClass",
            RefusalReason.RISK_BELOW_FLOOR,
            Guardrail.CG10,
        )
    }


def test_cg4_a_secret_in_a_query_is_refused(variant: Variant) -> None:
    data = variant(
        XDR, 'top: "{{ page.size }}"', 'top: "{{ page.size }}", q: "{{ secrets.token }}"'
    )
    assert refused(data) == {
        ("requests.alerts.query.q", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, Guardrail.CG4)
    }


def test_cg19_a_pam_checkout_implementation_is_refused(variant: Variant) -> None:
    data = variant(
        MDE,
        ISOLATE,
        f"{ISOLATE}\n    pam.checkout_account: {{ request: action }}",
        "capabilities: [detection]",
        "capabilities: [detection, identity]",
    )
    assert refused(data) == {
        ("connector.actions.pam.checkout_account", RefusalReason.TIER0_NOT_CODE, Guardrail.CG19)
    }


@pytest.mark.parametrize("key", ["api_key", "access_token", "token", "client_secret", "Sig"])
def test_cg1_a_credential_query_key_is_refused(variant: Variant, key: str) -> None:
    data = variant(XDR, 'top: "{{ page.size }}"', f'top: "{{{{ page.size }}}}", {key}: "x"')
    assert refused(data) == {
        (f"requests.alerts.query.{key}", RefusalReason.CREDENTIAL_IN_QUERY, Guardrail.CG1)
    }


@pytest.mark.parametrize("slot", ["prod/api-token", "API", "x"])
def test_cg1_a_slot_is_a_name(variant: Variant, slot: str) -> None:
    data = variant(XDR, "slot: api-token", f"slot: {slot}")
    assert refused(data) == {("auth.slot", RefusalReason.SLOT_INVALID, Guardrail.CG1)}


@pytest.mark.parametrize(
    "header", ["Cookie", "Host", "X-Forwarded-For", "Content-Type", "Idempotency-Key"]
)
def test_cg1_the_api_key_header_is_bounded(variant: Variant, header: str) -> None:
    data = variant(
        XDR,
        "scheme: bearer",
        "scheme: api_key_header",
        "slot: api-token",
        f"slot: api-token\n  header: {header}",
    )
    assert refused(data) == {("auth.header", RefusalReason.AUTH_HEADER_NOT_ALLOWED, Guardrail.CG1)}


def test_cg1_an_api_key_header_scheme_compiles(variant: Variant) -> None:
    data = variant(
        XDR,
        "scheme: bearer",
        "scheme: api_key_header",
        "slot: api-token",
        "slot: api-token\n  header: X-ApiKeys",
    )
    assert compile_definition(data).compiled.auth.scheme is AuthScheme.API_KEY_HEADER


def test_cg1_the_api_key_header_is_reserved(variant: Variant) -> None:
    data = variant(
        XDR,
        "scheme: bearer",
        "scheme: api_key_header",
        "slot: api-token",
        "slot: api-token\n  header: X-ApiKeys",
        "headers:\n",
        'headers:\n  X-ApiKeys: "x"\n',
    )
    assert refused(data) == {("headers.X-ApiKeys", RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)}


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("/alerts_v2/%2e%2e/admin", RefusalReason.PATH_ENCODED),
        ("/alerts_v2%2fadmin", RefusalReason.PATH_ENCODED),
        ("/alerts_v2//admin", RefusalReason.PATH_TRAVERSAL),
        ("alerts_v2", RefusalReason.PATH_TRAVERSAL),
        ("/./alerts_v2", RefusalReason.PATH_TRAVERSAL),
        ('"/alerts\\\\v2"', RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/alerts@evil.example", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/alerts?x=1", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ('"/alerts#x"', RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/https://evil.example/x", RefusalReason.PATH_TRAVERSAL),
        ('"/alerts v2"', RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
    ],
)
def test_cg3_a_path_stays_below_the_base_path(
    variant: Variant, path: str, reason: RefusalReason
) -> None:
    data = variant(XDR, "path: /alerts_v2", f"path: {path}")
    assert refused(data) == {("requests.alerts.path", reason, Guardrail.CG3)}


def test_cg3_a_path_placeholder_is_a_whole_segment(variant: Variant) -> None:
    data = variant(
        MDE, '"/actions/{{ action.id | segment }}"', '"/actions/x{{ action.id | segment }}"'
    )
    assert refused(data) == {
        ("requests.action.path", RefusalReason.PATH_PLACEHOLDER_NOT_SEGMENT, Guardrail.CG3)
    }


@pytest.mark.parametrize("base", ["/graph/../admin", "graph", "/graph/", "/gr%2fph"])
def test_cg3_a_base_path_is_plain_segments(variant: Variant, base: str) -> None:
    data = variant(XDR, "basePath: /graph/defender-xdr/v1.0/security", f"basePath: {base}")
    assert refused(data) == {("source.basePath", RefusalReason.BASE_PATH_INVALID, Guardrail.CG3)}


@pytest.mark.parametrize(
    "header",
    [
        "Cookie",
        "Host",
        "Proxy-Authorization",
        "Forwarded",
        "X-Forwarded-Host",
        "X-HTTP-Method-Override",
        "Idempotency-Key",
        "User-Agent",
    ],
)
def test_cg4_a_header_outside_the_allowlist_is_refused(variant: Variant, header: str) -> None:
    data = variant(XDR, "headers:\n", f'headers:\n  {header}: "x"\n')
    assert refused(data) == {(f"headers.{header}", RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)}


def test_cg4_the_idempotency_header_is_the_brokers(variant: Variant) -> None:
    data = variant(
        MDE,
        "    dryRun: { native: /dryRun }",
        '    headers: { Idempotency-Key: "x" }\n    dryRun: { native: /dryRun }',
    )
    assert refused(data) == {
        ("requests.action.headers.Idempotency-Key", RefusalReason.HEADER_NOT_ALLOWED, Guardrail.CG4)
    }


@pytest.mark.parametrize(
    "value", ['"text/html"', '"{{ instance.tenant }}"', '"application/json"'], ids=str
)
def test_cg4_accept_takes_an_allowed_media_type(variant: Variant, value: str) -> None:
    data = variant(
        XDR, "    path: /health\n", f"    path: /health\n    headers: {{ Accept: {value} }}\n"
    )
    if value == '"application/json"':
        compile_definition(data)
        return
    assert refused(data) == {
        ("requests.health.headers.Accept", RefusalReason.HEADER_VALUE_NOT_ALLOWED, Guardrail.CG4)
    }


def test_cg4_a_header_carries_instance_attributes_only(variant: Variant) -> None:
    data = variant(
        MDE,
        "    dryRun: { native: /dryRun }",
        '    headers: { X-Device: "{{ params.deviceIds }}" }\n    dryRun: { native: /dryRun }',
    )
    assert refused(data) == {
        ("requests.action.headers.X-Device", RefusalReason.HEADER_VALUE_NOT_ALLOWED, Guardrail.CG4)
    }


def test_cg4_a_definition_header_carries_instance_attributes_only(variant: Variant) -> None:
    data = variant(XDR, '"{{ instance.tenant }}"', '"{{ cursor.since }}"')
    assert refused(data) == {
        ("headers.X-Mock-World-Tenant", RefusalReason.HEADER_VALUE_NOT_ALLOWED, Guardrail.CG4)
    }


@pytest.mark.parametrize(
    ("template", "reason"),
    [
        ("{{ params.deviceIds }}", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED),
        ("{{ action.id }}", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED),
        ("{{ item }}", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED),
        ("{{ instance.token }}", RefusalReason.INSTANCE_ATTRIBUTE_UNKNOWN),
    ],
)
def test_cg4_a_source_read_carries_its_own_inputs(
    variant: Variant, template: str, reason: RefusalReason
) -> None:
    data = variant(XDR, 'top: "{{ page.size }}"', f'top: "{template}"')
    assert refused(data) == {("requests.alerts.query.top", reason, Guardrail.CG4)}


def test_cg4_an_action_carries_no_cursor(variant: Variant) -> None:
    data = variant(
        MDE, 'parametersType: "{{ action.paramsType }}"', 'parametersType: "{{ cursor.since }}"'
    )
    assert refused(data) == {
        (
            "requests.action.body.parametersType",
            RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED,
            Guardrail.CG4,
        )
    }


def test_cg4_a_params_field_is_one_of_the_kind(variant: Variant) -> None:
    data = variant(
        MDE,
        'parameters: "{{ params | json }}"',
        'parameters: "{{ params | json }}"\n      device: "{{ params.machineName }}"',
    )
    assert refused(data) == {
        ("requests.action.body.device", RefusalReason.PARAMS_FIELD_UNKNOWN, Guardrail.CG4)
    }


def test_cg4_item_belongs_to_for_each(variant: Variant, compiled: Compile) -> None:
    for_each = variant(
        MDE,
        ISOLATE,
        "endpoint.isolate: { request: one }",
        "requests:\n",
        "requests:\n  one:\n    effect: write\n    method: POST\n"
        '    path: "/machines/{{ item | segment }}/isolate"\n    idempotency: none\n',
    )
    assert refused(for_each) == {
        ("requests.one.path", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, Guardrail.CG4)
    }
    ok = for_each.replace(b"{ request: one }", b"{ request: one, forEach: params.deviceIds }")
    assert compile_definition(ok).compiled.connector is not None
    assert compiled(MDE).compiled.requests["action"].effect is Effect.WRITE


def test_cg4_declared_params_belong_to_script_requests(variant: Variant) -> None:
    data = variant(
        MDE,
        "    effect: write\n    method: POST\n",
        "    effect: write\n    method: POST\n    params: { name: hostname }\n",
    )
    assert refused(data) == {
        ("requests.action.params", RefusalReason.REQUEST_PARAMS_OUTSIDE_SCRIPT, Guardrail.CG4)
    }


def test_header_name_allowed() -> None:
    assert header_name_allowed("X-Mock-World-Tenant")
    assert header_name_allowed("Accept")
    assert not header_name_allowed("x-forwarded-for")
    assert not header_name_allowed("X-Custom", reserved=frozenset({"x-custom"}))


def test_cg5_more_pages_than_the_ceiling_are_refused(variant: Variant) -> None:
    data = variant(XDR, "maxPages: 200", "maxPages: 201")
    assert refused(data) == {("limits.maxPages", RefusalReason.LIMIT_ABOVE_CEILING, Guardrail.CG5)}


def test_cg5_an_action_timeout_above_600_s_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, timeoutSeconds: 3600 }")
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.timeoutSeconds",
            RefusalReason.TIMEOUT_ABOVE_CEILING,
            Guardrail.CG5,
        )
    }


def test_cg5_lower_limits_are_allowed(variant: Variant) -> None:
    data = variant(XDR, "pageSize: 500, maxPages: 200", "pageSize: 50, maxPages: 10")
    assert compile_definition(data).compiled.limits == Limits(page_size=50, max_pages=10)


def test_cg6_a_write_says_where_the_key_goes(variant: Variant) -> None:
    data = variant(MDE, "    idempotency: { header: Idempotency-Key }", "")
    assert refused(data) == {
        ("requests.action.idempotency", RefusalReason.IDEMPOTENCY_UNDECLARED, Guardrail.CG6)
    }


def test_cg7_a_write_in_a_read_position_is_refused(variant: Variant) -> None:
    data = variant(
        MDE,
        "effect: read # a POST",
        "effect: write # a POST",
        "response: { envelope",
        "idempotency: none\n    response: { envelope",
    )
    found = refused(data)
    assert (
        "connector.queries.device.request",
        RefusalReason.WRITE_IN_READ_POSITION,
        Guardrail.CG7,
    ) in found
    assert {reason for _, reason, _ in found} == {RefusalReason.WRITE_IN_READ_POSITION}


def test_cg7_a_source_never_writes(variant: Variant) -> None:
    data = variant(
        XDR,
        "    effect: read\n    method: GET\n    path: /alerts_v2",
        "    effect: write\n    method: GET\n    path: /alerts_v2\n    idempotency: none",
    )
    assert refused(data) == {
        ("source.events.request", RefusalReason.WRITE_IN_READ_POSITION, Guardrail.CG7)
    }


def test_cg7_a_native_dry_run_needs_the_requests_field(variant: Variant) -> None:
    data = variant(
        MDE,
        "    dryRun: { native: /dryRun } # the broker",
        "    # no dry-run field; the broker",
        ISOLATE,
        "endpoint.isolate: { request: action, dryRun: native }",
    )
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.dryRun",
            RefusalReason.DRY_RUN_MODE_NOT_ALLOWED,
            Guardrail.CG7,
        )
    }


def test_cg7_non_get_reads_need_the_purity_proof(compiled: Compile) -> None:
    result = compiled(MDE)
    purity = purity_required(result.compiled)
    assert purity.non_get_reads == ("query",)
    assert purity.native_dry_runs == (
        "endpoint.block_ioc",
        "endpoint.isolate",
        "endpoint.live_response",
        "endpoint.release_isolation",
    )
    assert purity.any
    assert not purity_required(compiled(XDR).compiled).any


def test_cg7_preview_needs_no_purity_proof(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, dryRun: preview }")
    assert "endpoint.isolate" not in compile_definition(data).purity.native_dry_runs


def test_cg10_an_unknown_kind_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, f"{ISOLATE}\n    endpoint.wipe: {{ request: action }}")
    assert refused(data) == {
        ("connector.actions.endpoint.wipe", RefusalReason.UNKNOWN_KIND, Guardrail.CG10)
    }


def test_cg10_a_blast_radius_above_the_ceiling_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, blastRadiusLimit: 50 }")
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.blastRadiusLimit",
            RefusalReason.BLAST_RADIUS_ABOVE_CEILING,
            Guardrail.CG10,
        )
    }


def test_cg10_a_timeout_above_the_kinds_ceiling_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, timeoutSeconds: 31 }")
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.timeoutSeconds",
            RefusalReason.TIMEOUT_ABOVE_CEILING,
            Guardrail.CG10,
        )
    }


def test_cg10_stricter_values_are_allowed(variant: Variant) -> None:
    data = variant(
        MDE,
        ISOLATE,
        "endpoint.isolate: { request: action, riskClass: critical, blastRadiusLimit: 2,"
        " timeoutSeconds: 10 }",
    )
    connector = compile_definition(data).compiled.connector
    assert connector is not None
    isolate = connector.actions["endpoint.isolate"]
    assert (isolate.risk_class, isolate.blast_radius_limit) == (RiskClass.CRITICAL, 2)


def test_cg10_a_dry_run_mode_the_kind_does_not_allow_is_refused(
    fixture_text: Callable[[str], bytes],
) -> None:
    preview_only = endpoint.ISOLATE.model_copy(update={"dry_run_modes": (DryRunMode.PREVIEW,)})
    kinds = KindRegistry(actions={**ACTION_KINDS, "endpoint.isolate": preview_only})
    assert refused(fixture_text(MDE), kinds=kinds) == {
        (
            "connector.actions.endpoint.isolate.dryRun",
            RefusalReason.DRY_RUN_MODE_NOT_ALLOWED,
            Guardrail.CG10,
        )
    }


def test_cg10_the_kinds_capability_is_declared(variant: Variant) -> None:
    data = variant(MDE, "capabilities: [detection]", "capabilities: [identity]")
    found = refused(data)
    assert (
        "connector.actions.endpoint.isolate",
        RefusalReason.CAPABILITY_NOT_DECLARED,
        Guardrail.CG10,
    ) in found
    assert {reason for _, reason, _ in found} == {RefusalReason.CAPABILITY_NOT_DECLARED}


def test_cg10_for_each_goes_over_a_list_param(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, "endpoint.isolate: { request: action, forEach: params.comment }")
    assert refused(data) == {
        (
            "connector.actions.endpoint.isolate.forEach",
            RefusalReason.FOR_EACH_NOT_A_LIST,
            Guardrail.CG10,
        )
    }


def test_cg10_an_unknown_query_kind_is_refused(variant: Variant) -> None:
    data = variant(
        MDE,
        "device: { request: query }",
        "device: { request: query }\n    everything: { request: query }",
    )
    assert refused(data) == {
        ("connector.queries.everything", RefusalReason.UNKNOWN_KIND, Guardrail.CG10)
    }


def test_cg10_a_query_name_resolves_by_the_actions_namespace(compiled: Compile) -> None:
    result = compiled(MDE).compiled
    kind = resolve_query_kind(result, "device")
    assert isinstance(kind, QueryKind)
    assert kind.id == "endpoint.device"
    entra = result.model_copy(update={"connector": None})
    assert resolve_query_kind(entra, "user") is RefusalReason.QUERY_KIND_AMBIGUOUS
    assert resolve_query_kind(entra, "nothing") is RefusalReason.UNKNOWN_KIND
    assert {k.namespace for k in QUERY_KINDS.values() if k.name == "user"} == {"directory", "entra"}


@pytest.mark.parametrize("connector_id", ["cyberark", "entra-pim", "portal"])
def test_cg19_a_code_connector_has_no_definition(variant: Variant, connector_id: str) -> None:
    data = variant(XDR, "id: defender-xdr", f"id: {connector_id}")
    assert refused(data) == {("id", RefusalReason.CODE_CONNECTOR_ONLY, Guardrail.CG19)}


def test_cg19_a_tier0_query_is_refused(variant: Variant) -> None:
    data = variant(
        MDE,
        "device: { request: query }",
        "device: { request: query }\n    eligible_roles: { request: query }",
    )
    assert refused(data) == {
        ("connector.queries.eligible_roles", RefusalReason.TIER0_NOT_CODE, Guardrail.CG19)
    }


def test_cg19_any_pim_action_is_refused(variant: Variant) -> None:
    data = variant(MDE, ISOLATE, f"{ISOLATE}\n    pim.anything: {{ request: action }}")
    assert refused(data) == {
        ("connector.actions.pim.anything", RefusalReason.TIER0_NOT_CODE, Guardrail.CG19)
    }


def test_the_suite_has_one_function_per_static_guardrail() -> None:
    assert [g for g, _ in GUARDRAILS] == [
        Guardrail.CG1,
        Guardrail.CG3,
        Guardrail.CG4,
        Guardrail.CG5,
        Guardrail.CG7,
        Guardrail.CG10,
        Guardrail.CG19,
    ]
    assert [check for _, check in GUARDRAILS] == [
        check_auth,
        check_paths,
        check_inputs,
        check_limits,
        check_read_mode,
        check_contract,
        check_tier0,
    ]


def test_the_examples_pass_the_suite(compiled: Compile) -> None:
    for name in (XDR, "defender-xdr-v2", MDE, "defender-endpoint-v2"):
        assert run_guardrails(compiled(name).compiled) == ()


def _tampered(result: CompiledDefinition, **update: object) -> CompiledDefinition:
    """A compiled value changed past the compiler (no validation), as a tampered row."""
    return result.model_copy(update=update)


def test_each_guardrail_refuses_a_tampered_compiled_value(compiled: Compile) -> None:
    xdr = compiled(XDR).compiled
    mde = compiled(MDE).compiled
    alerts = xdr.requests["alerts"]
    traversal = alerts.model_copy(update={"path": Template.literal("/../admin")})
    assert mde.connector is not None
    isolate = mde.connector.actions["endpoint.isolate"]
    tier0 = mde.connector.model_copy(
        update={"actions": {**mde.connector.actions, "pam.checkout_account": isolate}}
    )
    cases: list[tuple[CompiledDefinition, str, RefusalReason]] = [
        (
            _tampered(xdr, auth=xdr.auth.model_copy(update={"slot": "a/b"})),
            "auth.slot",
            RefusalReason.SLOT_INVALID,
        ),
        (
            _tampered(xdr, requests={**xdr.requests, "alerts": traversal}),
            "requests.alerts.path",
            RefusalReason.PATH_TRAVERSAL,
        ),
        (
            _tampered(xdr, headers={"Cookie": Template.literal("x")}),
            "headers.Cookie",
            RefusalReason.HEADER_NOT_ALLOWED,
        ),
        (
            _tampered(xdr, limits=Limits.model_construct(page_size=5000, max_pages=200)),
            "limits.pageSize",
            RefusalReason.LIMIT_ABOVE_CEILING,
        ),
        (
            _tampered(
                xdr,
                requests={
                    **xdr.requests,
                    "health": xdr.requests["health"].model_copy(update={"effect": Effect.WRITE}),
                },
            ),
            "source.health.request",
            RefusalReason.WRITE_IN_READ_POSITION,
        ),
        (
            _tampered(
                mde,
                connector=mde.connector.model_copy(
                    update={
                        "actions": {
                            "endpoint.isolate": isolate.model_copy(
                                update={"blast_radius_limit": 99}
                            )
                        }
                    }
                ),
            ),
            "connector.actions.endpoint.isolate.blastRadiusLimit",
            RefusalReason.BLAST_RADIUS_ABOVE_CEILING,
        ),
        (
            _tampered(mde, connector=tier0),
            "connector.actions.pam.checkout_account",
            RefusalReason.TIER0_NOT_CODE,
        ),
    ]
    for value, path, reason in cases:
        assert (path, reason) in {(r.path, r.reason) for r in run_guardrails(value)}, path


def test_guardrail_refusals_report_their_check(variant: Variant) -> None:
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(variant(XDR, "path: /alerts_v2", "path: /a/../b"))
    assert caught.value.refusals[0].check is ConnectorCheckKind.GUARDRAILS
    with pytest.raises(DefinitionRefusedError) as caught:
        compile_definition(
            variant(MDE, ISOLATE, "endpoint.isolate: { request: action, riskClass: low }")
        )
    assert caught.value.refusals[0].check is ConnectorCheckKind.KINDS
    failure = caught.value.failures()[0]
    assert (failure.guardrail, failure.reason) == ("CG10", "risk_below_floor")
