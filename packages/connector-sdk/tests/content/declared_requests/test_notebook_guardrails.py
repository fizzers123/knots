"""Every guardrail refusal of CN-011's tests (``../test_guardrails.py``), reproduced for a
request declared in notebook metadata or a source in ``capability.yaml`` (NB-011
acceptance criterion): the same reason and guardrail, at the path the author wrote
(``metadata.knots.requests.alerts_v2.path``, ``sources.defender-xdr.auth.slot``).

Where the notebook form has no place for a value CN-011 refuses (an action's risk class,
blast radius, timeout or ``forEach``), the test shows that metadata cannot carry it: the
kind's floor and ceilings always apply.
"""

import copy

import pytest

from vibesoar_connector_sdk.content.guardrails import KindRegistry, run_guardrails
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_connector_sdk.content.refusals import Guardrail, RefusalReason
from vibesoar_connector_sdk.kinds import ACTION_KINDS, endpoint
from vibesoar_connector_sdk.plan import AuthScheme, Limits
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorCheckKind, DryRunMode
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookRefusal

from .conftest import (
    ACTION,
    INTAKE,
    ISOLATE,
    REQUESTS,
    Json,
    act,
    compiled,
    intake,
    manifest_text,
    refused,
    requests,
    script_act,
)

ALERTS = "metadata.knots.requests.alerts_v2"
XDR = "sources.defender-xdr"
MDE = "sources.defender-endpoint"
CG1, CG3, CG4, CG5, CG6, CG7, CG10, CG19 = (
    Guardrail.CG1,
    Guardrail.CG3,
    Guardrail.CG4,
    Guardrail.CG5,
    Guardrail.CG6,
    Guardrail.CG7,
    Guardrail.CG10,
    Guardrail.CG19,
)


def alerts(meta: Json) -> Json:
    request = meta["requests"]
    assert isinstance(request, dict)
    found = request["alerts_v2"]
    assert isinstance(found, dict)
    return found


def declared(meta: Json, name: str) -> Json:
    request = meta["requests"]
    assert isinstance(request, dict)
    found = request[name]
    assert isinstance(found, dict)
    return found


def with_alerts(**changes: JsonValue) -> Json:
    meta = intake()
    alerts(meta).update(copy.deepcopy(changes))
    return meta


def with_action(**changes: JsonValue) -> Json:
    meta = act()
    declared(meta, "action").update(copy.deepcopy(changes))
    return meta


def query_of(**changes: JsonValue) -> Json:
    meta = requests()
    declared(meta, "query").update(copy.deepcopy(changes))
    return meta


def alerts_query(**extra: str) -> Json:
    query: Json = {"since": "{{ cursor.since | iso8601 }}", "top": "{{ page.size }}", **extra}
    return with_alerts(query=query)


def test_cg3_a_path_with_dot_dot_is_refused() -> None:
    meta = with_alerts(path="/alerts_v2/../../admin")
    assert refused(INTAKE, meta) == {(f"{ALERTS}.path", RefusalReason.PATH_TRAVERSAL, CG3)}


def test_cg4_an_authorization_header_is_refused() -> None:
    manifest = manifest_text("    headers:\n", '    headers:\n      Authorization: "Bearer x"\n')
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.headers.Authorization", RefusalReason.HEADER_NOT_ALLOWED, CG4)
    }
    request_header = with_alerts(headers={"Authorization": "Bearer x"})
    assert refused(INTAKE, request_header) == {
        (f"{ALERTS}.headers.Authorization", RefusalReason.HEADER_NOT_ALLOWED, CG4)
    }


def test_cg1_an_api_key_in_the_query_is_refused() -> None:
    manifest = manifest_text("scheme: bearer\n", "scheme: api_key_query\n")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.auth.scheme", RefusalReason.AUTH_SCHEME_NOT_ALLOWED, CG1)
    }


def test_cg5_a_page_size_above_the_ceiling_is_refused() -> None:
    manifest = manifest_text("pageSize: 500", "pageSize: 5000")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.limits.pageSize", RefusalReason.LIMIT_ABOVE_CEILING, CG5)
    }


def test_cg10_metadata_cannot_lower_the_risk_or_raise_the_ceilings() -> None:
    """CN-011 refuses ``riskClass: low``, ``blastRadiusLimit: 50`` and ``timeoutSeconds``
    above the kind's ceiling. An Act notebook has no such keys: the kind's floor and
    ceilings always apply, and the keys are refused as unknown."""
    for key, value in (
        ("riskClass", "low"),
        ("blastRadiusLimit", 50),
        ("timeoutSeconds", 3600),
        ("forEach", "params.deviceIds"),
    ):
        meta = act()
        meta[key] = value
        assert refused(ISOLATE, meta) == {
            (f"metadata.knots.{key}", RefusalReason.UNKNOWN_KEY, None)
        }, key


def test_cg4_a_secret_in_a_query_is_refused() -> None:
    meta = alerts_query(q="{{ secrets.token }}")
    assert refused(INTAKE, meta) == {
        (f"{ALERTS}.query.q", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, CG4)
    }


def test_cg19_a_pam_checkout_implementation_is_refused() -> None:
    manifest = manifest_text(
        "    capabilities: [detection]\n    auth: { scheme",
        "    capabilities: [detection, identity]\n    auth: { scheme",
    )
    meta = act("pam.checkout_account")
    stem = "act-defender-endpoint-pam-checkout-account"
    assert refused(stem, meta, manifest) == {
        ("metadata.knots.action", RefusalReason.TIER0_NOT_CODE, CG19)
    }


@pytest.mark.parametrize("key", ["api_key", "access_token", "token", "client_secret", "Sig"])
def test_cg1_a_credential_query_key_is_refused(key: str) -> None:
    assert refused(INTAKE, alerts_query(**{key: "x"})) == {
        (f"{ALERTS}.query.{key}", RefusalReason.CREDENTIAL_IN_QUERY, CG1)
    }


def test_cg1_a_slot_is_a_name() -> None:
    manifest = manifest_text("slot: api-token\n    headers", "slot: x\n    headers")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.auth.slot", RefusalReason.SLOT_INVALID, CG1)
    }


@pytest.mark.parametrize("slot", ["prod/api-token", "API"])
def test_cg1_a_slot_that_is_no_name_is_refused_by_the_manifest_schema(slot: str) -> None:
    """``SourceManifest.auth.slot`` is a ``SlotName``: the contract refuses these first."""
    manifest = manifest_text("slot: api-token\n    headers", f"slot: {slot}\n    headers")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.auth.slot", RefusalReason.INVALID_VALUE, None)
    }


def _api_key(header: str) -> str:
    return manifest_text(
        "scheme: bearer\n",
        "scheme: api_key_header\n",
        "slot: api-token\n",
        f"slot: api-token\n      header: {header}\n",
    )


@pytest.mark.parametrize(
    "header", ["Cookie", "Host", "X-Forwarded-For", "Content-Type", "Idempotency-Key"]
)
def test_cg1_the_api_key_header_is_bounded(header: str) -> None:
    assert refused(INTAKE, intake(), _api_key(header)) == {
        (f"{XDR}.auth.header", RefusalReason.AUTH_HEADER_NOT_ALLOWED, CG1)
    }


def test_cg1_an_api_key_header_scheme_compiles() -> None:
    result = compiled(INTAKE, intake(), _api_key("X-ApiKeys")).compiled
    assert result is not None
    assert result.auth.scheme is AuthScheme.API_KEY_HEADER


def test_cg1_the_api_key_header_is_reserved() -> None:
    manifest = _api_key("X-ApiKeys").replace(
        '      X-Mock-World-Tenant: "{{ instance.tenant }}"\n',
        '      X-Mock-World-Tenant: "{{ instance.tenant }}"\n      X-ApiKeys: "x"\n',
    )
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.headers.X-ApiKeys", RefusalReason.HEADER_NOT_ALLOWED, CG4)
    }


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("/alerts_v2/%2e%2e/admin", RefusalReason.PATH_ENCODED),
        ("/alerts_v2%2fadmin", RefusalReason.PATH_ENCODED),
        ("/alerts_v2//admin", RefusalReason.PATH_TRAVERSAL),
        ("alerts_v2", RefusalReason.PATH_TRAVERSAL),
        ("/./alerts_v2", RefusalReason.PATH_TRAVERSAL),
        ("/alerts\\v2", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/alerts@evil.example", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/alerts?x=1", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/alerts#x", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
        ("/https://evil.example/x", RefusalReason.PATH_TRAVERSAL),
        ("/alerts v2", RefusalReason.PATH_CHARACTER_NOT_ALLOWED),
    ],
)
def test_cg3_a_path_stays_below_the_base_path(path: str, reason: RefusalReason) -> None:
    assert refused(INTAKE, with_alerts(path=path)) == {(f"{ALERTS}.path", reason, CG3)}


def test_cg3_a_path_placeholder_is_a_whole_segment() -> None:
    meta = with_action(path="/actions/x{{ action.id | segment }}")
    assert refused(ISOLATE, meta) == {
        (
            "metadata.knots.requests.action.path",
            RefusalReason.PATH_PLACEHOLDER_NOT_SEGMENT,
            CG3,
        )
    }


@pytest.mark.parametrize("base", ["/graph/../admin", "/graph/"])
def test_cg3_a_base_path_is_plain_segments(base: str) -> None:
    manifest = manifest_text("source: /graph/defender-xdr/v1.0/security", f"source: {base}")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.basePaths.source", RefusalReason.BASE_PATH_INVALID, CG3)
    }


@pytest.mark.parametrize("base", ["graph", "/gr%2fph"])
def test_cg3_a_base_path_the_manifest_schema_refuses(base: str) -> None:
    manifest = manifest_text("source: /graph/defender-xdr/v1.0/security", f"source: {base}")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.basePaths.source", RefusalReason.INVALID_VALUE, None)
    }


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
def test_cg4_a_header_outside_the_allowlist_is_refused(header: str) -> None:
    manifest = manifest_text("    headers:\n", f'    headers:\n      {header}: "x"\n')
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.headers.{header}", RefusalReason.HEADER_NOT_ALLOWED, CG4)
    }
    assert refused(INTAKE, with_alerts(headers={header: "x"})) == {
        (f"{ALERTS}.headers.{header}", RefusalReason.HEADER_NOT_ALLOWED, CG4)
    }


def test_cg4_the_idempotency_header_is_the_brokers() -> None:
    meta = with_action(headers={"Idempotency-Key": "x"})
    assert refused(ISOLATE, meta) == {
        (
            "metadata.knots.requests.action.headers.Idempotency-Key",
            RefusalReason.HEADER_NOT_ALLOWED,
            CG4,
        )
    }


@pytest.mark.parametrize("value", ["text/html", "{{ instance.tenant }}", "application/json"])
def test_cg4_accept_takes_an_allowed_media_type(value: str) -> None:
    meta = intake()
    declared(meta, "health")["headers"] = {"Accept": value}
    if value == "application/json":
        compiled(INTAKE, meta)
        return
    assert refused(INTAKE, meta) == {
        (
            "metadata.knots.requests.health.headers.Accept",
            RefusalReason.HEADER_VALUE_NOT_ALLOWED,
            CG4,
        )
    }


def test_cg4_a_header_carries_instance_attributes_only() -> None:
    meta = with_action(headers={"X-Device": "{{ params.deviceIds }}"})
    assert refused(ISOLATE, meta) == {
        (
            "metadata.knots.requests.action.headers.X-Device",
            RefusalReason.HEADER_VALUE_NOT_ALLOWED,
            CG4,
        )
    }


def test_cg4_a_manifest_header_carries_instance_attributes_only() -> None:
    manifest = manifest_text(
        '      X-Mock-World-Tenant: "{{ instance.tenant }}"',
        '      X-Mock-World-Tenant: "{{ cursor.since }}"',
    )
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.headers.X-Mock-World-Tenant", RefusalReason.HEADER_VALUE_NOT_ALLOWED, CG4)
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
def test_cg4_an_intake_read_carries_its_own_inputs(template: str, reason: RefusalReason) -> None:
    meta = with_alerts(query={"since": "{{ cursor.since | iso8601 }}", "top": template})
    assert refused(INTAKE, meta) == {(f"{ALERTS}.query.top", reason, CG4)}


def test_cg4_an_action_carries_no_cursor() -> None:
    body: Json = {"parameters": "{{ params | json }}", "parametersType": "{{ cursor.since }}"}
    assert refused(ISOLATE, with_action(body=body)) == {
        (
            "metadata.knots.requests.action.body.parametersType",
            RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED,
            CG4,
        )
    }


def test_cg4_a_params_field_is_one_of_the_kind() -> None:
    body: Json = {
        "parameters": "{{ params | json }}",
        "parametersType": "{{ action.paramsType }}",
        "device": "{{ params.machineName }}",
    }
    assert refused(ISOLATE, with_action(body=body)) == {
        ("metadata.knots.requests.action.body.device", RefusalReason.PARAMS_FIELD_UNKNOWN, CG4)
    }


def test_cg4_a_query_params_field_is_one_of_every_kind_it_answers() -> None:
    meta = query_of(body={"deviceId": "{{ params.deviceId }}"})
    assert refused(REQUESTS, meta) == {
        ("metadata.knots.requests.query.body.deviceId", RefusalReason.PARAMS_FIELD_UNKNOWN, CG4)
    }


def test_cg4_item_belongs_to_for_each_which_an_act_notebook_has_not() -> None:
    meta = with_action(path="/machines/{{ item | segment }}/isolate")
    assert refused(ISOLATE, meta) == {
        ("metadata.knots.requests.action.path", RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED, CG4)
    }


def test_cg4_declared_params_belong_to_script_requests() -> None:
    assert refused(ISOLATE, with_action(params={"name": "hostname"})) == {
        (
            "metadata.knots.requests.action.params",
            RefusalReason.REQUEST_PARAMS_OUTSIDE_SCRIPT,
            CG4,
        )
    }
    assert compiled(ISOLATE, script_act()).compiled is not None


def test_cg4_a_script_request_carries_no_kind_params() -> None:
    meta = script_act()
    declared(meta, "machine_isolate")["body"] = {"Comment": "{{ params.comment }}"}
    assert refused(ISOLATE, meta) == {
        (
            "metadata.knots.requests.machine_isolate.body.Comment",
            RefusalReason.PLACEHOLDER_ROOT_NOT_ALLOWED,
            CG4,
        )
    }


def test_cg5_more_pages_than_the_ceiling_are_refused() -> None:
    manifest = manifest_text("maxPages: 200", "maxPages: 201")
    assert refused(INTAKE, intake(), manifest) == {
        (f"{XDR}.limits.maxPages", RefusalReason.LIMIT_ABOVE_CEILING, CG5)
    }


def test_cg5_lower_limits_are_allowed() -> None:
    manifest = manifest_text("pageSize: 500, maxPages: 200", "pageSize: 50, maxPages: 10")
    result = compiled(INTAKE, intake(), manifest).compiled
    assert result is not None
    assert result.limits == Limits(page_size=50, max_pages=10)


def test_cg6_a_write_says_where_the_key_goes() -> None:
    meta = act()
    del declared(meta, "action")["idempotency"]
    assert refused(ISOLATE, meta) == {
        ("metadata.knots.requests.action.idempotency", RefusalReason.IDEMPOTENCY_UNDECLARED, CG6)
    }


def test_cg7_a_write_in_a_requests_notebook_is_refused() -> None:
    meta = query_of(effect="write", idempotency="none")
    assert refused(REQUESTS, meta) == {
        ("metadata.knots.requests.query.effect", NotebookRefusal.WRITE_IN_READ_MODE, CG7)
    }


def test_cg7_an_intake_never_writes() -> None:
    meta = with_alerts(effect="write", idempotency="none")
    assert refused(INTAKE, meta) == {(f"{ALERTS}.effect", NotebookRefusal.WRITE_IN_READ_MODE, CG7)}


def test_cg7_a_write_in_the_health_position_of_an_act_notebook_is_refused() -> None:
    meta = act()
    meta["requests"] = {
        "health": {"effect": "write", "method": "POST", "path": "/health", "idempotency": "none"},
        "action": copy.deepcopy(ACTION),
    }
    assert refused(ISOLATE, meta) == {
        ("metadata.knots.requests.health", RefusalReason.WRITE_IN_READ_POSITION, CG7)
    }


def test_cg7_a_native_dry_run_needs_a_write_with_a_body() -> None:
    meta = query_of(dryRun={"native": "/dryRun"})
    assert refused(REQUESTS, meta) == {
        ("metadata.knots.requests.query.dryRun", RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, CG7)
    }


def test_cg7_non_get_reads_and_native_dry_runs_need_the_purity_proof() -> None:
    queries = compiled(REQUESTS, requests()).compilation
    assert queries is not None
    assert queries.purity.non_get_reads == ("query",)
    isolate = compiled(ISOLATE, act()).compilation
    assert isolate is not None
    assert isolate.purity.native_dry_runs == ("endpoint.isolate",)
    reads = compiled(INTAKE, intake()).compilation
    assert reads is not None
    assert not reads.purity.any


def test_cg7_a_script_act_notebook_is_a_preview() -> None:
    result = compiled(ISOLATE, script_act()).compilation
    assert result is not None
    assert result.purity.native_dry_runs == ()
    without_field = act()
    del declared(without_field, "action")["dryRun"]
    preview = compiled(ISOLATE, without_field).compilation
    assert preview is not None
    assert preview.purity.native_dry_runs == ()


def test_cg10_an_unknown_kind_is_refused() -> None:
    meta = act("endpoint.wipe")
    assert refused("act-defender-endpoint-endpoint-wipe", meta) == {
        ("metadata.knots.action", RefusalReason.UNKNOWN_KIND, CG10)
    }


def test_cg10_a_dry_run_mode_the_kind_does_not_allow_is_refused() -> None:
    preview_only = endpoint.ISOLATE.model_copy(update={"dry_run_modes": (DryRunMode.PREVIEW,)})
    kinds = KindRegistry(actions={**ACTION_KINDS, "endpoint.isolate": preview_only})
    assert refused(ISOLATE, act(), kinds=kinds) == {
        ("metadata.knots.action", RefusalReason.DRY_RUN_MODE_NOT_ALLOWED, CG10)
    }


def test_cg10_the_kinds_capability_is_declared() -> None:
    manifest = (
        manifest_text()
        .replace("capability: detection", "capability: identity")
        .replace("datasets: [alerts, detection_events, indicators]", "datasets: [identities]")
        .replace("capabilities: [detection]", "capabilities: [identity]")
    )
    meta = {**act(), "capability": "identity"}
    assert refused(ISOLATE, meta, manifest, capability=Capability.IDENTITY) == {
        ("metadata.knots.action", RefusalReason.CAPABILITY_NOT_DECLARED, CG10)
    }


def test_cg10_an_unknown_query_kind_is_refused() -> None:
    meta = requests()
    meta["queryKinds"] = [*QUERY_KINDS_OF(meta), "everything"]
    assert refused(REQUESTS, meta) == {
        ("metadata.knots.queryKinds[5]", RefusalReason.UNKNOWN_KIND, CG10)
    }


def QUERY_KINDS_OF(meta: Json) -> list[str]:  # noqa: N802 - reads as the constant
    kinds = meta["queryKinds"]
    assert isinstance(kinds, list)
    return [str(k) for k in kinds]


def test_cg10_a_query_name_resolves_by_the_sources_namespaces() -> None:
    manifest = manifest_text(
        "Microsoft Defender for Endpoint",
        "Microsoft Entra ID",
        "capabilities: [detection]\n    auth: { scheme",
        "capabilities: [detection, identity]\n    auth: { scheme",
    )
    meta: Json = {**requests(), "queryKinds": ["user"]}
    assert refused(REQUESTS, meta, manifest) == {
        ("metadata.knots.queryKinds[0]", RefusalReason.QUERY_KIND_AMBIGUOUS, CG10)
    }
    resolved = compiled(REQUESTS, meta, manifest, namespaces=frozenset({"entra"}))
    assert resolved.compiled is not None
    assert (
        resolved.verify(
            resolved.compilation.canonical_json if resolved.compilation else b"",
            resolved.compilation.sha256 if resolved.compilation else "",
        )
        == resolved.compiled
    )


@pytest.mark.parametrize("source_id", ["cyberark", "entra-pim", "portal"])
def test_cg19_a_code_connector_has_no_declared_requests(source_id: str) -> None:
    manifest = manifest_text("  defender-xdr:\n", f"  {source_id}:\n")
    meta: Json = {**intake(), "source": source_id, "outputs": [f"bronze.{source_id}"]}
    assert refused(f"bronze-{source_id}", meta, manifest) == {
        (f"sources.{source_id}", RefusalReason.CODE_CONNECTOR_ONLY, CG19)
    }


def test_cg19_a_tier0_query_is_refused() -> None:
    meta = requests()
    meta["queryKinds"] = [*QUERY_KINDS_OF(meta), "eligible_roles"]
    assert refused(REQUESTS, meta) == {
        ("metadata.knots.queryKinds[5]", RefusalReason.TIER0_NOT_CODE, CG19)
    }


def test_cg19_any_pim_action_is_refused() -> None:
    meta = act("pim.anything")
    assert refused("act-defender-endpoint-pim-anything", meta) == {
        ("metadata.knots.action", RefusalReason.TIER0_NOT_CODE, CG19)
    }


def test_the_examples_pass_the_suite() -> None:
    for stem, meta in ((INTAKE, intake()), (REQUESTS, requests()), (ISOLATE, act())):
        result = compiled(stem, meta)
        assert result.compiled is not None
        assert run_guardrails(result.compiled, result.kinds) == ()
    script = compiled(ISOLATE, script_act())
    assert script.compiled is not None
    assert run_guardrails(script.compiled) == ()


def test_refusals_report_their_check_and_failure() -> None:
    with pytest.raises(NotebookRefusedError) as caught:
        compiled(INTAKE, with_alerts(path="/a/../b"))
    (refusal,) = caught.value.refusals
    assert refusal.check is ConnectorCheckKind.GUARDRAILS
    assert refusal.file == "capabilities/detection/bronze/bronze-defender-xdr.ipynb"
    with pytest.raises(NotebookRefusedError) as caught:
        compiled("act-defender-endpoint-endpoint-wipe", act("endpoint.wipe"))
    (refusal,) = caught.value.refusals
    assert refusal.check is ConnectorCheckKind.KINDS
    failure = refusal.failure()
    assert (failure.guardrail, failure.reason, failure.path) == (
        "CG10",
        "unknown_kind",
        "metadata.knots.action",
    )
    assert refusal.sync_refused() is None
